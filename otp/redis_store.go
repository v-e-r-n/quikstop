package otp

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const defaultRedisKeyPrefix = "otp:"

var (
	_ Store            = (*RedisStore)(nil)
	_ AtomicVerifier   = (*RedisStore)(nil)
	_ AtomicController = (*RedisStore)(nil)
)

// verifyAndConsumeScript atomically checks expiry, verifies the hashed OTP code,
// consumes the key on match or retry exhaustion, and increments attempts on mismatch.
//
// KEYS[1]: full OTP key
// ARGV[1]: expected hashed code
// ARGV[2]: maxRetries (int)
// ARGV[3]: current Unix timestamp in nanoseconds
var verifyAndConsumeScript = redis.NewScript(`
if redis.call("EXISTS", KEYS[1]) == 0 then
  return "NOT_FOUND"
end

local vals = redis.call("HMGET", KEYS[1], "expires_at", "attempts", "code")
local expires_at = tonumber(vals[1]) or 0
local attempts = tonumber(vals[2]) or 0
local stored_code = vals[3] or ""

local provided_code = ARGV[1]
local max_retries = tonumber(ARGV[2]) or 3
local now_ns = tonumber(ARGV[3]) or 0

if expires_at > 0 and now_ns > expires_at then
  redis.call("DEL", KEYS[1])
  return "EXPIRED"
end

if attempts >= max_retries then
  redis.call("DEL", KEYS[1])
  return "MAX_RETRIES"
end

local match = false
if #stored_code == #provided_code and #stored_code > 0 then
  local diff = 0
  for i = 1, #stored_code do
    diff = bit.bor(diff, bit.bxor(string.byte(stored_code, i), string.byte(provided_code, i)))
  end
  match = (diff == 0)
end

if match then
  redis.call("DEL", KEYS[1])
  return "OK"
end

local new_attempts = redis.call("HINCRBY", KEYS[1], "attempts", 1)
if new_attempts >= max_retries then
  redis.call("DEL", KEYS[1])
  return "MAX_RETRIES"
end

return "INVALID"
`)

// incrementAttemptsScript atomically increments attempts only if the key exists and has not expired.
var incrementAttemptsScript = redis.NewScript(`
if redis.call("EXISTS", KEYS[1]) == 0 then
  return "NOT_FOUND"
end

local expires_at = tonumber(redis.call("HGET", KEYS[1], "expires_at")) or 0
local now_ns = tonumber(ARGV[1]) or 0

if expires_at > 0 and now_ns > expires_at then
  redis.call("DEL", KEYS[1])
  return "EXPIRED"
end

redis.call("HINCRBY", KEYS[1], "attempts", 1)
return "OK"
`)

// RedisStore persists OTP tokens, cooldowns, and lockout records in Redis/Valkey and
// implements AtomicVerifier via a server-side Lua script so multi-replica deployments
// enforce retry limits atomically without in-process locks.
type RedisStore struct {
	client    redis.UniversalClient
	keyPrefix string
	owned     bool
}

// NewRedisStore wraps an existing Redis/Valkey client as an atomic OTP Store.
// If keyPrefix is empty, "otp:" is used.
func NewRedisStore(client redis.UniversalClient, keyPrefix string) *RedisStore {
	if keyPrefix == "" {
		keyPrefix = defaultRedisKeyPrefix
	}
	return &RedisStore{
		client:    client,
		keyPrefix: keyPrefix,
	}
}

// NewRedisStoreFromURL parses a redis://, rediss://, valkey://, or valkeys:// DSN
// and returns a RedisStore implementing Store and AtomicVerifier.
func NewRedisStoreFromURL(dsn, keyPrefix string) (*RedisStore, error) {
	normalized := normalizeRedisScheme(dsn)
	opts, err := redis.ParseURL(normalized)
	if err != nil {
		return nil, fmt.Errorf("otp: invalid redis URL: %w", err)
	}
	client := redis.NewClient(opts)
	s := NewRedisStore(client, keyPrefix)
	s.owned = true
	return s, nil
}

// OpenStore opens an atomic OTP Store based on the DSN scheme:
//   - "" or "memory://": bounded in-memory Store (implements AtomicVerifier)
//   - "redis://", "rediss://", "valkey://", "valkeys://": RedisStore (Lua AtomicVerifier)
func OpenStore(dsn, keyPrefix string) (Store, error) {
	if dsn == "" || strings.HasPrefix(dsn, "memory://") {
		return NewMemoryStore(), nil
	}
	if strings.HasPrefix(dsn, "redis://") ||
		strings.HasPrefix(dsn, "rediss://") ||
		strings.HasPrefix(dsn, "valkey://") ||
		strings.HasPrefix(dsn, "valkeys://") {
		return NewRedisStoreFromURL(dsn, keyPrefix)
	}
	scheme := "<missing-scheme>"
	if idx := strings.Index(dsn, "://"); idx != -1 {
		scheme = dsn[:idx]
	}
	return nil, fmt.Errorf("otp: unsupported store scheme %q", scheme)
}

func normalizeRedisScheme(dsn string) string {
	switch {
	case strings.HasPrefix(dsn, "valkeys://"):
		return "rediss://" + strings.TrimPrefix(dsn, "valkeys://")
	case strings.HasPrefix(dsn, "valkey://"):
		return "redis://" + strings.TrimPrefix(dsn, "valkey://")
	default:
		return dsn
	}
}

func (s *RedisStore) fullKey(key string) string {
	return s.keyPrefix + key
}

// Close closes the underlying Redis/Valkey client if it was created by NewRedisStoreFromURL / OpenStore.
func (s *RedisStore) Close() error {
	if s.owned && s.client != nil {
		return s.client.Close()
	}
	return nil
}

func (s *RedisStore) Set(ctx context.Context, key string, meta TokenMetadata) error {
	fk := s.fullKey(key)
	ttl := time.Until(meta.ExpiresAt)
	if ttl <= 0 {
		return s.client.Del(ctx, fk).Err()
	}

	var createdNS, expiresNS, lockedNS int64
	if !meta.CreatedAt.IsZero() {
		createdNS = meta.CreatedAt.UnixNano()
	}
	if !meta.ExpiresAt.IsZero() {
		expiresNS = meta.ExpiresAt.UnixNano()
	}
	if !meta.LockedUntil.IsZero() {
		lockedNS = meta.LockedUntil.UnixNano()
	}

	pipe := s.client.TxPipeline()
	pipe.HSet(ctx, fk,
		"code", meta.Code,
		"created_at", createdNS,
		"expires_at", expiresNS,
		"locked_until", lockedNS,
		"attempts", meta.Attempts,
	)
	pipe.PExpire(ctx, fk, ttl)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *RedisStore) Get(ctx context.Context, key string) (TokenMetadata, error) {
	fk := s.fullKey(key)
	vals, err := s.client.HGetAll(ctx, fk).Result()
	if err != nil {
		return TokenMetadata{}, err
	}
	if len(vals) == 0 {
		return TokenMetadata{}, ErrNotFound
	}

	meta := TokenMetadata{
		Code: vals["code"],
	}
	if v, err := strconv.ParseInt(vals["created_at"], 10, 64); err == nil && v > 0 {
		meta.CreatedAt = time.Unix(0, v)
	}
	if v, err := strconv.ParseInt(vals["expires_at"], 10, 64); err == nil && v > 0 {
		meta.ExpiresAt = time.Unix(0, v)
	}
	if v, err := strconv.ParseInt(vals["locked_until"], 10, 64); err == nil && v > 0 {
		meta.LockedUntil = time.Unix(0, v)
	}
	if v, err := strconv.Atoi(vals["attempts"]); err == nil {
		meta.Attempts = v
	}

	if !meta.ExpiresAt.IsZero() && time.Now().After(meta.ExpiresAt) {
		_ = s.client.Del(ctx, fk).Err()
		return TokenMetadata{}, ErrExpired
	}
	return meta, nil
}

func (s *RedisStore) IncrementAttempts(ctx context.Context, key string) error {
	res, err := incrementAttemptsScript.Run(ctx, s.client, []string{s.fullKey(key)}, time.Now().UnixNano()).Text()
	if err != nil {
		return err
	}
	switch res {
	case "OK":
		return nil
	case "NOT_FOUND":
		return ErrNotFound
	case "EXPIRED":
		return ErrExpired
	default:
		return fmt.Errorf("otp: unexpected redis increment response %q", res)
	}
}

// VerifyAndConsume atomically verifies code against the stored hash in Redis/Valkey.
func (s *RedisStore) VerifyAndConsume(ctx context.Context, key, code string, maxRetries int) (bool, error) {
	res, err := verifyAndConsumeScript.Run(
		ctx,
		s.client,
		[]string{s.fullKey(key)},
		code,
		maxRetries,
		time.Now().UnixNano(),
	).Text()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return false, ErrNotFound
		}
		return false, err
	}

	switch res {
	case "OK":
		return true, nil
	case "INVALID":
		return false, ErrInvalidCode
	case "MAX_RETRIES":
		return false, ErrMaxRetriesExceeded
	case "EXPIRED":
		return false, ErrExpired
	case "NOT_FOUND":
		return false, ErrNotFound
	default:
		return false, fmt.Errorf("otp: unexpected redis verify response %q", res)
	}
}

// acquireKnockScript atomically checks lockout and cooldown keys in Redis/Valkey,
// and if unblocked, stores the new token and cooldown keys in one server-side step.
//
// KEYS[1]: full token key
// KEYS[2]: full cooldown key
// KEYS[3]: full lockout key (or empty string if lockout disabled)
// ARGV[1]: hashed code
// ARGV[2]: created_at (UnixNano)
// ARGV[3]: expires_at (UnixNano)
// ARGV[4]: token TTL (ms)
// ARGV[5]: cooldown_expires_at (UnixNano, 0 if disabled)
// ARGV[6]: cooldown TTL (ms, 0 if disabled)
// ARGV[7]: now (UnixNano)
var acquireKnockScript = redis.NewScript(`
local now_ns = tonumber(ARGV[7]) or 0
local cooldown_ms = tonumber(ARGV[6]) or 0

if KEYS[3] ~= "" and redis.call("EXISTS", KEYS[3]) == 1 then
  local locked_until = tonumber(redis.call("HGET", KEYS[3], "locked_until")) or 0
  if locked_until > 0 and now_ns < locked_until then
    return "LOCKED_OUT"
  end
end

if cooldown_ms > 0 then
  if redis.call("EXISTS", KEYS[2]) == 1 then
    local cd_exp = tonumber(redis.call("HGET", KEYS[2], "expires_at")) or 0
    if cd_exp > 0 and now_ns < cd_exp then
      return "COOLDOWN"
    end
  end
end

redis.call("HSET", KEYS[1],
  "code", ARGV[1],
  "created_at", ARGV[2],
  "expires_at", ARGV[3],
  "locked_until", 0,
  "attempts", 0
)
redis.call("PEXPIRE", KEYS[1], tonumber(ARGV[4]))

if cooldown_ms > 0 then
  redis.call("HSET", KEYS[2],
    "code", "",
    "created_at", ARGV[2],
    "expires_at", ARGV[5],
    "locked_until", 0,
    "attempts", 0
  )
  redis.call("PEXPIRE", KEYS[2], cooldown_ms)
end

return "OK"
`)

// recordFailureScript atomically increments cumulative failed attempts and sets exponential
// lockout backoff in Redis/Valkey with zero lost updates across replicas.
//
// KEYS[1]: full lockout key
// ARGV[1]: now (UnixNano)
// ARGV[2]: threshold (int)
// ARGV[3]: step (int)
// ARGV[4]: base backoff (ns)
// ARGV[5]: max backoff (ns)
// ARGV[6]: window (ns)
var recordFailureScript = redis.NewScript(`
local now_ns = tonumber(ARGV[1]) or 0
local threshold = tonumber(ARGV[2]) or 3
local step = tonumber(ARGV[3]) or 1
if step <= 0 then step = 1 end
local base_ns = tonumber(ARGV[4]) or 0
local max_ns = tonumber(ARGV[5]) or 0
local window_ns = tonumber(ARGV[6]) or 0

local attempts = tonumber(redis.call("HGET", KEYS[1], "attempts")) or 0
local created_at = tonumber(redis.call("HGET", KEYS[1], "created_at")) or 0
local exp = tonumber(redis.call("HGET", KEYS[1], "expires_at")) or 0
if exp > 0 and now_ns > exp then
  attempts = 0
  created_at = 0
end
if created_at == 0 then
  created_at = now_ns
end

attempts = attempts + 1
local ttl_ns = window_ns
local locked_until = tonumber(redis.call("HGET", KEYS[1], "locked_until")) or 0

if attempts >= threshold then
  local strikes = math.floor((attempts - threshold) / step)
  if strikes > 10 then strikes = 10 end
  local backoff = base_ns * (2 ^ strikes)
  if backoff <= 0 or backoff > max_ns then
    backoff = max_ns
  end
  locked_until = now_ns + backoff
  if backoff * 2 > ttl_ns then
    ttl_ns = backoff * 2
  end
end

local expires_at = now_ns + ttl_ns
local ttl_ms = math.floor(ttl_ns / 1000000)
if ttl_ms < 1 then ttl_ms = 1 end

redis.call("HSET", KEYS[1],
  "code", "",
  "created_at", created_at,
  "expires_at", expires_at,
  "locked_until", locked_until,
  "attempts", attempts
)
redis.call("PEXPIRE", KEYS[1], ttl_ms)
return "OK"
`)

func (s *RedisStore) Delete(ctx context.Context, key string) error {
	return s.client.Del(ctx, s.fullKey(key)).Err()
}

// AcquireKnock atomically checks lockout and cooldown and stores the new token in Redis/Valkey.
func (s *RedisStore) AcquireKnock(ctx context.Context, tk, ck, lk string, meta TokenMetadata, cooldown time.Duration, now time.Time) error {
	tokenTTL := meta.ExpiresAt.Sub(now)
	if tokenTTL <= 0 {
		tokenTTL = time.Millisecond
	}
	var cdExpNS int64
	var cdTTLMS int64
	if cooldown > 0 {
		cdExpNS = now.Add(cooldown).UnixNano()
		cdTTLMS = cooldown.Milliseconds()
		if cdTTLMS < 1 {
			cdTTLMS = 1
		}
	}
	fullLK := ""
	if lk != "" {
		fullLK = s.fullKey(lk)
	}
	res, err := acquireKnockScript.Run(
		ctx,
		s.client,
		[]string{s.fullKey(tk), s.fullKey(ck), fullLK},
		meta.Code,
		meta.CreatedAt.UnixNano(),
		meta.ExpiresAt.UnixNano(),
		tokenTTL.Milliseconds(),
		cdExpNS,
		cdTTLMS,
		now.UnixNano(),
	).Text()
	if err != nil {
		return err
	}
	switch res {
	case "OK":
		return nil
	case "LOCKED_OUT":
		return ErrLockedOut
	case "COOLDOWN":
		return ErrCooldownActive
	default:
		return fmt.Errorf("otp: unexpected redis acquire knock response %q", res)
	}
}

// RecordFailure atomically increments cumulative failed attempts and applies lockout backoff in Redis/Valkey.
func (s *RedisStore) RecordFailure(ctx context.Context, lk string, now time.Time, threshold, step int, base, maxBackoff, window time.Duration) error {
	if base <= 0 {
		return nil
	}
	_, err := recordFailureScript.Run(
		ctx,
		s.client,
		[]string{s.fullKey(lk)},
		now.UnixNano(),
		threshold,
		step,
		base.Nanoseconds(),
		maxBackoff.Nanoseconds(),
		window.Nanoseconds(),
	).Text()
	return err
}
