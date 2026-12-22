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

// All Redis/Valkey timestamps are stored in Unix milliseconds (exact within Lua 5.1's
// 53-bit IEEE-754 integer significand) and formatted via string.format("%.0f", ...) before HSET
// so scientific notation is never written to Redis.

// verifyAndConsumeScript atomically checks expiry, verifies the hashed OTP code,
// consumes the key on match or retry exhaustion, and increments attempts on mismatch.
//
// KEYS[1]: full OTP key
// ARGV[1]: expected hashed code
// ARGV[2]: maxRetries (int)
// ARGV[3]: current Unix timestamp in milliseconds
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
local now_ms = tonumber(ARGV[3]) or 0

if expires_at > 0 and now_ms > expires_at then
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
local now_ms = tonumber(ARGV[1]) or 0

if expires_at > 0 and now_ms > expires_at then
  redis.call("DEL", KEYS[1])
  return "EXPIRED"
end

redis.call("HINCRBY", KEYS[1], "attempts", 1)
return "OK"
`)

// acquireKnockScript atomically checks lockout and cooldown keys in Redis/Valkey,
// and if unblocked, stores the new token and cooldown keys in one server-side step.
//
// KEYS[1]: full token key
// KEYS[2]: full cooldown key
// KEYS[3]: optional full lockout key (omitted when lockout is disabled)
// ARGV[1]: hashed code
// ARGV[2]: created_at (UnixMilli)
// ARGV[3]: expires_at (UnixMilli)
// ARGV[4]: token TTL (ms)
// ARGV[5]: cooldown_expires_at (UnixMilli, 0 if disabled)
// ARGV[6]: cooldown TTL (ms, 0 if disabled)
// ARGV[7]: now (UnixMilli)
var acquireKnockScript = redis.NewScript(`
local now_ms = tonumber(ARGV[7]) or 0
local cooldown_ms = tonumber(ARGV[6]) or 0

if #KEYS >= 3 and redis.call("EXISTS", KEYS[3]) == 1 then
  local locked_until = tonumber(redis.call("HGET", KEYS[3], "locked_until")) or 0
  if locked_until > 0 and now_ms < locked_until then
    return "LOCKED_OUT"
  end
end

if cooldown_ms > 0 then
  if redis.call("EXISTS", KEYS[2]) == 1 then
    local cd_exp = tonumber(redis.call("HGET", KEYS[2], "expires_at")) or 0
    if cd_exp > 0 and now_ms < cd_exp then
      return "COOLDOWN"
    end
  end
end

redis.call("HSET", KEYS[1],
  "code", ARGV[1],
  "created_at", ARGV[2],
  "expires_at", ARGV[3],
  "locked_until", "0",
  "attempts", "0"
)
redis.call("PEXPIRE", KEYS[1], tonumber(ARGV[4]))

if cooldown_ms > 0 then
  redis.call("HSET", KEYS[2],
    "code", "",
    "created_at", ARGV[2],
    "expires_at", ARGV[5],
    "locked_until", "0",
    "attempts", "0"
  )
  redis.call("PEXPIRE", KEYS[2], cooldown_ms)
end

return "OK"
`)

// rollbackKnockScript atomically deletes the token (and optional cooldown) only if
// the stored code and created_at match the values written by the failed Knock call.
//
// KEYS[1]: full token key
// KEYS[2]: optional full cooldown key (omitted if cooldown disabled)
// ARGV[1]: expected hashed code
// ARGV[2]: expected created_at (UnixMilli)
var rollbackKnockScript = redis.NewScript(`
if redis.call("EXISTS", KEYS[1]) == 0 then
  return "NOOP"
end
local vals = redis.call("HMGET", KEYS[1], "code", "created_at")
if vals[1] == ARGV[1] and vals[2] == ARGV[2] then
  redis.call("DEL", KEYS[1])
  if #KEYS >= 2 and redis.call("EXISTS", KEYS[2]) == 1 then
    local cd_created = redis.call("HGET", KEYS[2], "created_at")
    if cd_created == ARGV[2] then
      redis.call("DEL", KEYS[2])
    end
  end
  return "ROLLED_BACK"
end
return "NOOP"
`)

// verifyWithLockoutScript atomically checks lockout, verifies the hashed OTP code, clears
// lockout on success, or records cumulative failure backoff on mismatch/exhaustion.
//
// KEYS[1]: full token key
// KEYS[2]: optional full lockout key (omitted when lockout is disabled)
// ARGV[1]: expected hashed code
// ARGV[2]: maxRetries (int)
// ARGV[3]: now (UnixMilli)
// ARGV[4]: threshold (int)
// ARGV[5]: step (int)
// ARGV[6]: base backoff (ms)
// ARGV[7]: max backoff (ms)
// ARGV[8]: window (ms)
var verifyWithLockoutScript = redis.NewScript(`
local provided_code = ARGV[1]
local max_retries = tonumber(ARGV[2]) or 3
local now_ms = tonumber(ARGV[3]) or 0
local threshold = tonumber(ARGV[4]) or 3
local step = tonumber(ARGV[5]) or 1
if step <= 0 then step = 1 end
local base_ms = tonumber(ARGV[6]) or 0
local max_ms = tonumber(ARGV[7]) or 0
local window_ms = tonumber(ARGV[8]) or 0

local has_lockout = (#KEYS >= 2 and base_ms > 0)

if has_lockout and redis.call("EXISTS", KEYS[2]) == 1 then
  local locked_until = tonumber(redis.call("HGET", KEYS[2], "locked_until")) or 0
  if locked_until > 0 and now_ms < locked_until then
    return "LOCKED_OUT"
  end
end

if redis.call("EXISTS", KEYS[1]) == 0 then
  return "NOT_FOUND"
end

local vals = redis.call("HMGET", KEYS[1], "expires_at", "attempts", "code")
local expires_at = tonumber(vals[1]) or 0
local attempts = tonumber(vals[2]) or 0
local stored_code = vals[3] or ""

if expires_at > 0 and now_ms > expires_at then
  redis.call("DEL", KEYS[1])
  return "EXPIRED"
end

local function record_failure()
  if not has_lockout then return end
  local l_attempts = tonumber(redis.call("HGET", KEYS[2], "attempts")) or 0
  local l_created = tonumber(redis.call("HGET", KEYS[2], "created_at")) or 0
  local l_exp = tonumber(redis.call("HGET", KEYS[2], "expires_at")) or 0
  if l_exp > 0 and now_ms > l_exp then
    l_attempts = 0
    l_created = 0
  end
  if l_created == 0 then
    l_created = now_ms
  end
  l_attempts = l_attempts + 1

  local ttl_ms = window_ms
  local locked_until = tonumber(redis.call("HGET", KEYS[2], "locked_until")) or 0
  if l_attempts >= threshold then
    local strikes = math.floor((l_attempts - threshold) / step)
    if strikes > 10 then strikes = 10 end
    local backoff = base_ms * (2 ^ strikes)
    if backoff <= 0 or backoff > max_ms then
      backoff = max_ms
    end
    locked_until = now_ms + backoff
    if backoff * 2 > ttl_ms then
      ttl_ms = backoff * 2
    end
  end
  if ttl_ms < 1 then ttl_ms = 1 end
  local new_exp = now_ms + ttl_ms

  redis.call("HSET", KEYS[2],
    "code", "",
    "created_at", string.format("%.0f", l_created),
    "expires_at", string.format("%.0f", new_exp),
    "locked_until", string.format("%.0f", locked_until),
    "attempts", string.format("%.0f", l_attempts)
  )
  redis.call("PEXPIRE", KEYS[2], math.floor(ttl_ms))
end

if attempts >= max_retries then
  redis.call("DEL", KEYS[1])
  record_failure()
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
  if has_lockout then
    redis.call("DEL", KEYS[2])
  end
  return "OK"
end

local new_attempts = redis.call("HINCRBY", KEYS[1], "attempts", 1)
record_failure()
if new_attempts >= max_retries then
  redis.call("DEL", KEYS[1])
  return "MAX_RETRIES"
end

return "INVALID"
`)

// RedisStore persists OTP tokens, cooldowns, and lockout records in Redis/Valkey and
// implements AtomicVerifier and AtomicController via server-side Lua scripts so
// multi-replica deployments enforce retry limits, cooldowns, and lockouts atomically.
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
// and returns a RedisStore implementing Store, AtomicVerifier, and AtomicController.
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
//   - "" or "memory://": bounded in-memory Store (implements AtomicVerifier & AtomicController)
//   - "redis://", "rediss://", "valkey://", "valkeys://": RedisStore (Lua AtomicVerifier & AtomicController)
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

	var createdMS, expiresMS, lockedMS int64
	if !meta.CreatedAt.IsZero() {
		createdMS = meta.CreatedAt.UnixMilli()
	}
	if !meta.ExpiresAt.IsZero() {
		expiresMS = meta.ExpiresAt.UnixMilli()
	}
	if !meta.LockedUntil.IsZero() {
		lockedMS = meta.LockedUntil.UnixMilli()
	}

	pipe := s.client.TxPipeline()
	pipe.HSet(ctx, fk,
		"code", meta.Code,
		"created_at", strconv.FormatInt(createdMS, 10),
		"expires_at", strconv.FormatInt(expiresMS, 10),
		"locked_until", strconv.FormatInt(lockedMS, 10),
		"attempts", strconv.Itoa(meta.Attempts),
	)
	pipe.PExpire(ctx, fk, ttl)
	_, err := pipe.Exec(ctx)
	return err
}

func parseUnixMilliField(raw, field string) (time.Time, error) {
	if raw == "" || raw == "0" {
		return time.Time{}, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("otp: malformed redis %s timestamp %q: %w", field, raw, err)
	}
	if v <= 0 {
		return time.Time{}, nil
	}
	return time.UnixMilli(v), nil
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
	if meta.CreatedAt, err = parseUnixMilliField(vals["created_at"], "created_at"); err != nil {
		return TokenMetadata{}, err
	}
	if meta.ExpiresAt, err = parseUnixMilliField(vals["expires_at"], "expires_at"); err != nil {
		return TokenMetadata{}, err
	}
	if meta.LockedUntil, err = parseUnixMilliField(vals["locked_until"], "locked_until"); err != nil {
		return TokenMetadata{}, err
	}
	if raw := vals["attempts"]; raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil {
			return TokenMetadata{}, fmt.Errorf("otp: malformed redis attempts %q: %w", raw, err)
		}
		meta.Attempts = v
	}

	if !meta.ExpiresAt.IsZero() && time.Now().After(meta.ExpiresAt) {
		_ = s.client.Del(ctx, fk).Err()
		return TokenMetadata{}, ErrExpired
	}
	return meta, nil
}

func (s *RedisStore) IncrementAttempts(ctx context.Context, key string) error {
	res, err := incrementAttemptsScript.Run(ctx, s.client, []string{s.fullKey(key)}, strconv.FormatInt(time.Now().UnixMilli(), 10)).Text()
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
		strconv.FormatInt(time.Now().UnixMilli(), 10),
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

func (s *RedisStore) Delete(ctx context.Context, key string) error {
	return s.client.Del(ctx, s.fullKey(key)).Err()
}

// AcquireKnock atomically checks lockout and cooldown and stores the new token in Redis/Valkey.
func (s *RedisStore) AcquireKnock(ctx context.Context, tk, ck, lk string, meta TokenMetadata, cooldown time.Duration, now time.Time) error {
	tokenTTLMS := meta.ExpiresAt.Sub(now).Milliseconds()
	if tokenTTLMS < 1 {
		tokenTTLMS = 1
	}
	var cdExpMS int64
	var cdTTLMS int64
	if cooldown > 0 {
		cdExpMS = now.Add(cooldown).UnixMilli()
		cdTTLMS = cooldown.Milliseconds()
		if cdTTLMS < 1 {
			cdTTLMS = 1
		}
	}

	keys := []string{s.fullKey(tk), s.fullKey(ck)}
	if lk != "" {
		keys = append(keys, s.fullKey(lk))
	}

	res, err := acquireKnockScript.Run(
		ctx,
		s.client,
		keys,
		meta.Code,
		strconv.FormatInt(meta.CreatedAt.UnixMilli(), 10),
		strconv.FormatInt(meta.ExpiresAt.UnixMilli(), 10),
		strconv.FormatInt(tokenTTLMS, 10),
		strconv.FormatInt(cdExpMS, 10),
		strconv.FormatInt(cdTTLMS, 10),
		strconv.FormatInt(now.UnixMilli(), 10),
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

// RollbackKnock atomically deletes the token and optional cooldown if they still match the failed Knock.
func (s *RedisStore) RollbackKnock(ctx context.Context, tk, ck, expectedCode string, expectedCreatedAt time.Time) error {
	keys := []string{s.fullKey(tk)}
	if ck != "" {
		keys = append(keys, s.fullKey(ck))
	}
	_, err := rollbackKnockScript.Run(
		ctx,
		s.client,
		keys,
		expectedCode,
		strconv.FormatInt(expectedCreatedAt.UnixMilli(), 10),
	).Text()
	return err
}

// VerifyWithLockout atomically checks lockout, verifies the hashed OTP code, clears lockout
// on success, or records exponential lockout backoff on failure.
func (s *RedisStore) VerifyWithLockout(ctx context.Context, tk, lk, code string, maxRetries int, now time.Time, threshold, step int, base, maxBackoff, window time.Duration) (bool, error) {
	keys := []string{s.fullKey(tk)}
	if lk != "" && base > 0 {
		keys = append(keys, s.fullKey(lk))
	}
	res, err := verifyWithLockoutScript.Run(
		ctx,
		s.client,
		keys,
		code,
		maxRetries,
		strconv.FormatInt(now.UnixMilli(), 10),
		threshold,
		step,
		strconv.FormatInt(base.Milliseconds(), 10),
		strconv.FormatInt(maxBackoff.Milliseconds(), 10),
		strconv.FormatInt(window.Milliseconds(), 10),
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
	case "LOCKED_OUT":
		return false, ErrLockedOut
	case "INVALID":
		return false, ErrInvalidCode
	case "MAX_RETRIES":
		return false, ErrMaxRetriesExceeded
	case "EXPIRED":
		return false, ErrExpired
	case "NOT_FOUND":
		return false, ErrNotFound
	default:
		return false, fmt.Errorf("otp: unexpected redis verify-with-lockout response %q", res)
	}
}
