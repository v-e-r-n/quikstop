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
	_ Store          = (*RedisStore)(nil)
	_ AtomicVerifier = (*RedisStore)(nil)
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

func (s *RedisStore) Delete(ctx context.Context, key string) error {
	return s.client.Del(ctx, s.fullKey(key)).Err()
}
