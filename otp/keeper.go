package otp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"hash/fnv"
	"math/big"
	"strings"
	"sync"
	"time"
)

var (
	ErrMaxRetriesExceeded = errors.New("maximum verification attempts exceeded")
	ErrInvalidCode        = errors.New("verification code is invalid")
	ErrCooldownActive     = errors.New("otp request cooldown active")
	ErrLockedOut          = errors.New("recipient temporarily locked out due to repeated failed attempts")
	ErrInvalidRecipient   = errors.New("recipient is required")
)

const (
	defaultKnockCooldown = 30 * time.Second
	defaultLockoutBase   = 1 * time.Minute
	defaultLockoutMax    = 15 * time.Minute
	defaultLockoutWindow = 1 * time.Hour
)

// CodeGenerator defines a function signature for custom verification code generators.
type CodeGenerator func(length int) (string, error)

// Config represents settings for the OTP verification engine.
type Config struct {
	// CodeLength specifies the length of the OTP (default is 6).
	CodeLength int
	// TTL specifies how long the code is valid (default is 5 minutes).
	TTL time.Duration
	// MaxRetries specifies how many attempts are allowed before code invalidation (default is 3).
	MaxRetries int
	// Cooldown specifies the minimum wait between Knock requests for the same recipient,
	// persisted across code deletion/invalidation (default is 30 seconds; set negative to disable).
	Cooldown time.Duration
	// LockoutThreshold specifies how many cumulative failed verification attempts trigger a
	// per-recipient lockout (default is MaxRetries).
	LockoutThreshold int
	// LockoutBase specifies the initial lockout duration when LockoutThreshold is reached;
	// subsequent failures double the lockout up to LockoutMax (default is 1 minute; set negative to disable).
	LockoutBase time.Duration
	// LockoutMax caps the exponential lockout backoff duration (default is 15 minutes).
	LockoutMax time.Duration
	// LockoutWindow specifies how long cumulative failed attempts are remembered for a recipient
	// (default is 1 hour).
	LockoutWindow time.Duration
	// Generator specifies a custom code generator. If nil, a cryptographically secure numeric generator is used.
	Generator CodeGenerator
	// HashSecret is an optional server-side HMAC-SHA256 pepper for hashing OTP codes at rest.
	// Recommended in production so 6-digit codes cannot be brute-forced offline if the store is read.
	HashSecret []byte
}

const keeperLockShards = 256

// Keeper coordinates OTP request and verification flows.
type Keeper struct {
	locks     [keeperLockShards]sync.Mutex
	store     Store
	deliverer Deliverer
	cfg       Config
}

func normalizeRecipient(recipient string) string {
	return strings.ToLower(strings.TrimSpace(recipient))
}

func hashTag(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "{" + hex.EncodeToString(sum[:]) + "}"
}

func tokenKey(key string) string {
	return tokenKeyPrefix + hashTag(key)
}

func cooldownKey(key string) string {
	return cooldownKeyPrefix + hashTag(key)
}

func lockoutKey(key string) string {
	return lockoutKeyPrefix + hashTag(key)
}

func (k *Keeper) hashCode(key, code string) string {
	payload := []byte(key + "\x00" + code)
	if len(k.cfg.HashSecret) > 0 {
		mac := hmac.New(sha256.New, k.cfg.HashSecret)
		_, _ = mac.Write(payload)
		return hex.EncodeToString(mac.Sum(nil))
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func (k *Keeper) lockFor(key string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &k.locks[h.Sum32()%keeperLockShards]
}

// New creates a new instance of Keeper.
func New(store Store, deliverer Deliverer, cfg Config) *Keeper {
	if cfg.CodeLength <= 0 {
		cfg.CodeLength = 6
	}
	if cfg.TTL <= 0 {
		cfg.TTL = 5 * time.Minute
	}
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = 3
	}
	if cfg.Cooldown == 0 {
		cfg.Cooldown = defaultKnockCooldown
	}
	if cfg.LockoutThreshold <= 0 {
		cfg.LockoutThreshold = cfg.MaxRetries
	}
	if cfg.LockoutBase == 0 {
		cfg.LockoutBase = defaultLockoutBase
	}
	if cfg.LockoutMax <= 0 {
		cfg.LockoutMax = defaultLockoutMax
	}
	if cfg.LockoutMax < cfg.LockoutBase && cfg.LockoutBase > 0 {
		cfg.LockoutMax = cfg.LockoutBase
	}
	if cfg.LockoutWindow <= 0 {
		cfg.LockoutWindow = defaultLockoutWindow
	}
	if cfg.Generator == nil {
		cfg.Generator = SecureNumericGenerator
	}
	if len(cfg.HashSecret) > 0 {
		secretCopy := make([]byte, len(cfg.HashSecret))
		copy(secretCopy, cfg.HashSecret)
		cfg.HashSecret = secretCopy
	}

	return &Keeper{
		store:     store,
		deliverer: deliverer,
		cfg:       cfg,
	}
}

func (k *Keeper) checkLockout(ctx context.Context, key string, now time.Time) error {
	if k.cfg.LockoutBase <= 0 {
		return nil
	}
	meta, err := k.store.Get(ctx, lockoutKey(key))
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrExpired) {
			return nil
		}
		return err
	}
	if !meta.LockedUntil.IsZero() && now.Before(meta.LockedUntil) {
		return ErrLockedOut
	}
	return nil
}

func (k *Keeper) recordFailure(ctx context.Context, key string, now time.Time) error {
	if k.cfg.LockoutBase <= 0 {
		return nil
	}
	lk := lockoutKey(key)

	meta, err := k.store.Get(ctx, lk)
	if err != nil {
		if !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrExpired) {
			return err
		}
		meta = TokenMetadata{CreatedAt: now}
	}
	meta.Attempts++

	ttl := k.cfg.LockoutWindow
	if meta.Attempts >= k.cfg.LockoutThreshold {
		step := k.cfg.MaxRetries
		if step <= 0 {
			step = 1
		}
		strikes := (meta.Attempts - k.cfg.LockoutThreshold) / step
		if strikes > 10 {
			strikes = 10
		}
		backoff := k.cfg.LockoutBase << strikes
		if backoff <= 0 || backoff > k.cfg.LockoutMax {
			backoff = k.cfg.LockoutMax
		}
		meta.LockedUntil = now.Add(backoff)
		if backoff*2 > ttl {
			ttl = backoff * 2
		}
	}
	meta.ExpiresAt = now.Add(ttl)
	return k.store.Set(ctx, lk, meta)
}

// Knock generates a verification code, saves its hash to the store, and delivers the code.
func (k *Keeper) Knock(ctx context.Context, recipient string) error {
	key := normalizeRecipient(recipient)
	if key == "" {
		return ErrInvalidRecipient
	}
	now := time.Now().Truncate(time.Millisecond)
	tk := tokenKey(key)
	ck := cooldownKey(key)
	lk := ""
	if k.cfg.LockoutBase > 0 {
		lk = lockoutKey(key)
	}

	code, err := k.cfg.Generator(k.cfg.CodeLength)
	if err != nil {
		return err
	}

	hashed := k.hashCode(key, code)
	meta := TokenMetadata{
		Code:      hashed,
		CreatedAt: now,
		ExpiresAt: now.Add(k.cfg.TTL),
		Attempts:  0,
	}

	if ac, ok := k.store.(AtomicController); ok {
		if err := ac.AcquireKnock(ctx, tk, ck, lk, meta, k.cfg.Cooldown, now); err != nil {
			return err
		}
	} else {
		mu := k.lockFor(key)
		mu.Lock()

		if err := k.checkLockout(ctx, key, now); err != nil {
			mu.Unlock()
			return err
		}

		if k.cfg.Cooldown > 0 {
			if cd, err := k.store.Get(ctx, ck); err == nil {
				if now.Before(cd.ExpiresAt) {
					mu.Unlock()
					return ErrCooldownActive
				}
			} else if !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrExpired) {
				mu.Unlock()
				return err
			}
			if existing, err := k.store.Get(ctx, tk); err == nil {
				if !existing.CreatedAt.IsZero() && now.Sub(existing.CreatedAt) < k.cfg.Cooldown {
					mu.Unlock()
					return ErrCooldownActive
				}
			} else if !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrExpired) {
				mu.Unlock()
				return err
			}
		}

		if err := k.store.Set(ctx, tk, meta); err != nil {
			mu.Unlock()
			return err
		}
		if k.cfg.Cooldown > 0 {
			if err := k.store.Set(ctx, ck, TokenMetadata{
				CreatedAt: now,
				ExpiresAt: now.Add(k.cfg.Cooldown),
			}); err != nil {
				_ = k.store.Delete(ctx, tk)
				mu.Unlock()
				return err
			}
		}
		mu.Unlock()
	}

	if err := k.deliverer.Deliver(ctx, recipient, code); err != nil {
		// Roll back stored token and cooldown using a detached short timeout so a cancelled
		// request context does not leave an undelivered token/cooldown stuck.
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()

		if ac, ok := k.store.(AtomicController); ok {
			rbCK := ""
			if k.cfg.Cooldown > 0 {
				rbCK = ck
			}
			_ = ac.RollbackKnock(rbCtx, tk, rbCK, hashed, now)
		} else {
			mu := k.lockFor(key)
			mu.Lock()
			if cur, getErr := k.store.Get(rbCtx, tk); getErr == nil && cur.Code == hashed && cur.CreatedAt.Equal(now) {
				_ = k.store.Delete(rbCtx, tk)
				if k.cfg.Cooldown > 0 {
					if cd, cdErr := k.store.Get(rbCtx, ck); cdErr == nil && cd.CreatedAt.Equal(now) {
						_ = k.store.Delete(rbCtx, ck)
					}
				}
			}
			mu.Unlock()
		}
		return err
	}
	return nil
}

// Verify checks the provided code against the store, handles retry counts, tracks per-recipient
// lockout backoff across resends, and cleans up on success.
func (k *Keeper) Verify(ctx context.Context, recipient string, code string) (bool, error) {
	key := normalizeRecipient(recipient)
	if key == "" {
		return false, ErrInvalidRecipient
	}
	now := time.Now().Truncate(time.Millisecond)
	hashed := k.hashCode(key, code)
	tk := tokenKey(key)
	lk := ""
	if k.cfg.LockoutBase > 0 {
		lk = lockoutKey(key)
	}

	if ac, ok := k.store.(AtomicController); ok {
		return ac.VerifyWithLockout(ctx, tk, lk, hashed, k.cfg.MaxRetries, now, k.cfg.LockoutThreshold, k.cfg.MaxRetries, k.cfg.LockoutBase, k.cfg.LockoutMax, k.cfg.LockoutWindow)
	}

	if err := k.checkLockout(ctx, key, now); err != nil {
		return false, err
	}

	if av, ok := k.store.(AtomicVerifier); ok {
		verified, err := av.VerifyAndConsume(ctx, tk, hashed, k.cfg.MaxRetries)
		if verified && err == nil {
			_ = k.store.Delete(ctx, lockoutKey(key))
			return true, nil
		}
		if errors.Is(err, ErrInvalidCode) || errors.Is(err, ErrMaxRetriesExceeded) {
			mu := k.lockFor(key)
			mu.Lock()
			recErr := k.recordFailure(ctx, key, time.Now())
			mu.Unlock()
			if recErr != nil {
				return false, recErr
			}
		}
		return verified, err
	}

	mu := k.lockFor(key)
	mu.Lock()
	defer mu.Unlock()

	if err := k.checkLockout(ctx, key, time.Now()); err != nil {
		return false, err
	}

	meta, err := k.store.Get(ctx, tk)
	if err != nil {
		return false, err
	}

	if meta.Attempts >= k.cfg.MaxRetries {
		_ = k.store.Delete(ctx, tk)
		if recErr := k.recordFailure(ctx, key, time.Now()); recErr != nil {
			return false, recErr
		}
		return false, ErrMaxRetriesExceeded
	}

	// Compare hashed codes in constant time before incrementing attempts so the final allowed attempt can succeed.
	if subtle.ConstantTimeCompare([]byte(meta.Code), []byte(hashed)) == 1 {
		if err := k.store.Delete(ctx, tk); err != nil {
			return false, err
		}
		_ = k.store.Delete(ctx, lockoutKey(key))
		return true, nil
	}

	if err := k.store.IncrementAttempts(ctx, tk); err != nil {
		return false, err
	}
	meta.Attempts++
	if recErr := k.recordFailure(ctx, key, time.Now()); recErr != nil {
		return false, recErr
	}

	if meta.Attempts >= k.cfg.MaxRetries {
		_ = k.store.Delete(ctx, tk)
		return false, ErrMaxRetriesExceeded
	}

	return false, ErrInvalidCode
}

// SecureNumericGenerator generates a cryptographically secure string of digits.
func SecureNumericGenerator(length int) (string, error) {
	if length <= 0 {
		return "", errors.New("otp: code length must be positive")
	}
	const digits = "0123456789"
	result := make([]byte, length)
	for i := 0; i < length; i++ {
		num, err := rand.Int(rand.Reader, big.NewInt(int64(len(digits))))
		if err != nil {
			return "", err
		}
		result[i] = digits[num.Int64()]
	}
	return string(result), nil
}
