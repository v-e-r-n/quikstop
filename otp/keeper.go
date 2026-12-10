package otp

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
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
)

const defaultKnockCooldown = 30 * time.Second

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
	// Cooldown specifies the minimum wait between Knock requests for the same recipient
	// while an active code exists (default is 30 seconds; set negative to disable).
	Cooldown time.Duration
	// Generator specifies a custom code generator. If nil, a cryptographically secure numeric generator is used.
	Generator CodeGenerator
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

func (k *Keeper) lockFor(key string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &k.locks[h.Sum32()%keeperLockShards]
}

// New creates a new instance of Keeper.
func New(store Store, deliverer Deliverer, cfg Config) *Keeper {
	if cfg.CodeLength == 0 {
		cfg.CodeLength = 6
	}
	if cfg.TTL == 0 {
		cfg.TTL = 5 * time.Minute
	}
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = 3
	}
	if cfg.Cooldown == 0 {
		cfg.Cooldown = defaultKnockCooldown
	}
	if cfg.Generator == nil {
		cfg.Generator = SecureNumericGenerator
	}

	return &Keeper{
		store:     store,
		deliverer: deliverer,
		cfg:       cfg,
	}
}

// Knock generates a verification code, saves it to the store, and delivers it.
func (k *Keeper) Knock(ctx context.Context, recipient string) error {
	key := normalizeRecipient(recipient)
	mu := k.lockFor(key)
	mu.Lock()
	if k.cfg.Cooldown > 0 {
		if existing, err := k.store.Get(ctx, key); err == nil {
			if !existing.CreatedAt.IsZero() && time.Since(existing.CreatedAt) < k.cfg.Cooldown {
				mu.Unlock()
				return ErrCooldownActive
			}
		}
	}

	code, err := k.cfg.Generator(k.cfg.CodeLength)
	if err != nil {
		mu.Unlock()
		return err
	}

	now := time.Now()
	meta := TokenMetadata{
		Code:      code,
		CreatedAt: now,
		ExpiresAt: now.Add(k.cfg.TTL),
		Attempts:  0,
	}

	if err := k.store.Set(ctx, key, meta); err != nil {
		mu.Unlock()
		return err
	}
	mu.Unlock()

	if err := k.deliverer.Deliver(ctx, recipient, code); err != nil {
		// Roll back stored token if delivery failed so the user is not blocked by cooldown,
		// but only if the store still holds the exact token we wrote.
		mu.Lock()
		if cur, getErr := k.store.Get(ctx, key); getErr == nil && cur.Code == code && cur.CreatedAt.Equal(now) {
			_ = k.store.Delete(ctx, key)
		}
		mu.Unlock()
		return err
	}
	return nil
}

// Verify checks the provided code against the store, handles retry counts, and cleans up on success.
// If the underlying Store implements AtomicVerifier, verification is delegated directly without
// acquiring an in-process shard mutex.
func (k *Keeper) Verify(ctx context.Context, recipient string, code string) (bool, error) {
	key := normalizeRecipient(recipient)
	if av, ok := k.store.(AtomicVerifier); ok {
		return av.VerifyAndConsume(ctx, key, code, k.cfg.MaxRetries)
	}

	mu := k.lockFor(key)
	mu.Lock()
	defer mu.Unlock()

	meta, err := k.store.Get(ctx, key)
	if err != nil {
		return false, err
	}

	if meta.Attempts >= k.cfg.MaxRetries {
		_ = k.store.Delete(ctx, key)
		return false, ErrMaxRetriesExceeded
	}

	// Compare codes in constant time before incrementing attempts so the final allowed attempt can succeed.
	if subtle.ConstantTimeCompare([]byte(meta.Code), []byte(code)) == 1 {
		if err := k.store.Delete(ctx, key); err != nil {
			return false, err
		}
		return true, nil
	}

	if err := k.store.IncrementAttempts(ctx, key); err != nil {
		return false, err
	}
	meta.Attempts++

	if meta.Attempts >= k.cfg.MaxRetries {
		_ = k.store.Delete(ctx, key)
		return false, ErrMaxRetriesExceeded
	}

	return false, ErrInvalidCode
}

// SecureNumericGenerator generates a cryptographically secure string of digits.
func SecureNumericGenerator(length int) (string, error) {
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
