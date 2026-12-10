package otp

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"math/big"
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

// Keeper coordinates OTP request and verification flows.
type Keeper struct {
	mu        sync.Mutex
	store     Store
	deliverer Deliverer
	cfg       Config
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
	k.mu.Lock()
	if k.cfg.Cooldown > 0 {
		if existing, err := k.store.Get(ctx, recipient); err == nil {
			if !existing.CreatedAt.IsZero() && time.Since(existing.CreatedAt) < k.cfg.Cooldown {
				k.mu.Unlock()
				return ErrCooldownActive
			}
		}
	}

	code, err := k.cfg.Generator(k.cfg.CodeLength)
	if err != nil {
		k.mu.Unlock()
		return err
	}

	now := time.Now()
	meta := TokenMetadata{
		Code:      code,
		CreatedAt: now,
		ExpiresAt: now.Add(k.cfg.TTL),
		Attempts:  0,
	}

	if err := k.store.Set(ctx, recipient, meta); err != nil {
		k.mu.Unlock()
		return err
	}
	k.mu.Unlock()

	return k.deliverer.Deliver(ctx, recipient, code)
}

// Verify checks the provided code against the store, handles retry counts, and cleans up on success.
func (k *Keeper) Verify(ctx context.Context, recipient string, code string) (bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	meta, err := k.store.Get(ctx, recipient)
	if err != nil {
		return false, err
	}

	if meta.Attempts >= k.cfg.MaxRetries {
		_ = k.store.Delete(ctx, recipient)
		return false, ErrMaxRetriesExceeded
	}

	// Compare codes in constant time before incrementing attempts so the final allowed attempt can succeed.
	if subtle.ConstantTimeCompare([]byte(meta.Code), []byte(code)) == 1 {
		_ = k.store.Delete(ctx, recipient)
		return true, nil
	}

	if err := k.store.IncrementAttempts(ctx, recipient); err != nil {
		return false, err
	}
	meta.Attempts++

	if meta.Attempts >= k.cfg.MaxRetries {
		_ = k.store.Delete(ctx, recipient)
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
