package otp

import (
	"container/list"
	"context"
	"crypto/subtle"
	"errors"
	"strings"
	"sync"
	"time"
)

var (
	ErrNotFound  = errors.New("token not found")
	ErrExpired   = errors.New("token expired")
	ErrStoreFull = errors.New("otp store capacity exceeded")
)

const (
	defaultMaxTokens  = 100_000
	tokenKeyPrefix    = "token:"
	cooldownKeyPrefix = "cooldown:"
	lockoutKeyPrefix  = "lockout:"
)

func isControlKey(key string) bool {
	return strings.HasPrefix(key, cooldownKeyPrefix) || strings.HasPrefix(key, lockoutKeyPrefix)
}

// TokenMetadata tracks retry attempts, creation time, expiration, and optional lockout deadline.
type TokenMetadata struct {
	Code        string    `json:"code,omitempty"`
	CreatedAt   time.Time `json:"created_at,omitempty"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
	LockedUntil time.Time `json:"locked_until,omitempty"`
	Attempts    int       `json:"attempts,omitempty"`
}

// Store defines the interface for persisting verification codes.
type Store interface {
	Set(ctx context.Context, key string, meta TokenMetadata) error
	Get(ctx context.Context, key string) (TokenMetadata, error)
	IncrementAttempts(ctx context.Context, key string) error
	Delete(ctx context.Context, key string) error
}

// AtomicVerifier is an optional interface that Store implementations (such as Redis/Valkey Lua
// scripts, SQL transactions, or memoryStore) can implement to perform verify-and-consume
// atomically across replicas without relying on an in-process mutex.
type AtomicVerifier interface {
	VerifyAndConsume(ctx context.Context, key, code string, maxRetries int) (bool, error)
}

// AtomicController is an optional interface that Store implementations can implement to
// atomically enforce multi-replica knock cooldown/lockout checks, CAS rollback, and
// combined verify-and-lockout accounting.
type AtomicController interface {
	AcquireKnock(ctx context.Context, tokenKey, cooldownKey, lockoutKey string, meta TokenMetadata, cooldown time.Duration, now time.Time) error
	RollbackKnock(ctx context.Context, tokenKey, cooldownKey, expectedCode string, expectedCreatedAt time.Time) error
	VerifyWithLockout(ctx context.Context, tokenKey, lockoutKey, code string, maxRetries int, now time.Time, threshold, step int, base, maxBackoff, window time.Duration) (bool, error)
}

type memoryTokenEntry struct {
	key     string
	meta    TokenMetadata
	lruElem *list.Element
}

type boundedLRU struct {
	entries map[string]*memoryTokenEntry
	lru     *list.List
	maxSize int
}

func newBoundedLRU(maxSize int) boundedLRU {
	return boundedLRU{
		entries: make(map[string]*memoryTokenEntry),
		lru:     list.New(),
		maxSize: maxSize,
	}
}

func (b *boundedLRU) set(key string, meta TokenMetadata) {
	if existing, exists := b.entries[key]; exists {
		existing.meta = meta
		b.lru.MoveToFront(existing.lruElem)
		return
	}
	if len(b.entries) >= b.maxSize {
		if back := b.lru.Back(); back != nil {
			oldest := back.Value.(*memoryTokenEntry)
			b.lru.Remove(back)
			delete(b.entries, oldest.key)
		}
	}
	entry := &memoryTokenEntry{
		key:  key,
		meta: meta,
	}
	entry.lruElem = b.lru.PushFront(entry)
	b.entries[key] = entry
}

func (b *boundedLRU) get(key string) (TokenMetadata, error) {
	entry, ok := b.entries[key]
	if !ok {
		return TokenMetadata{}, ErrNotFound
	}
	if time.Now().After(entry.meta.ExpiresAt) {
		b.lru.Remove(entry.lruElem)
		delete(b.entries, key)
		return TokenMetadata{}, ErrExpired
	}
	b.lru.MoveToFront(entry.lruElem)
	return entry.meta, nil
}

func (b *boundedLRU) del(key string) {
	if entry, ok := b.entries[key]; ok {
		b.lru.Remove(entry.lruElem)
		delete(b.entries, key)
	}
}

// memoryStore is a thread-safe, bounded, O(1) LRU in-memory implementation of Store.
type memoryStore struct {
	mu        sync.Mutex
	tokens    boundedLRU
	cooldowns boundedLRU
	lockouts  boundedLRU
}

// NewMemoryStore creates a new bounded in-memory Store (default cap: 100,000 entries, LRU eviction).
func NewMemoryStore() Store {
	return NewBoundedMemoryStore(defaultMaxTokens)
}

// NewBoundedMemoryStore creates an in-memory Store with an explicit maximum entry count.
func NewBoundedMemoryStore(maxTokens int) Store {
	if maxTokens <= 0 {
		maxTokens = defaultMaxTokens
	}
	return &memoryStore{
		tokens:    newBoundedLRU(maxTokens),
		cooldowns: newBoundedLRU(maxTokens),
		lockouts:  newBoundedLRU(maxTokens),
	}
}

func (s *memoryStore) bucketFor(key string) *boundedLRU {
	if strings.HasPrefix(key, cooldownKeyPrefix) {
		return &s.cooldowns
	}
	if strings.HasPrefix(key, lockoutKeyPrefix) {
		return &s.lockouts
	}
	return &s.tokens
}

func (s *memoryStore) Set(ctx context.Context, key string, meta TokenMetadata) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.bucketFor(key).set(key, meta)
	return nil
}

func (s *memoryStore) Get(ctx context.Context, key string) (TokenMetadata, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.bucketFor(key).get(key)
}

func (s *memoryStore) IncrementAttempts(ctx context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	b := s.bucketFor(key)
	entry, ok := b.entries[key]
	if !ok {
		return ErrNotFound
	}
	if time.Now().After(entry.meta.ExpiresAt) {
		b.lru.Remove(entry.lruElem)
		delete(b.entries, key)
		return ErrExpired
	}
	entry.meta.Attempts++
	b.lru.MoveToFront(entry.lruElem)
	return nil
}

// VerifyAndConsume atomically verifies code against the stored token, deleting it on success or
// max-retries exhaustion, and incrementing attempts on mismatch.
func (s *memoryStore) VerifyAndConsume(ctx context.Context, key, code string, maxRetries int) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	b := s.bucketFor(key)
	entry, ok := b.entries[key]
	if !ok {
		return false, ErrNotFound
	}
	if time.Now().After(entry.meta.ExpiresAt) {
		b.lru.Remove(entry.lruElem)
		delete(b.entries, key)
		return false, ErrExpired
	}
	if entry.meta.Attempts >= maxRetries {
		b.lru.Remove(entry.lruElem)
		delete(b.entries, key)
		return false, ErrMaxRetriesExceeded
	}
	if subtle.ConstantTimeCompare([]byte(entry.meta.Code), []byte(code)) == 1 {
		b.lru.Remove(entry.lruElem)
		delete(b.entries, key)
		return true, nil
	}
	entry.meta.Attempts++
	if entry.meta.Attempts >= maxRetries {
		b.lru.Remove(entry.lruElem)
		delete(b.entries, key)
		return false, ErrMaxRetriesExceeded
	}
	b.lru.MoveToFront(entry.lruElem)
	return false, ErrInvalidCode
}

func (s *memoryStore) Delete(ctx context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.bucketFor(key).del(key)
	return nil
}

// AcquireKnock atomically checks lockout and cooldown and persists the new token and cooldown.
func (s *memoryStore) AcquireKnock(ctx context.Context, tk, ck, lk string, meta TokenMetadata, cooldown time.Duration, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if lk != "" {
		if lockMeta, err := s.lockouts.get(lk); err == nil {
			if !lockMeta.LockedUntil.IsZero() && now.Before(lockMeta.LockedUntil) {
				return ErrLockedOut
			}
		}
	}

	if cooldown > 0 {
		if cd, err := s.cooldowns.get(ck); err == nil {
			if now.Before(cd.ExpiresAt) {
				return ErrCooldownActive
			}
		}
		if existing, err := s.tokens.get(tk); err == nil {
			if !existing.CreatedAt.IsZero() && now.Sub(existing.CreatedAt) < cooldown {
				return ErrCooldownActive
			}
		}
	}

	s.tokens.set(tk, meta)
	if cooldown > 0 {
		s.cooldowns.set(ck, TokenMetadata{
			CreatedAt: now,
			ExpiresAt: now.Add(cooldown),
		})
	}
	return nil
}

// RollbackKnock atomically deletes tokenKey and cooldownKey only if they still match the
// token written by the failed Knock call.
func (s *memoryStore) RollbackKnock(ctx context.Context, tk, ck, expectedCode string, expectedCreatedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if cur, err := s.tokens.get(tk); err == nil && cur.Code == expectedCode && cur.CreatedAt.Equal(expectedCreatedAt) {
		s.tokens.del(tk)
		if ck != "" {
			if cd, cdErr := s.cooldowns.get(ck); cdErr == nil && cd.CreatedAt.Equal(expectedCreatedAt) {
				s.cooldowns.del(ck)
			}
		}
	}
	return nil
}

// VerifyWithLockout atomically checks lockout, verifies the hashed code, clears lockout on
// success, or increments cumulative failure backoff on mismatch/exhaustion.
func (s *memoryStore) VerifyWithLockout(ctx context.Context, tk, lk, code string, maxRetries int, now time.Time, threshold, step int, base, maxBackoff, window time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if lk != "" && base > 0 {
		if lockMeta, err := s.lockouts.get(lk); err == nil {
			if !lockMeta.LockedUntil.IsZero() && now.Before(lockMeta.LockedUntil) {
				return false, ErrLockedOut
			}
		}
	}

	entry, ok := s.tokens.entries[tk]
	if !ok {
		return false, ErrNotFound
	}
	if now.After(entry.meta.ExpiresAt) {
		s.tokens.lru.Remove(entry.lruElem)
		delete(s.tokens.entries, tk)
		return false, ErrExpired
	}
	if entry.meta.Attempts >= maxRetries {
		s.tokens.lru.Remove(entry.lruElem)
		delete(s.tokens.entries, tk)
		s.recordFailureLocked(lk, now, threshold, step, base, maxBackoff, window)
		return false, ErrMaxRetriesExceeded
	}
	if subtle.ConstantTimeCompare([]byte(entry.meta.Code), []byte(code)) == 1 {
		s.tokens.lru.Remove(entry.lruElem)
		delete(s.tokens.entries, tk)
		if lk != "" {
			s.lockouts.del(lk)
		}
		return true, nil
	}

	entry.meta.Attempts++
	s.recordFailureLocked(lk, now, threshold, step, base, maxBackoff, window)
	if entry.meta.Attempts >= maxRetries {
		s.tokens.lru.Remove(entry.lruElem)
		delete(s.tokens.entries, tk)
		return false, ErrMaxRetriesExceeded
	}
	s.tokens.lru.MoveToFront(entry.lruElem)
	return false, ErrInvalidCode
}

func (s *memoryStore) recordFailureLocked(lk string, now time.Time, threshold, step int, base, maxBackoff, window time.Duration) {
	if lk == "" || base <= 0 {
		return
	}
	meta, err := s.lockouts.get(lk)
	if err != nil {
		meta = TokenMetadata{CreatedAt: now}
	}
	meta.Attempts++

	ttl := window
	if meta.Attempts >= threshold {
		if step <= 0 {
			step = 1
		}
		strikes := (meta.Attempts - threshold) / step
		if strikes > 10 {
			strikes = 10
		}
		backoff := base << strikes
		if backoff <= 0 || backoff > maxBackoff {
			backoff = maxBackoff
		}
		meta.LockedUntil = now.Add(backoff)
		if backoff*2 > ttl {
			ttl = backoff * 2
		}
	}
	meta.ExpiresAt = now.Add(ttl)
	s.lockouts.set(lk, meta)
}
