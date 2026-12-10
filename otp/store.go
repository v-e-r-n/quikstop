package otp

import (
	"container/list"
	"context"
	"crypto/subtle"
	"errors"
	"sync"
	"time"
)

var (
	ErrNotFound  = errors.New("token not found")
	ErrExpired   = errors.New("token expired")
	ErrStoreFull = errors.New("otp store capacity exceeded")
)

const defaultMaxTokens = 100_000

// TokenMetadata tracks retry attempts, creation time, and expiration.
type TokenMetadata struct {
	Code      string
	CreatedAt time.Time
	ExpiresAt time.Time
	Attempts  int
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

type memoryTokenEntry struct {
	key     string
	meta    TokenMetadata
	lruElem *list.Element
}

// memoryStore is a thread-safe, bounded, O(1) LRU in-memory implementation of Store.
type memoryStore struct {
	mu        sync.Mutex
	tokens    map[string]*memoryTokenEntry
	lru       *list.List
	maxTokens int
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
		tokens:    make(map[string]*memoryTokenEntry),
		lru:       list.New(),
		maxTokens: maxTokens,
	}
}

func (s *memoryStore) Set(ctx context.Context, key string, meta TokenMetadata) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, exists := s.tokens[key]; exists {
		existing.meta = meta
		s.lru.MoveToFront(existing.lruElem)
		return nil
	}

	// Evict least-recently-used entry in O(1) when at capacity so an attacker
	// flooding distinct recipients cannot lock out legitimate logins.
	if len(s.tokens) >= s.maxTokens {
		if back := s.lru.Back(); back != nil {
			oldest := back.Value.(*memoryTokenEntry)
			s.lru.Remove(back)
			delete(s.tokens, oldest.key)
		}
	}

	entry := &memoryTokenEntry{
		key:  key,
		meta: meta,
	}
	entry.lruElem = s.lru.PushFront(entry)
	s.tokens[key] = entry
	return nil
}

func (s *memoryStore) Get(ctx context.Context, key string) (TokenMetadata, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.tokens[key]
	if !ok {
		return TokenMetadata{}, ErrNotFound
	}
	if time.Now().After(entry.meta.ExpiresAt) {
		s.lru.Remove(entry.lruElem)
		delete(s.tokens, key)
		return TokenMetadata{}, ErrExpired
	}
	s.lru.MoveToFront(entry.lruElem)
	return entry.meta, nil
}

func (s *memoryStore) IncrementAttempts(ctx context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.tokens[key]
	if !ok {
		return ErrNotFound
	}
	if time.Now().After(entry.meta.ExpiresAt) {
		s.lru.Remove(entry.lruElem)
		delete(s.tokens, key)
		return ErrExpired
	}
	entry.meta.Attempts++
	s.lru.MoveToFront(entry.lruElem)
	return nil
}

// VerifyAndConsume atomically verifies code against the stored token, deleting it on success or
// max-retries exhaustion, and incrementing attempts on mismatch.
func (s *memoryStore) VerifyAndConsume(ctx context.Context, key, code string, maxRetries int) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.tokens[key]
	if !ok {
		return false, ErrNotFound
	}
	if time.Now().After(entry.meta.ExpiresAt) {
		s.lru.Remove(entry.lruElem)
		delete(s.tokens, key)
		return false, ErrExpired
	}
	if entry.meta.Attempts >= maxRetries {
		s.lru.Remove(entry.lruElem)
		delete(s.tokens, key)
		return false, ErrMaxRetriesExceeded
	}
	if subtle.ConstantTimeCompare([]byte(entry.meta.Code), []byte(code)) == 1 {
		s.lru.Remove(entry.lruElem)
		delete(s.tokens, key)
		return true, nil
	}
	entry.meta.Attempts++
	if entry.meta.Attempts >= maxRetries {
		s.lru.Remove(entry.lruElem)
		delete(s.tokens, key)
		return false, ErrMaxRetriesExceeded
	}
	s.lru.MoveToFront(entry.lruElem)
	return false, ErrInvalidCode
}

func (s *memoryStore) Delete(ctx context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry, ok := s.tokens[key]; ok {
		s.lru.Remove(entry.lruElem)
		delete(s.tokens, key)
	}
	return nil
}
