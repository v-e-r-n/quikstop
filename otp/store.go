package otp

import (
	"context"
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

// memoryStore is a thread-safe, bounded, in-memory implementation of Store.
type memoryStore struct {
	mu        sync.RWMutex
	tokens    map[string]TokenMetadata
	maxTokens int
}

// NewMemoryStore creates a new bounded in-memory Store (default cap: 100,000 entries).
func NewMemoryStore() Store {
	return NewBoundedMemoryStore(defaultMaxTokens)
}

// NewBoundedMemoryStore creates an in-memory Store with an explicit maximum entry count.
func NewBoundedMemoryStore(maxTokens int) Store {
	if maxTokens <= 0 {
		maxTokens = defaultMaxTokens
	}
	return &memoryStore{
		tokens:    make(map[string]TokenMetadata),
		maxTokens: maxTokens,
	}
}

func (s *memoryStore) Set(ctx context.Context, key string, meta TokenMetadata) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.tokens[key]; !exists && len(s.tokens) >= s.maxTokens {
		now := time.Now()
		for k, v := range s.tokens {
			if now.After(v.ExpiresAt) {
				delete(s.tokens, k)
			}
		}
		if len(s.tokens) >= s.maxTokens {
			return ErrStoreFull
		}
	}

	s.tokens[key] = meta
	return nil
}

func (s *memoryStore) Get(ctx context.Context, key string) (TokenMetadata, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	meta, ok := s.tokens[key]
	if !ok {
		return TokenMetadata{}, ErrNotFound
	}
	if time.Now().After(meta.ExpiresAt) {
		delete(s.tokens, key)
		return TokenMetadata{}, ErrExpired
	}
	return meta, nil
}

func (s *memoryStore) IncrementAttempts(ctx context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	meta, ok := s.tokens[key]
	if !ok {
		return ErrNotFound
	}
	meta.Attempts++
	s.tokens[key] = meta
	return nil
}

func (s *memoryStore) Delete(ctx context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tokens, key)
	return nil
}
