package cache

import (
	"context"
	"time"
)

// TypedCache wraps any universal Cache instance to provide a type-safe generic API.
type TypedCache[T any] struct {
	raw Cache
}

// Typed wraps an existing universal Cache instance with generic type safety.
func Typed[T any](c Cache) *TypedCache[T] {
	return &TypedCache[T]{raw: c}
}

// Get retrieves the value for key and returns it directly as type T.
func (t *TypedCache[T]) Get(ctx context.Context, key string) (T, error) {
	var dest T
	err := t.raw.Get(ctx, key, &dest)
	return dest, err
}

// Set stores value of type T with the specified TTL.
func (t *TypedCache[T]) Set(ctx context.Context, key string, val T, ttl time.Duration) error {
	return t.raw.Set(ctx, key, val, ttl)
}

// Delete removes a key from the underlying cache.
func (t *TypedCache[T]) Delete(ctx context.Context, key string) error {
	return t.raw.Delete(ctx, key)
}

// Close closes the underlying cache.
func (t *TypedCache[T]) Close() error {
	return t.raw.Close()
}

// Raw returns the underlying universal Cache instance.
func (t *TypedCache[T]) Raw() Cache {
	return t.raw
}
