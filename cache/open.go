package cache

import (
	"fmt"
	"strings"
)

// OpenUniversal initializes a universal Cache instance by inspecting the scheme of the connection DSN.
//
// Supported Schemes:
//   - "memory://" or "" (fallback to in-memory store)
//   - "redis://", "rediss://", "valkey://", "valkeys://" (Redis / Valkey)
func OpenUniversal(dsn string) (Cache, error) {
	if dsn == "" || strings.HasPrefix(dsn, "memory://") {
		return NewMemory(), nil
	}

	if strings.HasPrefix(dsn, "valkeys://") {
		dsn = "rediss://" + strings.TrimPrefix(dsn, "valkeys://")
	} else if strings.HasPrefix(dsn, "valkey://") {
		dsn = "redis://" + strings.TrimPrefix(dsn, "valkey://")
	}

	if strings.HasPrefix(dsn, "redis://") || strings.HasPrefix(dsn, "rediss://") {
		return NewRedis(RedisOptions{URL: dsn})
	}

	scheme := "<missing-scheme>"
	if idx := strings.Index(dsn, "://"); idx != -1 {
		scheme = dsn[:idx]
	}
	return nil, fmt.Errorf("cache: unsupported scheme %q", scheme)
}

// Open opens a cache from DSN and returns a type-safe generic TypedCache[T].
func Open[T any](dsn string) (*TypedCache[T], error) {
	c, err := OpenUniversal(dsn)
	if err != nil {
		return nil, err
	}
	return Typed[T](c), nil
}
