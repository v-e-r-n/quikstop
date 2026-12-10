package cache

import (
	"fmt"
	"strings"
)

// OpenUniversal initializes a universal Cache instance by inspecting the scheme of the connection DSN.
//
// Supported Schemes:
//   - "memory://" or "" (fallback to in-memory store)
//   - "redis://user:pass@host:port/db" or "rediss://" (Redis / Valkey)
//   - "memcached://host1:port,host2:port" (Memcached cluster)
func OpenUniversal(dsn string) (Cache, error) {
	if dsn == "" || strings.HasPrefix(dsn, "memory://") {
		return NewMemory(), nil
	}

	if strings.HasPrefix(dsn, "redis://") || strings.HasPrefix(dsn, "rediss://") {
		return NewRedis(RedisOptions{URL: dsn})
	}

	if strings.HasPrefix(dsn, "memcached://") {
		serverList := strings.TrimPrefix(dsn, "memcached://")
		servers := strings.Split(serverList, ",")
		return NewMemcached(MemcachedOptions{Servers: servers})
	}

	scheme := dsn
	if idx := strings.Index(dsn, "://"); idx != -1 {
		scheme = dsn[:idx]
	} else {
		scheme = "<missing-scheme>"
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
