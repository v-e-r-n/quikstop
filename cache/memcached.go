package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/bradfitz/gomemcache/memcache"
)

type MemcachedOptions struct {
	Servers []string
	Timeout time.Duration
}

type MemcachedCache struct {
	client *memcache.Client
}

func NewMemcached(opts MemcachedOptions) (*MemcachedCache, error) {
	if len(opts.Servers) == 0 {
		opts.Servers = []string{"localhost:11211"}
	}

	mc := memcache.New(opts.Servers...)
	if opts.Timeout > 0 {
		mc.Timeout = opts.Timeout
	}

	return &MemcachedCache{client: mc}, nil
}

func (m *MemcachedCache) Client() *memcache.Client {
	return m.client
}

func (m *MemcachedCache) Get(ctx context.Context, key string, dest any) error {
	item, err := m.client.Get(key)
	if err != nil {
		if errors.Is(err, memcache.ErrCacheMiss) {
			return ErrNotFound
		}
		return err
	}

	if dest == nil {
		return nil
	}

	return assign(item.Value, dest)
}

func (m *MemcachedCache) Set(ctx context.Context, key string, val any, ttl time.Duration) error {
	var data []byte
	switch v := val.(type) {
	case []byte:
		data = v
	case string:
		data = []byte(v)
	default:
		var err error
		data, err = json.Marshal(v)
		if err != nil {
			return fmt.Errorf("cache: memcached json marshal error: %w", err)
		}
	}

	if ttl < 0 {
		return m.Delete(ctx, key)
	}

	var expiration int32
	if ttl > 0 {
		const maxRelativeTTL = 30 * 24 * time.Hour
		if ttl > maxRelativeTTL {
			expiration = int32(time.Now().Add(ttl).Unix())
		} else if ttl < time.Second {
			expiration = 1
		} else {
			expiration = int32(ttl.Seconds())
		}
	}

	item := &memcache.Item{
		Key:        key,
		Value:      data,
		Expiration: expiration,
	}

	return m.client.Set(item)
}

func (m *MemcachedCache) Delete(ctx context.Context, key string) error {
	err := m.client.Delete(key)
	if err != nil && errors.Is(err, memcache.ErrCacheMiss) {
		return nil
	}
	return err
}

func (m *MemcachedCache) Close() error {
	return nil
}
