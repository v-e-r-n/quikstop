package cache

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

type memoryEntry struct {
	val       any
	expiresAt time.Time
}

type MemoryOptions struct {
	SweepInterval time.Duration // Default: 5 minutes
}

type MemoryCache struct {
	store       sync.Map
	stopSweeper chan struct{}
	sweeperDone chan struct{}
	closeOnce   sync.Once
	closed      atomic.Bool
}

func NewMemory(opts ...MemoryOptions) *MemoryCache {
	sweepInterval := 5 * time.Minute
	if len(opts) > 0 && opts[0].SweepInterval > 0 {
		sweepInterval = opts[0].SweepInterval
	}

	c := &MemoryCache{
		stopSweeper: make(chan struct{}),
		sweeperDone: make(chan struct{}),
	}

	go c.startSweeper(sweepInterval)
	return c
}

func (c *MemoryCache) startSweeper(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	defer close(c.sweeperDone)

	for {
		select {
		case <-c.stopSweeper:
			return
		case now := <-ticker.C:
			c.store.Range(func(key, val any) bool {
				if entry, ok := val.(memoryEntry); ok {
					if !entry.expiresAt.IsZero() && now.After(entry.expiresAt) {
						c.store.Delete(key)
					}
				}
				return true
			})
		}
	}
}

func (c *MemoryCache) Get(ctx context.Context, key string, dest any) error {
	if c.closed.Load() {
		return ErrClosed
	}

	val, ok := c.store.Load(key)
	if !ok {
		return ErrNotFound
	}

	entry := val.(memoryEntry)
	if !entry.expiresAt.IsZero() && time.Now().After(entry.expiresAt) {
		c.store.Delete(key)
		return ErrNotFound
	}

	return assign(entry.val, dest)
}

func (c *MemoryCache) Set(ctx context.Context, key string, val any, ttl time.Duration) error {
	if c.closed.Load() {
		return ErrClosed
	}

	if ttl < 0 {
		c.store.Delete(key)
		return nil
	}

	var expiresAt time.Time
	if ttl > 0 {
		expiresAt = time.Now().Add(ttl)
	}

	c.store.Store(key, memoryEntry{
		val:       val,
		expiresAt: expiresAt,
	})
	return nil
}

func (c *MemoryCache) Delete(ctx context.Context, key string) error {
	if c.closed.Load() {
		return ErrClosed
	}
	c.store.Delete(key)
	return nil
}

func (c *MemoryCache) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	c.closeOnce.Do(func() {
		close(c.stopSweeper)
		<-c.sweeperDone
	})
	return nil
}
