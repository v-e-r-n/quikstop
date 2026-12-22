package cache

import (
	"container/list"
	"context"
	"sync"
	"sync/atomic"
	"time"
)

const defaultMaxMemoryEntries = 100_000

type memoryEntry struct {
	key       string
	val       any
	expiresAt time.Time
	lruElem   *list.Element
}

type MemoryOptions struct {
	SweepInterval time.Duration // Default: 5 minutes
	MaxEntries    int           // Default: 100,000 (LRU eviction on overflow)
}

type MemoryCache struct {
	mu          sync.Mutex
	entries     map[string]*memoryEntry
	lru         *list.List
	maxEntries  int
	stopSweeper chan struct{}
	sweeperDone chan struct{}
	closeOnce   sync.Once
	closed      atomic.Bool
}

func NewMemory(opts ...MemoryOptions) *MemoryCache {
	sweepInterval := 5 * time.Minute
	maxEntries := defaultMaxMemoryEntries
	if len(opts) > 0 {
		if opts[0].SweepInterval > 0 {
			sweepInterval = opts[0].SweepInterval
		}
		if opts[0].MaxEntries > 0 {
			maxEntries = opts[0].MaxEntries
		}
	}

	c := &MemoryCache{
		entries:     make(map[string]*memoryEntry),
		lru:         list.New(),
		maxEntries:  maxEntries,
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
			c.mu.Lock()
			for key, entry := range c.entries {
				if !entry.expiresAt.IsZero() && now.After(entry.expiresAt) {
					c.lru.Remove(entry.lruElem)
					delete(c.entries, key)
				}
			}
			c.mu.Unlock()
		}
	}
}

func (c *MemoryCache) Get(ctx context.Context, key string, dest any) error {
	if c.closed.Load() {
		return ErrClosed
	}

	c.mu.Lock()
	if c.closed.Load() {
		c.mu.Unlock()
		return ErrClosed
	}
	entry, ok := c.entries[key]
	if !ok {
		c.mu.Unlock()
		return ErrNotFound
	}

	if !entry.expiresAt.IsZero() && time.Now().After(entry.expiresAt) {
		c.lru.Remove(entry.lruElem)
		delete(c.entries, key)
		c.mu.Unlock()
		return ErrNotFound
	}

	c.lru.MoveToFront(entry.lruElem)
	val := entry.val
	c.mu.Unlock()

	return assign(val, dest)
}

func (c *MemoryCache) Set(ctx context.Context, key string, val any, ttl time.Duration) error {
	if c.closed.Load() {
		return ErrClosed
	}

	if ttl < 0 {
		c.mu.Lock()
		if c.closed.Load() {
			c.mu.Unlock()
			return ErrClosed
		}
		if existing, ok := c.entries[key]; ok {
			c.lru.Remove(existing.lruElem)
			delete(c.entries, key)
		}
		c.mu.Unlock()
		return nil
	}

	// Snapshot/serialize outside the write lock to avoid blocking concurrent cache access.
	stored, err := snapshotForMemory(val)
	if err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return ErrClosed
	}

	var expiresAt time.Time
	if ttl > 0 {
		expiresAt = time.Now().Add(ttl)
	}

	if existing, ok := c.entries[key]; ok {
		existing.val = stored
		existing.expiresAt = expiresAt
		c.lru.MoveToFront(existing.lruElem)
		return nil
	}

	if c.maxEntries > 0 && len(c.entries) >= c.maxEntries {
		// Evict least-recently-used entry to keep memory bounded.
		if back := c.lru.Back(); back != nil {
			oldest := back.Value.(*memoryEntry)
			c.lru.Remove(back)
			delete(c.entries, oldest.key)
		}
	}

	entry := &memoryEntry{
		key:       key,
		val:       stored,
		expiresAt: expiresAt,
	}
	entry.lruElem = c.lru.PushFront(entry)
	c.entries[key] = entry
	return nil
}

func (c *MemoryCache) Delete(ctx context.Context, key string) error {
	if c.closed.Load() {
		return ErrClosed
	}
	c.mu.Lock()
	if c.closed.Load() {
		c.mu.Unlock()
		return ErrClosed
	}
	if existing, ok := c.entries[key]; ok {
		c.lru.Remove(existing.lruElem)
		delete(c.entries, key)
	}
	c.mu.Unlock()
	return nil
}

func (c *MemoryCache) Close() error {
	c.closed.Store(true)
	c.closeOnce.Do(func() {
		close(c.stopSweeper)
		<-c.sweeperDone
	})
	return nil
}
