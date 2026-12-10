package limiter

import (
	"container/list"
	"net/http"
	"sync"
	"time"
)

const (
	defaultCleanupInterval = 5 * time.Minute
	defaultIdleTTL         = 15 * time.Minute
	defaultMaxClients      = 100_000
)

// OverflowPolicy defines how the Limiter behaves when maxClients is reached and no idle entries remain.
type OverflowPolicy int

const (
	// OverflowReject rejects new unknown client IPs (fail-closed, 429) when the map is full.
	OverflowReject OverflowPolicy = iota
	// OverflowEvictLRU evicts the least-recently-used client IP (NGINX limit_req_zone style) to make room.
	OverflowEvictLRU
)

// Option allows configuring the rate Limiter.
type Option func(*Limiter)

// WithOnLimit sets a callback that is executed whenever a client is rate limited.
func WithOnLimit(cb func(ip string, r *http.Request)) Option {
	return func(l *Limiter) {
		l.onLimit = cb
	}
}

// WithCleanupInterval sets a custom pruning interval for inactive client sessions.
// Non-positive durations are ignored and fall back to the default (5 minutes).
func WithCleanupInterval(d time.Duration) Option {
	return func(l *Limiter) {
		if d > 0 {
			l.cleanupInterval = d
		}
	}
}

// WithMaxClients sets the maximum number of tracked client IPs in memory.
func WithMaxClients(max int) Option {
	return func(l *Limiter) {
		if max > 0 {
			l.maxClients = max
		}
	}
}

// WithOverflowPolicy configures behavior when maxClients is reached and no idle entries can be pruned.
// Defaults to OverflowEvictLRU.
func WithOverflowPolicy(policy OverflowPolicy) Option {
	return func(l *Limiter) {
		l.overflowPolicy = policy
	}
}

// WithIPExtractor sets a custom function to extract the client key/IP from an HTTP request.
// Defaults to GetClientIP.
func WithIPExtractor(fn func(*http.Request) string) Option {
	return func(l *Limiter) {
		if fn != nil {
			l.ipExtractor = fn
		}
	}
}

// clientState tracks rate-limiting tokens for a single client IP.
type clientState struct {
	ip         string
	tokens     float64
	lastRefill time.Time
	lruElem    *list.Element
}

// Limiter is an in-memory token-bucket rate limiter.
type Limiter struct {
	mu              sync.Mutex
	clients         map[string]*clientState
	lru             *list.List
	rate            float64 // tokens refilled per second
	burst           float64 // bucket capacity
	maxClients      int
	overflowPolicy  OverflowPolicy
	cleanupInterval time.Duration
	onLimit         func(ip string, r *http.Request)
	ipExtractor     func(*http.Request) string
	stopCh          chan struct{}
	closeOnce       sync.Once
}

// New creates a new Limiter with the specified rate, burst, and options.
func New(rate float64, burst float64, opts ...Option) *Limiter {
	if rate < 0 {
		rate = 0
	}
	l := &Limiter{
		clients:         make(map[string]*clientState),
		lru:             list.New(),
		rate:            rate,
		burst:           burst,
		maxClients:      defaultMaxClients,
		overflowPolicy:  OverflowEvictLRU,
		cleanupInterval: defaultCleanupInterval,
		ipExtractor:     GetClientIP,
		stopCh:          make(chan struct{}),
	}

	for _, opt := range opts {
		opt(l)
	}

	go l.cleanupLoop()
	return l
}

// Close stops the background cleanup goroutine. Safe to call multiple times.
func (l *Limiter) Close() {
	l.closeOnce.Do(func() {
		close(l.stopCh)
	})
}

func (l *Limiter) extractIP(r *http.Request) string {
	if l.ipExtractor != nil {
		return l.ipExtractor(r)
	}
	return GetClientIP(r)
}

// Allow checks if the client IP is allowed to perform a request.
func (l *Limiter) Allow(ip string) bool {
	if l.burst < 1 {
		return false
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	c, exists := l.clients[ip]
	if !exists {
		if l.maxClients > 0 && len(l.clients) >= l.maxClients {
			l.pruneLocked(now)
			if len(l.clients) >= l.maxClients {
				if l.overflowPolicy != OverflowEvictLRU {
					return false
				}
				l.evictOldestLocked()
			}
		}
		state := &clientState{
			ip:         ip,
			tokens:     l.burst - 1,
			lastRefill: now,
		}
		state.lruElem = l.lru.PushFront(state)
		l.clients[ip] = state
		return true
	}

	l.lru.MoveToFront(c.lruElem)

	elapsed := now.Sub(c.lastRefill).Seconds()
	c.lastRefill = now
	c.tokens += elapsed * l.rate
	if c.tokens > l.burst {
		c.tokens = l.burst
	}

	if c.tokens >= 1 {
		c.tokens -= 1
		return true
	}
	return false
}

func (l *Limiter) evictOldestLocked() {
	if back := l.lru.Back(); back != nil {
		state := back.Value.(*clientState)
		l.lru.Remove(back)
		delete(l.clients, state.ip)
	}
}

func (l *Limiter) pruneLocked(now time.Time) {
	for back := l.lru.Back(); back != nil; {
		prev := back.Prev()
		state := back.Value.(*clientState)
		if now.Sub(state.lastRefill) > defaultIdleTTL {
			l.lru.Remove(back)
			delete(l.clients, state.ip)
			back = prev
		} else {
			// List is ordered by recency; remaining entries are newer.
			break
		}
	}
}

// cleanupLoop periodically prunes inactive clients to avoid memory leaks.
func (l *Limiter) cleanupLoop() {
	ticker := time.NewTicker(l.cleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-l.stopCh:
			return
		case <-ticker.C:
			l.mu.Lock()
			l.pruneLocked(time.Now())
			l.mu.Unlock()
		}
	}
}
