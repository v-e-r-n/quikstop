package limiter

import (
	"net/http"
	"sync"
	"time"
)

const (
	defaultCleanupInterval = 5 * time.Minute
	defaultIdleTTL         = 15 * time.Minute
	defaultMaxClients      = 100_000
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
// When the cap is reached, idle entries are pruned first; if still full, new IPs are rejected.
func WithMaxClients(max int) Option {
	return func(l *Limiter) {
		if max > 0 {
			l.maxClients = max
		}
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
	tokens     float64
	lastRefill time.Time
}

// Limiter is an in-memory token-bucket rate limiter.
type Limiter struct {
	mu              sync.Mutex
	clients         map[string]*clientState
	rate            float64 // tokens refilled per second
	burst           float64 // bucket capacity
	maxClients      int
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
		rate:            rate,
		burst:           burst,
		maxClients:      defaultMaxClients,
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
				return false
			}
		}
		l.clients[ip] = &clientState{
			tokens:     l.burst - 1,
			lastRefill: now,
		}
		return true
	}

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

func (l *Limiter) pruneLocked(now time.Time) {
	for ip, c := range l.clients {
		if now.Sub(c.lastRefill) > defaultIdleTTL {
			delete(l.clients, ip)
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
