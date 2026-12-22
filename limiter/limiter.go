package limiter

import (
	"container/list"
	"context"
	"math"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/v-e-r-n/quikstop/core"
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
// When set, it overrides trusted proxy and header-based extraction.
func WithIPExtractor(fn func(*http.Request) string) Option {
	return func(l *Limiter) {
		if fn != nil {
			l.ipExtractor = fn
		}
	}
}

// WithTrustedProxies appends the given CIDR ranges or IP addresses to the limiter's
// trusted proxy set (which defaults to private and loopback networks: 127.0.0.0/8,
// 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, ::1/128, fc00::/7).
// Call WithoutTrustedProxies() beforehand if you want to clear the defaults first.
func WithTrustedProxies(cidrs ...string) Option {
	return func(l *Limiter) {
		prefixes := parseTrustedProxies(cidrs)
		if len(prefixes) > 0 {
			l.trustedProxies = append(l.trustedProxies[:len(l.trustedProxies):len(l.trustedProxies)], prefixes...)
		}
	}
}

// WithoutTrustedProxies clears the limiter's trusted proxy set (including the default
// private/loopback networks). Unless subsequent WithTrustedProxies/WithTrustedProxiesFrom
// options are provided, all forwarding headers are ignored and only r.RemoteAddr is used.
func WithoutTrustedProxies() Option {
	return func(l *Limiter) {
		l.trustedProxies = nil
	}
}

// WithTrustedProxiesFrom fetches a newline-delimited list of CIDRs or IP addresses
// from an HTTPS url (for example, "https://www.cloudflare.com/ips-v4") and appends them to
// the limiter's trusted proxy set. Blank lines and '#' comments are ignored.
// Optional fallbackCIDRs are appended if the remote fetch fails. For explicit error handling
// and context control, prefer FetchTrustedProxies + WithTrustedProxies.
func WithTrustedProxiesFrom(url string, fallbackCIDRs ...string) Option {
	return func(l *Limiter) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		prefixes, err := fetchTrustedProxies(ctx, url)
		if err != nil {
			core.Logger().Warn("Failed to load trusted proxies from remote URL",
				"component", "limiter",
				"url", url,
				"error", err,
				"fallback_count", len(fallbackCIDRs),
			)
			if len(fallbackCIDRs) > 0 {
				fb := parseTrustedProxies(fallbackCIDRs)
				l.trustedProxies = append(l.trustedProxies[:len(l.trustedProxies):len(l.trustedProxies)], fb...)
			}
			return
		}
		l.trustedProxies = append(l.trustedProxies[:len(l.trustedProxies):len(l.trustedProxies)], prefixes...)
	}
}

// WithHeader opts in to reading the client IP from a specific request header
// (for example, "CF-Connecting-IP", "True-Client-IP", or "X-Real-IP") before
// falling back to X-Forwarded-For. The header is only honored when r.RemoteAddr
// belongs to a trusted proxy. May be called multiple times in priority order.
func WithHeader(name string) Option {
	return func(l *Limiter) {
		if h := strings.TrimSpace(name); h != "" {
			l.ipHeaders = append(l.ipHeaders, h)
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
	trustedProxies  []netip.Prefix
	ipHeaders       []string
	stopCh          chan struct{}
	closeOnce       sync.Once
}

// New creates a new Limiter with the specified rate, burst, and options.
func New(rate float64, burst float64, opts ...Option) *Limiter {
	if math.IsNaN(rate) || math.IsInf(rate, 0) || rate < 0 {
		rate = 0
	}
	if math.IsNaN(burst) || math.IsInf(burst, 0) || burst < 0 {
		burst = 0
	}
	l := &Limiter{
		clients:         make(map[string]*clientState),
		lru:             list.New(),
		rate:            rate,
		burst:           burst,
		maxClients:      defaultMaxClients,
		overflowPolicy:  OverflowEvictLRU,
		cleanupInterval: defaultCleanupInterval,
		trustedProxies:  defaultTrustedProxies,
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
	return extractClientIP(r, l.trustedProxies, l.ipHeaders)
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
