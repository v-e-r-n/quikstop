package limiter_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/v-e-r-n/quikstop/limiter"
)

func TestLimiterAllow(t *testing.T) {
	// Rate: 10 tokens per second, Burst: 2
	lim := limiter.New(10, 2)

	ip := "1.2.3.4"

	// 1st request should be allowed (burst starts full)
	if !lim.Allow(ip) {
		t.Error("Expected 1st request to be allowed")
	}

	// 2nd request should be allowed (consuming the last token)
	if !lim.Allow(ip) {
		t.Error("Expected 2nd request to be allowed")
	}

	// 3rd request should be blocked (no tokens left)
	if lim.Allow(ip) {
		t.Error("Expected 3rd request to be blocked")
	}

	// Wait 150ms for tokens to refill (rate is 10/sec -> 1.5 tokens refilled)
	time.Sleep(150 * time.Millisecond)

	if !lim.Allow(ip) {
		t.Error("Expected request to be allowed after token refill")
	}
}

func TestMiddleware(t *testing.T) {
	var callbackCalled bool
	var callbackIP string

	lim := limiter.New(0.1, 1, limiter.WithOnLimit(func(ip string, r *http.Request) {
		callbackCalled = true
		callbackIP = ip
	}))

	mw := limiter.Handler(lim)

	dummyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	server := mw(dummyHandler)

	// 1st request -> allowed
	req := httptest.NewRequest("GET", "/test", nil)
	req.RemoteAddr = "9.9.9.9:1234"
	rr := httptest.NewRecorder()
	server.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected 200 OK, got: %d", rr.Code)
	}

	// 2nd request -> blocked
	rr2 := httptest.NewRecorder()
	server.ServeHTTP(rr2, req)

	if rr2.Code != http.StatusTooManyRequests {
		t.Errorf("Expected 429 Too Many Requests, got: %d", rr2.Code)
	}

	if !callbackCalled {
		t.Error("Expected onLimit callback to be executed")
	}

	if callbackIP != "9.9.9.9" {
		t.Errorf("Expected callback IP to be 9.9.9.9, got: %s", callbackIP)
	}
}

func TestLimiter_HardeningGuards(t *testing.T) {
	// 1. Non-positive cleanupInterval must not panic and Close must be idempotent
	lim := limiter.New(10, 1, limiter.WithCleanupInterval(0), limiter.WithMaxClients(2), limiter.WithOverflowPolicy(limiter.OverflowReject))
	defer func() {
		lim.Close()
		lim.Close()
	}()

	if !lim.Allow("1.1.1.1") {
		t.Fatal("expected 1.1.1.1 allowed")
	}
	if !lim.Allow("2.2.2.2") {
		t.Fatal("expected 2.2.2.2 allowed")
	}
	// Map is now at maxClients=2; a 3rd distinct IP must be rejected fail-closed
	if lim.Allow("3.3.3.3") {
		t.Fatal("expected 3.3.3.3 rejected when maxClients cap is reached")
	}

	// 2. burst < 1 must never allow requests
	zeroBurst := limiter.New(10, 0)
	defer zeroBurst.Close()
	if zeroBurst.Allow("4.4.4.4") {
		t.Fatal("expected burst=0 to reject requests")
	}

	// 3. Custom IP extractor
	custom := limiter.New(0.1, 1, limiter.WithIPExtractor(func(r *http.Request) string {
		return r.Header.Get("X-Custom-Client")
	}))
	defer custom.Close()
	mw := limiter.Handler(custom)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("X-Custom-Client", "tenant-a")
	rr1 := httptest.NewRecorder()
	mw.ServeHTTP(rr1, req)
	rr2 := httptest.NewRecorder()
	mw.ServeHTTP(rr2, req)
	if rr1.Code != http.StatusOK || rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 200 then 429 with custom extractor, got %d then %d", rr1.Code, rr2.Code)
	}

	// 4. OverflowEvictLRU evicts the least-recently-used IP instead of rejecting
	lruLim := limiter.New(0.01, 1, limiter.WithMaxClients(2), limiter.WithOverflowPolicy(limiter.OverflowEvictLRU))
	defer lruLim.Close()
	if !lruLim.Allow("10.0.0.1") {
		t.Fatal("expected 10.0.0.1 allowed")
	}
	if !lruLim.Allow("10.0.0.2") {
		t.Fatal("expected 10.0.0.2 allowed")
	}
	// Touch 10.0.0.1 so 10.0.0.2 becomes the least-recently-used entry
	_ = lruLim.Allow("10.0.0.1")
	// 10.0.0.3 should evict 10.0.0.2 and succeed
	if !lruLim.Allow("10.0.0.3") {
		t.Fatal("expected 10.0.0.3 allowed via LRU eviction")
	}
	// 10.0.0.1 should still be tracked and rate-limited
	if lruLim.Allow("10.0.0.1") {
		t.Fatal("expected 10.0.0.1 to remain tracked and rate-limited")
	}
	// 10.0.0.2 was evicted, so it gets a fresh bucket
	if !lruLim.Allow("10.0.0.2") {
		t.Fatal("expected evicted 10.0.0.2 to get a fresh bucket")
	}
}
