package limiter_test

import (
	"context"
	"errors"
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

func TestGetClientIP_TrustedProxiesAndHeaders(t *testing.T) {
	t.Run("untrusted RemoteAddr ignores all forwarding headers", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "198.51.100.10:54321"
		req.Header.Set("CF-Connecting-IP", "203.0.113.1")
		req.Header.Set("True-Client-IP", "203.0.113.2")
		req.Header.Set("X-Real-IP", "203.0.113.3")
		req.Header.Set("X-Forwarded-For", "203.0.113.4")

		if got := limiter.GetClientIP(req); got != "198.51.100.10" {
			t.Fatalf("expected 198.51.100.10, got %s", got)
		}
	})

	t.Run("trusted private RemoteAddr walks XFF right-to-left and ignores spoofed headers by default", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "10.0.0.5:8080"
		req.Header.Set("CF-Connecting-IP", "203.0.113.99")
		req.Header.Set("X-Forwarded-For", "1.1.1.1, 198.51.100.20, 172.16.0.4")

		// Rightmost untrusted IP is 198.51.100.20 (172.16.0.4 is stripped as private; 1.1.1.1 is client-spoofed).
		if got := limiter.GetClientIP(req); got != "198.51.100.20" {
			t.Fatalf("expected 198.51.100.20, got %s", got)
		}
	})

	t.Run("multiple X-Forwarded-For header lines are walked right-to-left", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "10.0.0.5:8080"
		req.Header.Add("X-Forwarded-For", "1.1.1.1")
		req.Header.Add("X-Forwarded-For", "198.51.100.30, 172.16.0.2")

		if got := limiter.GetClientIP(req); got != "198.51.100.30" {
			t.Fatalf("expected 198.51.100.30 from second XFF header, got %s", got)
		}
	})

	t.Run("XFF stops on unknown token instead of trusting spoofed left IP", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "10.0.0.5:8080"
		req.Header.Set("X-Forwarded-For", "1.2.3.4, unknown")

		if got := limiter.GetClientIP(req); got != "10.0.0.5" {
			t.Fatalf("expected fallback to peerAddr 10.0.0.5 on unknown token, got %s", got)
		}
	})

	t.Run("WithHeader prefers last header value when multiple lines exist", func(t *testing.T) {
		var limitedIP string
		lim := limiter.New(0.01, 1,
			limiter.WithHeader("CF-Connecting-IP"),
			limiter.WithOnLimit(func(ip string, r *http.Request) {
				limitedIP = ip
			}),
		)
		defer lim.Close()
		mw := limiter.Handler(lim)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "10.0.0.2:1234"
		req.Header.Add("CF-Connecting-IP", "1.1.1.1")        // spoofed first line
		req.Header.Add("CF-Connecting-IP", "198.51.100.200") // proxy-appended second line
		mw.ServeHTTP(httptest.NewRecorder(), req)
		mw.ServeHTTP(httptest.NewRecorder(), req)
		if limitedIP != "198.51.100.200" {
			t.Fatalf("expected last CF-Connecting-IP value 198.51.100.200, got %s", limitedIP)
		}
	})

	t.Run("IPv4-mapped IPv6 private RemoteAddr is treated as trusted", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "[::ffff:10.0.0.5]:8080"
		req.Header.Set("X-Forwarded-For", "198.51.100.42")

		if got := limiter.GetClientIP(req); got != "198.51.100.42" {
			t.Fatalf("expected 198.51.100.42, got %s", got)
		}
	})

	t.Run("WithHeader honors opt-in header only from trusted proxy", func(t *testing.T) {
		var seen []string
		lim := limiter.New(0.01, 1,
			limiter.WithHeader("CF-Connecting-IP"),
			limiter.WithOnLimit(func(ip string, r *http.Request) {
				seen = append(seen, ip)
			}),
		)
		defer lim.Close()
		mw := limiter.Handler(lim)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		// From trusted private proxy -> honors CF-Connecting-IP
		reqTrusted := httptest.NewRequest("GET", "/", nil)
		reqTrusted.RemoteAddr = "10.0.0.2:1234"
		reqTrusted.Header.Set("CF-Connecting-IP", "203.0.113.7")
		mw.ServeHTTP(httptest.NewRecorder(), reqTrusted)
		mw.ServeHTTP(httptest.NewRecorder(), reqTrusted)
		if len(seen) != 1 || seen[0] != "203.0.113.7" {
			t.Fatalf("expected onLimit IP 203.0.113.7, got %v", seen)
		}

		// From untrusted public IP -> ignores CF-Connecting-IP, keys by RemoteAddr
		reqUntrusted := httptest.NewRequest("GET", "/", nil)
		reqUntrusted.RemoteAddr = "198.51.100.88:1234"
		reqUntrusted.Header.Set("CF-Connecting-IP", "203.0.113.99")
		mw.ServeHTTP(httptest.NewRecorder(), reqUntrusted)
		mw.ServeHTTP(httptest.NewRecorder(), reqUntrusted)
		if len(seen) != 2 || seen[1] != "198.51.100.88" {
			t.Fatalf("expected onLimit IP 198.51.100.88, got %v", seen)
		}
	})

	t.Run("WithTrustedProxies is additive and WithoutTrustedProxies disables proxy trust", func(t *testing.T) {
		var seen []string
		lim := limiter.New(0.01, 1,
			limiter.WithTrustedProxies("203.0.113.0/24"),
			limiter.WithHeader("CF-Connecting-IP"),
			limiter.WithOnLimit(func(ip string, r *http.Request) {
				seen = append(seen, ip)
			}),
		)
		defer lim.Close()
		mw := limiter.Handler(lim)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		// Custom CIDR is trusted
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "203.0.113.5:443"
		req.Header.Set("CF-Connecting-IP", "198.51.100.55")
		mw.ServeHTTP(httptest.NewRecorder(), req)
		mw.ServeHTTP(httptest.NewRecorder(), req)

		// Default private proxy is STILL trusted (additive)
		reqPriv := httptest.NewRequest("GET", "/", nil)
		reqPriv.RemoteAddr = "10.0.0.9:443"
		reqPriv.Header.Set("CF-Connecting-IP", "198.51.100.66")
		mw.ServeHTTP(httptest.NewRecorder(), reqPriv)
		mw.ServeHTTP(httptest.NewRecorder(), reqPriv)

		if len(seen) != 2 || seen[0] != "198.51.100.55" || seen[1] != "198.51.100.66" {
			t.Fatalf("expected [198.51.100.55 198.51.100.66], got %v", seen)
		}

		// WithoutTrustedProxies() ignores XFF even from 127.0.0.1
		var limitedIP string
		strict := limiter.New(0.01, 1,
			limiter.WithoutTrustedProxies(),
			limiter.WithOnLimit(func(ip string, r *http.Request) {
				limitedIP = ip
			}),
		)
		defer strict.Close()
		strictMW := limiter.Handler(strict)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		reqLocal := httptest.NewRequest("GET", "/", nil)
		reqLocal.RemoteAddr = "127.0.0.1:1234"
		reqLocal.Header.Set("X-Forwarded-For", "198.51.100.77")
		strictMW.ServeHTTP(httptest.NewRecorder(), reqLocal)
		strictMW.ServeHTTP(httptest.NewRecorder(), reqLocal)
		if limitedIP != "127.0.0.1" {
			t.Fatalf("expected 127.0.0.1 when WithoutTrustedProxies is set, got %s", limitedIP)
		}
	})

	t.Run("WithTrustedProxiesFrom rejects plaintext HTTP and applies fallback CIDRs", func(t *testing.T) {
		v4Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("173.245.48.0/20\n"))
		}))
		defer v4Srv.Close()

		if _, err := limiter.FetchTrustedProxies(context.Background(), v4Srv.URL); !errors.Is(err, limiter.ErrInsecureProxyListURL) {
			t.Fatalf("expected ErrInsecureProxyListURL for http:// URL, got %v", err)
		}

		var seen []string
		lim := limiter.New(0.01, 1,
			limiter.WithTrustedProxiesFrom(v4Srv.URL, "173.245.48.0/20", "2606:4700::/32"),
			limiter.WithHeader("CF-Connecting-IP"),
			limiter.WithOnLimit(func(ip string, r *http.Request) {
				seen = append(seen, ip)
			}),
		)
		defer lim.Close()
		mw := limiter.Handler(lim)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		// 1. Request from fallback IPv4 CIDR -> trusts CF-Connecting-IP
		reqV4 := httptest.NewRequest("GET", "/", nil)
		reqV4.RemoteAddr = "173.245.48.10:443"
		reqV4.Header.Set("CF-Connecting-IP", "198.51.100.11")
		mw.ServeHTTP(httptest.NewRecorder(), reqV4)
		mw.ServeHTTP(httptest.NewRecorder(), reqV4)

		// 2. Request from fallback IPv6 CIDR -> trusts CF-Connecting-IP
		reqV6 := httptest.NewRequest("GET", "/", nil)
		reqV6.RemoteAddr = "[2606:4700::1]:443"
		reqV6.Header.Set("CF-Connecting-IP", "198.51.100.22")
		mw.ServeHTTP(httptest.NewRecorder(), reqV6)
		mw.ServeHTTP(httptest.NewRecorder(), reqV6)

		// 3. Request from unlisted public IP -> ignores CF-Connecting-IP
		reqOther := httptest.NewRequest("GET", "/", nil)
		reqOther.RemoteAddr = "198.51.100.99:443"
		reqOther.Header.Set("CF-Connecting-IP", "203.0.113.50")
		mw.ServeHTTP(httptest.NewRecorder(), reqOther)
		mw.ServeHTTP(httptest.NewRecorder(), reqOther)

		if len(seen) != 3 || seen[0] != "198.51.100.11" || seen[1] != "198.51.100.22" || seen[2] != "198.51.100.99" {
			t.Fatalf("unexpected onLimit IPs: %v", seen)
		}
	})
}
