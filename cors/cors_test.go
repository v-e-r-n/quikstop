package cors_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/v-e-r-n/quikstop/cors"
)

func TestCORSPreflight(t *testing.T) {
	mw := cors.Handler()
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	})

	handler := mw(next)

	req := httptest.NewRequest(http.MethodOptions, "/test", nil)
	req.Header.Set("Origin", "https://app.vern.ai")
	req.Header.Set("Access-Control-Request-Method", "POST")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Errorf("Expected status 204 No Content for OPTIONS preflight, got: %d", rec.Code)
	}

	if called {
		t.Error("Expected preflight OPTIONS request to terminate early without calling next")
	}

	origin := rec.Header().Get("Access-Control-Allow-Origin")
	if origin != "*" {
		t.Errorf("Expected Access-Control-Allow-Origin: *, got: %s", origin)
	}
}

func TestCORS_NonPreflightOptionsPassesThrough(t *testing.T) {
	mw := cors.Handler(cors.WithOrigins("https://app.vern.ai"))
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodOptions, "/test", nil)
	rec := httptest.NewRecorder()
	mw(next).ServeHTTP(rec, req)

	if !called {
		t.Error("Expected non-preflight OPTIONS request to pass through to next handler")
	}
	if got := rec.Header().Get("Vary"); got != "Origin" {
		t.Errorf("Expected Vary: Origin even without Origin header, got: %q", got)
	}
}

func TestCORSPassthrough(t *testing.T) {
	mw := cors.Handler(cors.WithOrigins("https://example.com"))
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusTeapot)
	})

	handler := mw(next)

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called {
		t.Error("Expected next handler to be called on GET request")
	}
	if rec.Code != http.StatusTeapot {
		t.Errorf("Expected status 418, got: %d", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://example.com" {
		t.Errorf("Expected custom origin header, got: %s", rec.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestCORSMultiOrigin(t *testing.T) {
	mw := cors.Handler(cors.WithOrigins("https://app.vern.ai", "https://os.vern.ai"))
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Matching origin is echoed singly with Vary: Origin
	req1 := httptest.NewRequest(http.MethodGet, "/test", nil)
	req1.Header.Set("Origin", "https://os.vern.ai")
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)

	if got := rec1.Header().Get("Access-Control-Allow-Origin"); got != "https://os.vern.ai" {
		t.Errorf("Expected matched origin https://os.vern.ai, got: %q", got)
	}
	if got := rec1.Header().Get("Vary"); got != "Origin" {
		t.Errorf("Expected Vary: Origin, got: %q", got)
	}

	// 2. Disallowed origin gets no Access-Control-Allow-Origin header
	req2 := httptest.NewRequest(http.MethodGet, "/test", nil)
	req2.Header.Set("Origin", "https://evil.example.com")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)

	if got := rec2.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("Expected empty Access-Control-Allow-Origin for disallowed origin, got: %q", got)
	}
	if got := rec2.Header().Get("Vary"); got != "Origin" {
		t.Errorf("Expected Vary: Origin even for disallowed origin, got: %q", got)
	}

	// 3. Disallowed preflight OPTIONS returns 403 without ACAO
	req3 := httptest.NewRequest(http.MethodOptions, "/test", nil)
	req3.Header.Set("Origin", "https://evil.example.com")
	req3.Header.Set("Access-Control-Request-Method", "DELETE")
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req3)

	if rec3.Code != http.StatusForbidden {
		t.Errorf("Expected 403 Forbidden for disallowed preflight, got: %d", rec3.Code)
	}
	if got := rec3.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("Expected empty ACAO on disallowed preflight, got: %q", got)
	}
}
