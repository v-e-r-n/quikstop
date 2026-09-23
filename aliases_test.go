package quikstop_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/v-e-r-n/quikstop"
)

func TestRootAliases(t *testing.T) {
	// 1. JWT Aliases
	secret := []byte("test-secret-key-1234567890123456")
	token, err := quikstop.GenerateJWT("user-1", secret, 1*time.Hour, "org-1")
	if err != nil {
		t.Fatalf("GenerateJWT failed: %v", err)
	}

	claims, err := quikstop.VerifyJWT(token, secret)
	if err != nil || claims.UserID != "user-1" {
		t.Fatalf("VerifyJWT failed: %v", err)
	}

	// 2. CORS & HTTP Utilities
	mw := quikstop.CORS()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("OPTIONS", "/test", nil)
	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("Expected CORS preflight 200, got: %d", rec.Code)
	}

	recJSON := httptest.NewRecorder()
	quikstop.JSON(recJSON, http.StatusAccepted, map[string]string{"status": "ok"})
	if recJSON.Code != http.StatusAccepted {
		t.Errorf("Expected JSON status 202, got: %d", recJSON.Code)
	}

	// 3. Limiter Aliases
	limiter := quikstop.NewLimiter(10, 10)
	if !limiter.Allow("127.0.0.1") {
		t.Error("Expected limiter to allow request")
	}

	// 4. Events Aliases
	bus := quikstop.NewEventBus()
	ch := bus.Subscribe()
	defer bus.Unsubscribe(ch)
	bus.Publish(quikstop.NewEvent("TEST", quikstop.EventPayload{}, quikstop.EventMeta{}))
	select {
	case <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Error("Expected event to be received via root alias")
	}

	// 5. OTP Aliases
	store := quikstop.NewMemoryOTPStore()
	deliverer := quikstop.NewConsoleDeliverer()
	keeper := quikstop.NewOTP(store, deliverer, quikstop.OTPConfig{
		CodeLength: 6,
		TTL:        1 * time.Minute,
		MaxRetries: 3,
	})
	_ = keeper.Knock(context.Background(), "test@example.com")

	// 6. McFeely Aliases
	mailer := quikstop.NewConsoleMcFeely()
	if err := mailer.Send(context.Background(), "user@example.com", "Subject", "Body"); err != nil {
		t.Errorf("Expected nil error from NewConsoleMcFeely, got: %v", err)
	}

	// 7. Typed Cache Aliases (Default)
	typedStore, err := quikstop.OpenCache[string]("memory://")
	if err != nil {
		t.Fatalf("OpenCache failed: %v", err)
	}
	defer typedStore.Close()
	if err := typedStore.Set(context.Background(), "test_alias", "success", 1*time.Minute); err != nil {
		t.Fatalf("TypedCache Set failed: %v", err)
	}
	res, err := typedStore.Get(context.Background(), "test_alias")
	if err != nil || res != "success" {
		t.Fatalf("TypedCache Get failed: res=%q, err=%v", res, err)
	}

	memTyped := quikstop.NewMemoryCache[int]()
	defer memTyped.Close()
	if err := memTyped.Set(context.Background(), "count", 42, 1*time.Minute); err != nil {
		t.Fatalf("NewMemoryCache Set failed: %v", err)
	}
	count, err := memTyped.Get(context.Background(), "count")
	if err != nil || count != 42 {
		t.Fatalf("NewMemoryCache Get failed: got %v (err=%v)", count, err)
	}

	// 8. Universal Cache Aliases
	universalStore, err := quikstop.OpenUniversalCache("memory://")
	if err != nil {
		t.Fatalf("OpenUniversalCache failed: %v", err)
	}
	defer universalStore.Close()
	if err := universalStore.Set(context.Background(), "univ_key", 123, 1*time.Minute); err != nil {
		t.Fatalf("Universal Set failed: %v", err)
	}
	var univVal int
	if err := universalStore.Get(context.Background(), "univ_key", &univVal); err != nil || univVal != 123 {
		t.Fatalf("Universal Get failed: got %v (err=%v)", univVal, err)
	}

	rawMem := quikstop.NewUniversalMemoryCache()
	defer rawMem.Close()
	wrapped := quikstop.WrapTypedCache[int](rawMem)
	_ = wrapped.Set(context.Background(), "num", 99, 1*time.Minute)
	num, err := wrapped.Get(context.Background(), "num")
	if err != nil || num != 99 {
		t.Fatalf("WrapTypedCache Get failed: got %v (err=%v)", num, err)
	}
}

