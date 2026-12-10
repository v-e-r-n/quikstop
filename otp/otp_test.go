package otp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/v-e-r-n/quikstop/otp"
)

type mockDeliverer struct {
	lastRecipient string
	lastCode      string
}

func (d *mockDeliverer) Deliver(ctx context.Context, recipient, code string) error {
	d.lastRecipient = recipient
	d.lastCode = code
	return nil
}

func TestKeeperFlow(t *testing.T) {
	store := otp.NewMemoryStore()
	deliverer := &mockDeliverer{}
	keeper := otp.New(store, deliverer, otp.Config{
		CodeLength: 6,
		TTL:        100 * time.Millisecond,
		MaxRetries: 3,
	})

	recipient := "test@example.com"
	ctx := context.Background()

	// 1. Send OTP
	if err := keeper.Knock(ctx, recipient); err != nil {
		t.Fatalf("Knock failed: %v", err)
	}

	code := deliverer.lastCode
	if len(code) != 6 {
		t.Errorf("Expected 6-digit code, got length: %d", len(code))
	}

	// 2. Verify wrong code
	ok, err := keeper.Verify(ctx, recipient, "wrong")
	if ok || !errors.Is(err, otp.ErrInvalidCode) {
		t.Errorf("Expected ErrInvalidCode, got: %v (ok: %t)", err, ok)
	}

	// 3. Verify correct code
	ok, err = keeper.Verify(ctx, recipient, code)
	if !ok || err != nil {
		t.Fatalf("Expected verification success, got: %v (ok: %t)", err, ok)
	}

	// 4. Verify code is deleted after success (returns NotFound)
	ok, err = keeper.Verify(ctx, recipient, code)
	if ok || !errors.Is(err, otp.ErrNotFound) {
		t.Errorf("Expected ErrNotFound after success deletion, got: %v", err)
	}
}

func TestKeeperExpiration(t *testing.T) {
	store := otp.NewMemoryStore()
	deliverer := &mockDeliverer{}
	keeper := otp.New(store, deliverer, otp.Config{
		CodeLength: 6,
		TTL:        10 * time.Millisecond,
		MaxRetries: 3,
	})

	recipient := "test@example.com"
	ctx := context.Background()

	_ = keeper.Knock(ctx, recipient)
	code := deliverer.lastCode

	time.Sleep(15 * time.Millisecond)

	ok, err := keeper.Verify(ctx, recipient, code)
	if ok || !errors.Is(err, otp.ErrExpired) {
		t.Errorf("Expected ErrExpired, got: %v", err)
	}
}

func TestKeeperMaxRetries(t *testing.T) {
	store := otp.NewMemoryStore()
	deliverer := &mockDeliverer{}
	keeper := otp.New(store, deliverer, otp.Config{
		CodeLength: 6,
		TTL:        5 * time.Minute,
		MaxRetries: 3,
	})

	recipient := "test@example.com"
	ctx := context.Background()

	_ = keeper.Knock(ctx, recipient)

	// 1st wrong attempt
	_, _ = keeper.Verify(ctx, recipient, "wrong1")
	// 2nd wrong attempt
	_, _ = keeper.Verify(ctx, recipient, "wrong2")
	// 3rd wrong attempt -> locks out (MaxRetriesExceeded)
	ok, err := keeper.Verify(ctx, recipient, "wrong3")
	if ok || !errors.Is(err, otp.ErrMaxRetriesExceeded) {
		t.Errorf("Expected ErrMaxRetriesExceeded, got: %v", err)
	}

	// Correct code on the final (3rd) allowed attempt must succeed
	_ = keeper.Knock(ctx, recipient)
	code := deliverer.lastCode
	_, _ = keeper.Verify(ctx, recipient, "wrong1")
	_, _ = keeper.Verify(ctx, recipient, "wrong2")
	ok, err = keeper.Verify(ctx, recipient, code)
	if !ok || err != nil {
		t.Errorf("Expected success on final allowed attempt, got ok=%t err=%v", ok, err)
	}
}

func TestHTTPHandler(t *testing.T) {
	store := otp.NewMemoryStore()
	deliverer := &mockDeliverer{}
	keeper := otp.New(store, deliverer, otp.Config{
		CodeLength: 6,
		TTL:        5 * time.Minute,
		MaxRetries: 3,
	})

	var callbackCalled bool
	onSuccess := func(w http.ResponseWriter, r *http.Request, recipient string) {
		callbackCalled = true
		w.WriteHeader(http.StatusOK)
	}

	h := otp.NewHandler(keeper, onSuccess)

	// 1. Knock request
	w1 := httptest.NewRecorder()
	r1 := httptest.NewRequest("POST", "/otp", strings.NewReader(`{"recipient":"api@example.com"}`))
	h.Knock(w1, r1)

	if w1.Code != http.StatusOK {
		t.Errorf("Expected 200 OK, got: %d", w1.Code)
	}

	code := deliverer.lastCode

	// 2. Verify request (wrong code -> 401 Unauthorized)
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest("POST", "/verify", strings.NewReader(`{"recipient":"api@example.com","code":"wrong"}`))
	h.Verify(w2, r2)

	if w2.Code != http.StatusUnauthorized {
		t.Errorf("Expected 401 Unauthorized for wrong code, got: %d", w2.Code)
	}

	// 3. Verify request (correct code -> 200 OK)
	w3 := httptest.NewRecorder()
	r3 := httptest.NewRequest("POST", "/verify", strings.NewReader(`{"recipient":"api@example.com","code":"`+code+`"}`))
	h.Verify(w3, r3)

	if w3.Code != http.StatusOK {
		t.Errorf("Expected 200 OK, got: %d", w3.Code)
	}

	if !callbackCalled {
		t.Error("Expected onSuccess callback to be executed")
	}

	// 4. Decode body error response
	var errResp map[string]string
	json.NewDecoder(w2.Body).Decode(&errResp)
	if errResp["error"] != "invalid_code" {
		t.Errorf("Expected 'invalid_code' error response payload, got: %s", errResp["error"])
	}
}

func TestKeeper_ConcurrentVerify_SingleUse(t *testing.T) {
	store := otp.NewMemoryStore()
	deliverer := &mockDeliverer{}
	keeper := otp.New(store, deliverer, otp.Config{
		CodeLength: 6,
		TTL:        5 * time.Minute,
		MaxRetries: 3,
	})

	ctx := context.Background()
	recipient := "race@example.com"
	if err := keeper.Knock(ctx, recipient); err != nil {
		t.Fatalf("Knock: %v", err)
	}
	code := deliverer.lastCode

	var successes atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := keeper.Verify(ctx, recipient, code); ok && err == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()

	if got := successes.Load(); got != 1 {
		t.Fatalf("expected single-use OTP to succeed exactly once under concurrency, got %d", got)
	}
}

func TestKeeper_CooldownAndBoundedStore(t *testing.T) {
	store := otp.NewBoundedMemoryStore(2)
	deliverer := &mockDeliverer{}
	keeper := otp.New(store, deliverer, otp.Config{
		CodeLength: 6,
		TTL:        5 * time.Minute,
		MaxRetries: 3,
		Cooldown:   50 * time.Millisecond,
	})

	ctx := context.Background()

	// 1. First Knock succeeds, immediate second Knock for same recipient hits cooldown
	if err := keeper.Knock(ctx, "a@example.com"); err != nil {
		t.Fatalf("first Knock failed: %v", err)
	}
	if err := keeper.Knock(ctx, "a@example.com"); !errors.Is(err, otp.ErrCooldownActive) {
		t.Fatalf("expected ErrCooldownActive on rapid re-Knock, got %v", err)
	}

	// 2. After cooldown expires, Knock succeeds again
	time.Sleep(60 * time.Millisecond)
	if err := keeper.Knock(ctx, "a@example.com"); err != nil {
		t.Fatalf("Knock after cooldown failed: %v", err)
	}

	// 3. Store capacity (max=2): 2nd distinct recipient succeeds, 3rd evicts LRU ("a@example.com") and succeeds
	if err := keeper.Knock(ctx, "b@example.com"); err != nil {
		t.Fatalf("second recipient Knock failed: %v", err)
	}
	if err := keeper.Knock(ctx, "c@example.com"); err != nil {
		t.Fatalf("expected 3rd recipient Knock to evict LRU and succeed, got %v", err)
	}
	if _, err := store.Get(ctx, "a@example.com"); !errors.Is(err, otp.ErrNotFound) {
		t.Fatalf("expected LRU entry a@example.com to be evicted, got err=%v", err)
	}

	// 4. Recipient normalization: mixed case / whitespace hits the same cooldown bucket
	if err := keeper.Knock(ctx, "  C@EXAMPLE.COM "); !errors.Is(err, otp.ErrCooldownActive) {
		t.Fatalf("expected normalized recipient to hit ErrCooldownActive, got %v", err)
	}
}
