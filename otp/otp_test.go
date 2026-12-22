package otp_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

func testHashTag(key string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(key))))
	return "{" + hex.EncodeToString(sum[:]) + "}"
}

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

	// Immediate re-Knock for the locked-out recipient must be rejected (H1)
	if err := keeper.Knock(ctx, recipient); !errors.Is(err, otp.ErrLockedOut) {
		t.Errorf("Expected ErrLockedOut on immediate re-Knock after max retries, got: %v", err)
	}

	// Correct code on the final (3rd) allowed attempt must succeed for a fresh recipient
	recipient2 := "final-attempt@example.com"
	if err := keeper.Knock(ctx, recipient2); err != nil {
		t.Fatalf("Knock failed for recipient2: %v", err)
	}
	code := deliverer.lastCode
	_, _ = keeper.Verify(ctx, recipient2, "wrong1")
	_, _ = keeper.Verify(ctx, recipient2, "wrong2")
	ok, err = keeper.Verify(ctx, recipient2, code)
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
	if _, err := store.Get(ctx, "token:"+testHashTag("a@example.com")); !errors.Is(err, otp.ErrNotFound) {
		t.Fatalf("expected LRU entry a@example.com to be evicted, got err=%v", err)
	}

	// 4. Recipient normalization: mixed case / whitespace hits the same cooldown bucket
	if err := keeper.Knock(ctx, "  C@EXAMPLE.COM "); !errors.Is(err, otp.ErrCooldownActive) {
		t.Fatalf("expected normalized recipient to hit ErrCooldownActive, got %v", err)
	}
}

func TestKeeper_CooldownSurvivesMaxRetries(t *testing.T) {
	store := otp.NewMemoryStore()
	deliverer := &mockDeliverer{}
	keeper := otp.New(store, deliverer, otp.Config{
		CodeLength:  6,
		TTL:         5 * time.Minute,
		MaxRetries:  3,
		Cooldown:    80 * time.Millisecond,
		LockoutBase: -1, // isolate cooldown persistence from lockout
	})

	ctx := context.Background()
	recipient := "cooldown-persist@example.com"

	if err := keeper.Knock(ctx, recipient); err != nil {
		t.Fatalf("initial Knock failed: %v", err)
	}
	_, _ = keeper.Verify(ctx, recipient, "bad1")
	_, _ = keeper.Verify(ctx, recipient, "bad2")
	_, err := keeper.Verify(ctx, recipient, "bad3")
	if !errors.Is(err, otp.ErrMaxRetriesExceeded) {
		t.Fatalf("expected ErrMaxRetriesExceeded, got %v", err)
	}

	// Even though the token was deleted, cooldown must still block immediate resend
	if err := keeper.Knock(ctx, recipient); !errors.Is(err, otp.ErrCooldownActive) {
		t.Fatalf("expected ErrCooldownActive after token deletion, got %v", err)
	}

	time.Sleep(90 * time.Millisecond)
	if err := keeper.Knock(ctx, recipient); err != nil {
		t.Fatalf("expected Knock to succeed after cooldown expired, got %v", err)
	}
}

func TestKeeper_LockoutSurvivesResendsAndClearsOnSuccess(t *testing.T) {
	store := otp.NewMemoryStore()
	deliverer := &mockDeliverer{}
	keeper := otp.New(store, deliverer, otp.Config{
		CodeLength:       6,
		TTL:              5 * time.Minute,
		MaxRetries:       3,
		Cooldown:         20 * time.Millisecond,
		LockoutThreshold: 3,
		LockoutBase:      60 * time.Millisecond,
		LockoutMax:       240 * time.Millisecond,
		LockoutWindow:    5 * time.Minute,
	})

	ctx := context.Background()
	recipient := "bruteforce@example.com"

	// Round 1: 2 wrong guesses (below per-code MaxRetries=3)
	if err := keeper.Knock(ctx, recipient); err != nil {
		t.Fatalf("round 1 Knock: %v", err)
	}
	_, _ = keeper.Verify(ctx, recipient, "wrong1")
	_, _ = keeper.Verify(ctx, recipient, "wrong2")

	// Wait for cooldown and request a fresh code
	time.Sleep(30 * time.Millisecond)
	if err := keeper.Knock(ctx, recipient); err != nil {
		t.Fatalf("round 2 Knock: %v", err)
	}

	// 1 more wrong guess = 3rd cumulative failure -> triggers lockout even across resends
	_, err := keeper.Verify(ctx, recipient, "wrong3")
	if !errors.Is(err, otp.ErrInvalidCode) {
		t.Fatalf("expected ErrInvalidCode on 3rd cumulative failure, got %v", err)
	}

	// Subsequent Verify and Knock must both return ErrLockedOut
	if ok, err := keeper.Verify(ctx, recipient, deliverer.lastCode); ok || !errors.Is(err, otp.ErrLockedOut) {
		t.Fatalf("expected ErrLockedOut on Verify while locked, got ok=%t err=%v", ok, err)
	}
	if err := keeper.Knock(ctx, recipient); !errors.Is(err, otp.ErrLockedOut) {
		t.Fatalf("expected ErrLockedOut on Knock while locked, got %v", err)
	}

	// Wait for lockout window to pass, then succeed and verify lockout resets
	time.Sleep(70 * time.Millisecond)
	if err := keeper.Knock(ctx, recipient); err != nil {
		t.Fatalf("Knock after lockout expired failed: %v", err)
	}
	if ok, err := keeper.Verify(ctx, recipient, deliverer.lastCode); !ok || err != nil {
		t.Fatalf("Verify after lockout expired failed: ok=%t err=%v", ok, err)
	}
}

func TestKeeper_CodeHashedAtRest(t *testing.T) {
	store := otp.NewMemoryStore()
	deliverer := &mockDeliverer{}
	keeper := otp.New(store, deliverer, otp.Config{
		CodeLength: 6,
		TTL:        5 * time.Minute,
	})

	ctx := context.Background()
	recipient := "hashcheck@example.com"
	if err := keeper.Knock(ctx, recipient); err != nil {
		t.Fatalf("Knock: %v", err)
	}

	meta, err := store.Get(ctx, "token:"+testHashTag(recipient))
	if err != nil {
		t.Fatalf("store.Get: %v", err)
	}
	if meta.Code == deliverer.lastCode {
		t.Fatalf("expected stored OTP code to be hashed, found plaintext %q", meta.Code)
	}
	if len(meta.Code) != 64 {
		t.Fatalf("expected 64-char SHA-256 hex digest, got len=%d (%q)", len(meta.Code), meta.Code)
	}
}

func TestHTTPHandler_LockedOutReturns429(t *testing.T) {
	store := otp.NewMemoryStore()
	deliverer := &mockDeliverer{}
	keeper := otp.New(store, deliverer, otp.Config{
		CodeLength:  6,
		TTL:         5 * time.Minute,
		MaxRetries:  2,
		Cooldown:    -1,
		LockoutBase: 1 * time.Minute,
	})
	h := otp.NewHandler(keeper, nil)

	// Knock + 2 wrong guesses -> locked out
	w1 := httptest.NewRecorder()
	h.Knock(w1, httptest.NewRequest("POST", "/otp", strings.NewReader(`{"email":"lock@example.com"}`)))
	if w1.Code != http.StatusOK {
		t.Fatalf("expected 200 on initial Knock, got %d", w1.Code)
	}
	for range 2 {
		w := httptest.NewRecorder()
		h.Verify(w, httptest.NewRequest("POST", "/verify", strings.NewReader(`{"email":"lock@example.com","code":"000000"}`)))
	}

	// Knock while locked out -> 429 locked_out
	wKnock := httptest.NewRecorder()
	h.Knock(wKnock, httptest.NewRequest("POST", "/otp", strings.NewReader(`{"email":"lock@example.com"}`)))
	if wKnock.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on locked Knock, got %d", wKnock.Code)
	}
	var resp map[string]string
	_ = json.NewDecoder(wKnock.Body).Decode(&resp)
	if resp["error"] != "locked_out" {
		t.Fatalf("expected error=locked_out, got %q", resp["error"])
	}

	// Verify while locked out -> 429 locked_out
	wVerify := httptest.NewRecorder()
	h.Verify(wVerify, httptest.NewRequest("POST", "/verify", strings.NewReader(`{"email":"lock@example.com","code":"123456"}`)))
	if wVerify.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on locked Verify, got %d", wVerify.Code)
	}
}

type failingDeliverer struct {
	failRecipient string
}

func (d *failingDeliverer) Deliver(ctx context.Context, recipient, code string) error {
	if recipient == d.failRecipient {
		return errors.New("delivery failed")
	}
	return nil
}

func TestKeeper_ControlKeyNamespaceIsolation(t *testing.T) {
	store := otp.NewMemoryStore()
	deliverer := &failingDeliverer{failRecipient: "lockout:victim@example.com"}
	keeper := otp.New(store, deliverer, otp.Config{
		CodeLength:       6,
		TTL:              5 * time.Minute,
		MaxRetries:       2,
		Cooldown:         1 * time.Minute,
		LockoutThreshold: 2,
		LockoutBase:      1 * time.Minute,
		LockoutMax:       5 * time.Minute,
	})

	ctx := context.Background()
	victim := "victim@example.com"

	// Lock out victim@example.com (also sets cooldown)
	if err := keeper.Knock(ctx, victim); err != nil {
		t.Fatalf("initial Knock: %v", err)
	}
	_, _ = keeper.Verify(ctx, victim, "000001")
	_, _ = keeper.Verify(ctx, victim, "000002")

	if err := keeper.Knock(ctx, victim); !errors.Is(err, otp.ErrLockedOut) {
		t.Fatalf("expected victim to be locked out, got %v", err)
	}

	// Attacker tries to overwrite/delete victim's lockout and cooldown control keys via prefixed recipients.
	_ = keeper.Knock(ctx, "lockout:"+victim)  // fails delivery -> triggers rollback delete on token:lockout:<victim>
	_ = keeper.Knock(ctx, "cooldown:"+victim) // succeeds -> writes token:cooldown:<victim>

	// Victim must still be locked out and cooldown key must remain intact.
	if err := keeper.Knock(ctx, victim); !errors.Is(err, otp.ErrLockedOut) {
		t.Fatalf("expected victim to remain locked out after prefix-collision attack, got %v", err)
	}
	if _, err := store.Get(ctx, "cooldown:"+testHashTag(victim)); err != nil {
		t.Fatalf("expected victim cooldown control key to remain intact, got %v", err)
	}
	// Distinct recipients differing only by braces must not collide in store keys.
	if err := keeper.Knock(ctx, "{"+victim+"}"); err != nil {
		t.Fatalf("expected distinct brace-wrapped recipient to not collide with victim lockout, got %v", err)
	}
}

type failingStore struct {
	err error
}

func (f *failingStore) Set(context.Context, string, otp.TokenMetadata) error    { return f.err }
func (f *failingStore) Get(context.Context, string) (otp.TokenMetadata, error)  { return otp.TokenMetadata{}, f.err }
func (f *failingStore) IncrementAttempts(context.Context, string) error         { return f.err }
func (f *failingStore) Delete(context.Context, string) error                    { return f.err }

func TestKeeper_FailsClosedOnStoreError(t *testing.T) {
	storeErr := errors.New("redis connection refused")
	keeper := otp.New(&failingStore{err: storeErr}, &mockDeliverer{}, otp.Config{
		CodeLength:  6,
		TTL:         5 * time.Minute,
		MaxRetries:  3,
		Cooldown:    30 * time.Second,
		LockoutBase: time.Minute,
	})

	ctx := context.Background()
	if err := keeper.Knock(ctx, "user@example.com"); !errors.Is(err, storeErr) {
		t.Fatalf("expected Knock to fail closed with store error, got %v", err)
	}
	if ok, err := keeper.Verify(ctx, "user@example.com", "123456"); ok || !errors.Is(err, storeErr) {
		t.Fatalf("expected Verify to fail closed with store error, got ok=%t err=%v", ok, err)
	}
}
