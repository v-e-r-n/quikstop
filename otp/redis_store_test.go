package otp_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/v-e-r-n/quikstop/otp"
)

func TestOpenStore_Schemes(t *testing.T) {
	// Empty and memory:// return atomic memoryStore
	for _, dsn := range []string{"", "memory://", "memory://local"} {
		store, err := otp.OpenStore(dsn, "test:")
		if err != nil {
			t.Fatalf("OpenStore(%q) unexpected error: %v", dsn, err)
		}
		if _, ok := store.(otp.AtomicVerifier); !ok {
			t.Fatalf("OpenStore(%q) store does not implement AtomicVerifier", dsn)
		}
	}

	// redis://, rediss://, valkey://, valkeys:// return RedisStore implementing AtomicVerifier
	for _, dsn := range []string{
		"redis://localhost:6379/0",
		"rediss://localhost:6379/1",
		"valkey://localhost:6379/0",
		"valkeys://localhost:6379/2",
	} {
		store, err := otp.OpenStore(dsn, "platform:otp:")
		if err != nil {
			t.Fatalf("OpenStore(%q) unexpected error: %v", dsn, err)
		}
		rs, ok := store.(*otp.RedisStore)
		if !ok {
			t.Fatalf("OpenStore(%q) expected *otp.RedisStore, got %T", dsn, store)
		}
		if _, ok := store.(otp.AtomicVerifier); !ok {
			t.Fatalf("OpenStore(%q) RedisStore does not implement AtomicVerifier", dsn)
		}
		if err := rs.Close(); err != nil {
			t.Fatalf("RedisStore.Close(%q): %v", dsn, err)
		}
	}

	// Unsupported and invalid schemes fail cleanly
	for _, bad := range []string{"postgres://localhost/db", "memcached://localhost:11211", "not-a-dsn"} {
		if _, err := otp.OpenStore(bad, "test:"); err == nil {
			t.Fatalf("OpenStore(%q) expected error, got nil", bad)
		}
	}
}

func TestRedisStore_Integration_FlowAndAtomicVerify(t *testing.T) {
	dsn := os.Getenv("TEST_VALKEY_URL")
	if dsn == "" {
		t.Skip("TEST_VALKEY_URL not set; skipping Valkey integration test")
	}

	prefix := fmt.Sprintf("quikstop:test:otp:%d:", time.Now().UnixNano())
	rs, err := otp.NewRedisStoreFromURL(dsn, prefix)
	if err != nil {
		t.Fatalf("NewRedisStoreFromURL: %v", err)
	}
	t.Cleanup(func() { _ = rs.Close() })

	ctx := context.Background()
	deliverer := &mockDeliverer{}
	keeper := otp.New(rs, deliverer, otp.Config{
		CodeLength:       6,
		TTL:              2 * time.Minute,
		MaxRetries:       3,
		Cooldown:         50 * time.Millisecond,
		LockoutThreshold: 3,
		LockoutBase:      100 * time.Millisecond,
		LockoutMax:       500 * time.Millisecond,
	})

	// 1. Knock stores hashed code and Verify consumes it atomically once under concurrency
	r1 := "atomic-valkey@example.com"
	t.Cleanup(func() { _ = rs.Delete(ctx, r1) })

	if err := keeper.Knock(ctx, r1); err != nil {
		t.Fatalf("Knock: %v", err)
	}
	code := deliverer.lastCode
	meta, err := rs.Get(ctx, r1)
	if err != nil {
		t.Fatalf("rs.Get: %v", err)
	}
	if meta.Code == code || len(meta.Code) != 64 {
		t.Fatalf("expected 64-char hashed code in Valkey, got %q", meta.Code)
	}

	var successes atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := keeper.Verify(ctx, r1, code); ok && err == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := successes.Load(); got != 1 {
		t.Fatalf("expected atomic Lua verify to succeed exactly once under concurrency, got %d", got)
	}

	// 2. Max retries + lockout survives deletion across Valkey
	r2 := "lockout-valkey@example.com"
	t.Cleanup(func() {
		_ = rs.Delete(ctx, r2)
		_ = rs.Delete(ctx, "cooldown:"+r2)
		_ = rs.Delete(ctx, "lockout:"+r2)
	})

	if err := keeper.Knock(ctx, r2); err != nil {
		t.Fatalf("Knock r2: %v", err)
	}
	if _, err := keeper.Verify(ctx, r2, "000001"); !errors.Is(err, otp.ErrInvalidCode) {
		t.Fatalf("attempt 1: expected ErrInvalidCode, got %v", err)
	}
	if _, err := keeper.Verify(ctx, r2, "000002"); !errors.Is(err, otp.ErrInvalidCode) {
		t.Fatalf("attempt 2: expected ErrInvalidCode, got %v", err)
	}
	if _, err := keeper.Verify(ctx, r2, "000003"); !errors.Is(err, otp.ErrMaxRetriesExceeded) {
		t.Fatalf("attempt 3: expected ErrMaxRetriesExceeded, got %v", err)
	}
	if err := keeper.Knock(ctx, r2); !errors.Is(err, otp.ErrLockedOut) {
		t.Fatalf("expected ErrLockedOut on immediate re-Knock in Valkey, got %v", err)
	}

	// 3. Direct IncrementAttempts & Delete
	r3 := "direct-valkey@example.com"
	t.Cleanup(func() { _ = rs.Delete(ctx, r3) })
	if err := rs.Set(ctx, r3, otp.TokenMetadata{
		Code:      "hash",
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(1 * time.Minute),
	}); err != nil {
		t.Fatalf("rs.Set: %v", err)
	}
	if err := rs.IncrementAttempts(ctx, r3); err != nil {
		t.Fatalf("rs.IncrementAttempts: %v", err)
	}
	gotMeta, err := rs.Get(ctx, r3)
	if err != nil || gotMeta.Attempts != 1 {
		t.Fatalf("expected attempts=1, got %d (err=%v)", gotMeta.Attempts, err)
	}
	if err := rs.Delete(ctx, r3); err != nil {
		t.Fatalf("rs.Delete: %v", err)
	}
	if _, err := rs.Get(ctx, r3); !errors.Is(err, otp.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after Delete, got %v", err)
	}
}
