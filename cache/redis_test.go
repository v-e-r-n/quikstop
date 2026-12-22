package cache

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestRedisCache_Integration_BasicAndTyped(t *testing.T) {
	dsn := os.Getenv("TEST_VALKEY_URL")
	if dsn == "" {
		t.Skip("TEST_VALKEY_URL not set; skipping Valkey integration test")
	}

	type payload struct {
		Name  string `json:"name"`
		Count int    `json:"count"`
	}

	c, err := Open[payload](dsn)
	if err != nil {
		t.Fatalf("Open(%q): %v", dsn, err)
	}
	t.Cleanup(func() { _ = c.Close() })

	ctx := context.Background()
	key := fmt.Sprintf("quikstop:test:cache:%d", time.Now().UnixNano())
	t.Cleanup(func() { _ = c.Delete(ctx, key) })

	if _, err := c.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing key, got %v", err)
	}

	want := payload{Name: "vern", Count: 42}
	if err := c.Set(ctx, key, want, 30*time.Second); err != nil {
		t.Fatalf("Set: %v", err)
	}

	got, err := c.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	if err := c.Delete(ctx, key); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := c.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after Delete, got %v", err)
	}
}
