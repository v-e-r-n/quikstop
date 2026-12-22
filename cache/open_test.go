package cache

import (
	"context"
	"testing"
	"time"
)

func TestOpen_Typed(t *testing.T) {
	ctx := context.Background()
	c, err := Open[string]("memory://")
	if err != nil {
		t.Fatalf("expected nil err for Open[string], got %v", err)
	}
	defer c.Close()

	if err := c.Set(ctx, "k1", "v1", 1*time.Minute); err != nil {
		t.Fatalf("failed to set: %v", err)
	}

	got, err := c.Get(ctx, "k1")
	if err != nil || got != "v1" {
		t.Fatalf("expected 'v1', got %q (err=%v)", got, err)
	}
}

func TestOpenUniversal_Schemes(t *testing.T) {
	// 1. Memory fallback
	c, err := OpenUniversal("")
	if err != nil {
		t.Fatalf("expected nil err for empty DSN, got %v", err)
	}
	if _, ok := c.(*MemoryCache); !ok {
		t.Errorf("expected *MemoryCache, got %T", c)
	}
	_ = c.Close()

	// 2. Explicit memory://
	c, err = OpenUniversal("memory://")
	if err != nil {
		t.Fatalf("expected nil err for memory://, got %v", err)
	}
	if _, ok := c.(*MemoryCache); !ok {
		t.Errorf("expected *MemoryCache, got %T", c)
	}
	_ = c.Close()

	// 3. Redis & Valkey scheme parsing
	for _, dsn := range []string{"redis://localhost:6379/0", "valkey://localhost:6379/0", "valkeys://localhost:6379/1"} {
		c, err = OpenUniversal(dsn)
		if err != nil {
			t.Fatalf("expected nil err for valid DSN %q, got %v", dsn, err)
		}
		if _, ok := c.(*RedisCache); !ok {
			t.Errorf("expected *RedisCache for %q, got %T", dsn, c)
		}
		_ = c.Close()
	}

	// 4. Unsupported scheme
	_, err = OpenUniversal("unknown://localhost")
	if err == nil {
		t.Fatalf("expected error for unsupported scheme, got nil")
	}
}
