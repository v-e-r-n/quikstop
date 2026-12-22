package cache

import (
	"context"
	"testing"
	"time"
)

type Profile struct {
	Username string `json:"username"`
	Age      int    `json:"age"`
}

func TestTypedCache_Basic(t *testing.T) {
	ctx := context.Background()
	raw := NewMemory()
	tc := Typed[Profile](raw)
	defer tc.Close()

	p := Profile{Username: "johndoe", Age: 30}
	if err := tc.Set(ctx, "user:1", p, 1*time.Minute); err != nil {
		t.Fatalf("failed to set: %v", err)
	}

	got, err := tc.Get(ctx, "user:1")
	if err != nil {
		t.Fatalf("failed to get: %v", err)
	}
	if got != p {
		t.Errorf("expected %+v, got %+v", p, got)
	}

	if err := tc.Delete(ctx, "user:1"); err != nil {
		t.Fatalf("failed to delete: %v", err)
	}

	_, err = tc.Get(ctx, "user:1")
	if err != ErrNotFound {
		t.Fatalf("expected ErrNotFound after deletion, got %v", err)
	}
}

func TestOpenTyped(t *testing.T) {
	ctx := context.Background()
	tc, err := Open[string]("memory://")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer tc.Close()

	if err := tc.Set(ctx, "greet", "hello generic", 1*time.Minute); err != nil {
		t.Fatalf("failed to set: %v", err)
	}

	val, err := tc.Get(ctx, "greet")
	if err != nil || val != "hello generic" {
		t.Fatalf("expected 'hello generic', got %q (err=%v)", val, err)
	}
}
