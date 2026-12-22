package cache

import (
	"context"
	"testing"
	"time"
)

type TestUser struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Admin bool   `json:"admin"`
}

func TestMemoryCache_BasicTypes(t *testing.T) {
	ctx := context.Background()
	c := NewMemory()
	defer c.Close()

	// 1. Test string
	if err := c.Set(ctx, "str_key", "hello world", 1*time.Minute); err != nil {
		t.Fatalf("failed to set string: %v", err)
	}
	var strVal string
	if err := c.Get(ctx, "str_key", &strVal); err != nil {
		t.Fatalf("failed to get string: %v", err)
	}
	if strVal != "hello world" {
		t.Errorf("expected 'hello world', got %q", strVal)
	}

	// 2. Test bool
	if err := c.Set(ctx, "bool_key", true, 1*time.Minute); err != nil {
		t.Fatalf("failed to set bool: %v", err)
	}
	var boolVal bool
	if err := c.Get(ctx, "bool_key", &boolVal); err != nil {
		t.Fatalf("failed to get bool: %v", err)
	}
	if !boolVal {
		t.Errorf("expected true, got %v", boolVal)
	}

	// 3. Test array / tuple: [2]string
	tuple := [2]string{"org-123", "proj-456"}
	if err := c.Set(ctx, "tuple_key", tuple, 1*time.Minute); err != nil {
		t.Fatalf("failed to set tuple: %v", err)
	}
	var tupleVal [2]string
	if err := c.Get(ctx, "tuple_key", &tupleVal); err != nil {
		t.Fatalf("failed to get tuple: %v", err)
	}
	if tupleVal != tuple {
		t.Errorf("expected %v, got %v", tuple, tupleVal)
	}

	// 4. Test struct
	user := TestUser{ID: "usr-1", Name: "Alice", Admin: true}
	if err := c.Set(ctx, "user_key", user, 1*time.Minute); err != nil {
		t.Fatalf("failed to set user struct: %v", err)
	}
	var userVal TestUser
	if err := c.Get(ctx, "user_key", &userVal); err != nil {
		t.Fatalf("failed to get user struct: %v", err)
	}
	if userVal != user {
		t.Errorf("expected %+v, got %+v", user, userVal)
	}

	// 5. Test slice of structs
	users := []TestUser{
		{ID: "usr-1", Name: "Alice"},
		{ID: "usr-2", Name: "Bob"},
	}
	if err := c.Set(ctx, "users_key", users, 1*time.Minute); err != nil {
		t.Fatalf("failed to set users slice: %v", err)
	}
	var usersVal []TestUser
	if err := c.Get(ctx, "users_key", &usersVal); err != nil {
		t.Fatalf("failed to get users slice: %v", err)
	}
	if len(usersVal) != 2 || usersVal[1].Name != "Bob" {
		t.Errorf("unexpected slice result: %+v", usersVal)
	}
}

func TestMemoryCache_DeleteAndNotFound(t *testing.T) {
	ctx := context.Background()
	c := NewMemory()
	defer c.Close()

	var val string
	err := c.Get(ctx, "non_existent", &val)
	if err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	_ = c.Set(ctx, "to_delete", "val", 1*time.Minute)
	if err := c.Delete(ctx, "to_delete"); err != nil {
		t.Fatalf("failed to delete: %v", err)
	}

	err = c.Get(ctx, "to_delete", &val)
	if err != ErrNotFound {
		t.Fatalf("expected ErrNotFound after deletion, got %v", err)
	}
}

func TestMemoryCache_Expiration(t *testing.T) {
	ctx := context.Background()
	c := NewMemory()
	defer c.Close()

	if err := c.Set(ctx, "expiring", "temp", 20*time.Millisecond); err != nil {
		t.Fatalf("failed to set expiring key: %v", err)
	}

	var val string
	if err := c.Get(ctx, "expiring", &val); err != nil || val != "temp" {
		t.Fatalf("expected to read key before expiration, got val=%q, err=%v", val, err)
	}

	time.Sleep(30 * time.Millisecond)

	err := c.Get(ctx, "expiring", &val)
	if err != ErrNotFound {
		t.Fatalf("expected ErrNotFound after expiration, got %v", err)
	}
}

func TestMemoryCache_ActiveSweeper(t *testing.T) {
	ctx := context.Background()
	c := NewMemory(MemoryOptions{SweepInterval: 25 * time.Millisecond})
	defer c.Close()

	_ = c.Set(ctx, "auto_sweep", "data", 10*time.Millisecond)

	time.Sleep(50 * time.Millisecond)

	// Key should have been deleted by background sweeper
	c.mu.Lock()
	_, ok := c.entries["auto_sweep"]
	c.mu.Unlock()
	if ok {
		t.Fatalf("expected key to be swept from internal map")
	}
}

func TestMemoryCache_InvalidDest(t *testing.T) {
	ctx := context.Background()
	c := NewMemory()
	defer c.Close()

	_ = c.Set(ctx, "key", "val", 1*time.Minute)

	// Non-pointer dest
	var nonPtr string
	err := c.Get(ctx, "key", nonPtr)
	if err != ErrInvalidDest {
		t.Fatalf("expected ErrInvalidDest, got %v", err)
	}

	// Nil dest (should succeed as existence check)
	err = c.Get(ctx, "key", nil)
	if err != nil {
		t.Fatalf("expected nil error for nil dest existence check, got %v", err)
	}
}

func TestMemoryCache_MaxEntriesLRUEviction(t *testing.T) {
	ctx := context.Background()
	c := NewMemory(MemoryOptions{MaxEntries: 2})
	defer c.Close()

	_ = c.Set(ctx, "a", "1", time.Minute)
	_ = c.Set(ctx, "b", "2", time.Minute)

	// Touch "a" so "b" becomes LRU
	var v string
	if err := c.Get(ctx, "a", &v); err != nil || v != "1" {
		t.Fatalf("expected a=1, got %q (%v)", v, err)
	}

	// Inserting "c" should evict "b"
	_ = c.Set(ctx, "c", "3", time.Minute)

	if err := c.Get(ctx, "b", &v); err != ErrNotFound {
		t.Fatalf("expected b to be evicted, got %q (%v)", v, err)
	}
	if err := c.Get(ctx, "a", &v); err != nil || v != "1" {
		t.Fatalf("expected a to remain cached, got %q (%v)", v, err)
	}
	if err := c.Get(ctx, "c", &v); err != nil || v != "3" {
		t.Fatalf("expected c to be cached, got %q (%v)", v, err)
	}
}

func TestMemoryCache_NoReferenceAliasing(t *testing.T) {
	ctx := context.Background()
	c := NewMemory()
	defer c.Close()

	// 1. Slice mutation after Set and after Get must not corrupt cached value
	origBytes := []byte("secret-bytes")
	if err := c.Set(ctx, "bytes", origBytes, time.Minute); err != nil {
		t.Fatalf("Set bytes: %v", err)
	}
	origBytes[0] = 'X'

	var got1, got2 []byte
	if err := c.Get(ctx, "bytes", &got1); err != nil {
		t.Fatalf("Get bytes 1: %v", err)
	}
	if string(got1) != "secret-bytes" {
		t.Fatalf("caller mutation after Set leaked into cache: got %q", got1)
	}
	got1[0] = 'Y'

	if err := c.Get(ctx, "bytes", &got2); err != nil {
		t.Fatalf("Get bytes 2: %v", err)
	}
	if string(got2) != "secret-bytes" {
		t.Fatalf("caller mutation after Get leaked into cache: got %q", got2)
	}

	// 2. Map mutation after Set and after Get must not corrupt cached value
	origMap := map[string]string{"role": "viewer"}
	if err := c.Set(ctx, "map", origMap, time.Minute); err != nil {
		t.Fatalf("Set map: %v", err)
	}
	origMap["role"] = "admin"

	var m1, m2 map[string]string
	if err := c.Get(ctx, "map", &m1); err != nil {
		t.Fatalf("Get map 1: %v", err)
	}
	if m1["role"] != "viewer" {
		t.Fatalf("map mutation after Set leaked into cache: %+v", m1)
	}
	m1["role"] = "root"

	if err := c.Get(ctx, "map", &m2); err != nil {
		t.Fatalf("Get map 2: %v", err)
	}
	if m2["role"] != "viewer" {
		t.Fatalf("map mutation after Get leaked into cache: %+v", m2)
	}
}
