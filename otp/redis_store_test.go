package otp_test

import (
	"testing"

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
