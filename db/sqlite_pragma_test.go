package db_test

import (
	"path/filepath"
	"testing"

	"github.com/v-e-r-n/quikstop/db"
)

func TestSQLitePragmasPersistedAcrossQueries(t *testing.T) {
	conn, err := db.Connect(filepath.Join(t.TempDir(), "pragmas.db"))
	if err != nil {
		t.Fatalf("db.Connect: %v", err)
	}
	defer conn.Close()

	var fk int
	if err := conn.QueryRow("PRAGMA foreign_keys;").Scan(&fk); err != nil {
		t.Fatalf("query foreign_keys: %v", err)
	}
	if fk != 1 {
		t.Fatalf("expected foreign_keys=1, got %d", fk)
	}

	var busyTimeout int
	if err := conn.QueryRow("PRAGMA busy_timeout;").Scan(&busyTimeout); err != nil {
		t.Fatalf("query busy_timeout: %v", err)
	}
	if busyTimeout != 5000 {
		t.Fatalf("expected busy_timeout=5000, got %d", busyTimeout)
	}
}
