package db

import (
	"database/sql"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pressly/goose/v3"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

const (
	defaultPGMaxOpenConns = 15
	defaultPGMaxIdleConns = 15
	defaultPGMaxLifetime  = 30 * time.Minute
	defaultPGMaxIdleTime  = 5 * time.Minute
)

// DB wraps standard library database/sql connection pool and embeds the Binder interface.
type DB struct {
	*sql.DB
	Binder
	dialect Dialect
}

// Connect opens a connection pool to the database. It automatically infers the database
// dialect (PostgreSQL vs SQLite3) based on the schema prefix of the connection string.
// It also sets up SQLite-specific performance tuning like WAL and foreign keys.
func Connect(connStr string) (*DB, error) {
	dialect := DialectSQLite3
	dsn := connStr

	// Detect Postgres scheme
	if strings.HasPrefix(connStr, "postgres://") || strings.HasPrefix(connStr, "postgresql://") {
		dialect = DialectPostgres
		dsn = connStr // Postgres expects the full URL DSN

	// Detect explicit SQLite scheme
	} else if strings.HasPrefix(connStr, "sqlite://") {
		dialect = DialectSQLite3
		dsn = strings.TrimPrefix(connStr, "sqlite://")

	// Fallback to SQLite by default (e.g. raw file path or ":memory:")
	} else {
		dialect = DialectSQLite3
		dsn = connStr
	}

	driver := "sqlite"
	if dialect == DialectPostgres {
		driver = "pgx"
	}

	dbConn, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open database connection: %w", err)
	}

	// Configure connection pooling for PostgreSQL (sane defaults with env overrides)
	if dialect == DialectPostgres {
		maxOpen, maxIdle := resolvePGPoolLimits()
		dbConn.SetMaxOpenConns(maxOpen)
		dbConn.SetMaxIdleConns(maxIdle)
		dbConn.SetConnMaxLifetime(defaultPGMaxLifetime)
		dbConn.SetConnMaxIdleTime(defaultPGMaxIdleTime)
	}

	if err := dbConn.Ping(); err != nil {
		dbConn.Close()
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	// SQLite-specific optimizations
	if driver == "sqlite" {
		// Pin SQLite to a single connection so connection-scoped PRAGMAs (foreign_keys,
		// busy_timeout) apply consistently to every query and concurrent writers serialize cleanly.
		dbConn.SetMaxOpenConns(1)
		dbConn.SetMaxIdleConns(1)

		// Enable Write-Ahead Logging (WAL) for high concurrency
		if _, err := dbConn.Exec("PRAGMA journal_mode=WAL;"); err != nil {
			dbConn.Close()
			return nil, fmt.Errorf("failed to configure SQLite journal_mode WAL: %w", err)
		}
		// Enforce Foreign Keys constraints
		if _, err := dbConn.Exec("PRAGMA foreign_keys = ON;"); err != nil {
			dbConn.Close()
			return nil, fmt.Errorf("failed to configure SQLite foreign_keys: %w", err)
		}
		// Wait up to 5s on lock contention instead of failing immediately with SQLITE_BUSY
		if _, err := dbConn.Exec("PRAGMA busy_timeout = 5000;"); err != nil {
			dbConn.Close()
			return nil, fmt.Errorf("failed to configure SQLite busy_timeout: %w", err)
		}
	}

	return &DB{
		DB:      dbConn,
		Binder:  newBinder(dialect),
		dialect: dialect,
	}, nil
}

var migrateMu sync.Mutex

// Migrate runs database migrations using the provided embedded file system and target folder.
func (d *DB) Migrate(embedFS fs.FS, dir string) error {
	migrateMu.Lock()
	defer migrateMu.Unlock()

	dialectName := "sqlite3"
	if d.dialect == DialectPostgres {
		dialectName = "postgres"
	}

	goose.SetBaseFS(embedFS)
	if err := goose.SetDialect(dialectName); err != nil {
		return fmt.Errorf("failed to set goose dialect: %w", err)
	}

	if err := goose.Up(d.DB, dir); err != nil {
		return fmt.Errorf("failed to run migrations: %w", err)
	}

	return nil
}

func envPositiveInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

// resolvePGPoolLimits computes the PostgreSQL MaxOpenConns and MaxIdleConns
// from DB_MAX_OPEN_CONNS / DB_MAX_IDLE_CONNS with safe defaults.
func resolvePGPoolLimits() (maxOpen, maxIdle int) {
	maxOpen = envPositiveInt("DB_MAX_OPEN_CONNS", defaultPGMaxOpenConns)
	maxIdle = envPositiveInt("DB_MAX_IDLE_CONNS", defaultPGMaxIdleConns)
	if maxIdle > maxOpen {
		maxIdle = maxOpen
	}
	return maxOpen, maxIdle
}
