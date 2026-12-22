package db

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

const (
	defaultPGMaxOpenConns = 15
	defaultPGMaxIdleConns = 15
	defaultPGMaxLifetime  = 30 * time.Minute
	defaultPGMaxIdleTime  = 5 * time.Minute
	defaultConnectTimeout = 15 * time.Second
	defaultMigrateTimeout = 5 * time.Minute
)

// DB wraps standard library database/sql connection pool and embeds the Binder interface.
type DB struct {
	*sql.DB
	Binder
	dialect Dialect
}

// Connect opens a connection pool to the database using a bounded default timeout (15s).
func Connect(connStr string) (*DB, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultConnectTimeout)
	defer cancel()
	return ConnectContext(ctx, connStr)
}

// ConnectContext opens a connection pool to the database, inferring PostgreSQL vs SQLite3
// case-insensitively from the DSN scheme and applying SQLite PRAGMAs via DSN parameters so
// they persist across connection recycling.
func ConnectContext(ctx context.Context, connStr string) (*DB, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	trimmed := strings.TrimSpace(connStr)
	lower := strings.ToLower(trimmed)

	dialect := DialectSQLite3
	dsn := trimmed

	switch {
	case strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://"):
		dialect = DialectPostgres
		dsn = trimmed
	case strings.HasPrefix(lower, "sqlite://"):
		dialect = DialectSQLite3
		dsn = trimmed[len("sqlite://"):]
	default:
		dialect = DialectSQLite3
		dsn = trimmed
	}

	driver := "sqlite"
	if dialect == DialectPostgres {
		driver = "pgx"
	} else if dsn != "" && dsn != ":memory:" {
		// Append each default SQLite PRAGMA individually unless already present in DSN so
		// every new/recycled connection inherits foreign_keys, busy_timeout, and WAL.
		lowerDSN := strings.ToLower(dsn)
		var missing []string
		if !strings.Contains(lowerDSN, "foreign_keys") {
			missing = append(missing, "_pragma=foreign_keys(1)")
		}
		if !strings.Contains(lowerDSN, "busy_timeout") {
			missing = append(missing, "_pragma=busy_timeout(5000)")
		}
		if !strings.Contains(lowerDSN, "journal_mode") {
			missing = append(missing, "_pragma=journal_mode(WAL)")
		}
		if len(missing) > 0 {
			sep := "?"
			if strings.Contains(dsn, "?") {
				sep = "&"
			}
			dsn = dsn + sep + strings.Join(missing, "&")
		}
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

	if err := dbConn.PingContext(ctx); err != nil {
		dbConn.Close()
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	// SQLite-specific optimizations
	if driver == "sqlite" {
		// Pin SQLite to a single connection so connection-scoped PRAGMAs (foreign_keys,
		// busy_timeout) apply consistently to every query and concurrent writers serialize cleanly.
		dbConn.SetMaxOpenConns(1)
		dbConn.SetMaxIdleConns(1)

		if _, err := dbConn.ExecContext(ctx, "PRAGMA journal_mode=WAL;"); err != nil {
			dbConn.Close()
			return nil, fmt.Errorf("failed to configure SQLite journal_mode WAL: %w", err)
		}
		if _, err := dbConn.ExecContext(ctx, "PRAGMA foreign_keys = ON;"); err != nil {
			dbConn.Close()
			return nil, fmt.Errorf("failed to configure SQLite foreign_keys: %w", err)
		}
		if _, err := dbConn.ExecContext(ctx, "PRAGMA busy_timeout = 5000;"); err != nil {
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

// Migrate runs database migrations using a bounded default timeout (5m).
func (d *DB) Migrate(embedFS fs.FS, dir string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultMigrateTimeout)
	defer cancel()
	return d.MigrateContext(ctx, embedFS, dir)
}

// MigrateContext runs database migrations under ctx using the provided embedded FS and folder.
// On PostgreSQL, a Goose session advisory lock serializes concurrent migrations across replicas.
func (d *DB) MigrateContext(ctx context.Context, embedFS fs.FS, dir string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	migrationsFS := embedFS
	if dir != "" && dir != "." {
		sub, err := fs.Sub(embedFS, dir)
		if err != nil {
			return fmt.Errorf("failed to open migrations directory %q: %w", dir, err)
		}
		migrationsFS = sub
	}

	dialect := goose.DialectSQLite3
	var opts []goose.ProviderOption
	if d.dialect == DialectPostgres {
		dialect = goose.DialectPostgres
		locker, err := lock.NewPostgresSessionLocker()
		if err != nil {
			return fmt.Errorf("failed to create postgres session locker: %w", err)
		}
		opts = append(opts, goose.WithSessionLocker(locker))
	}

	provider, err := goose.NewProvider(dialect, d.DB, migrationsFS, opts...)
	if err != nil {
		return fmt.Errorf("failed to initialize goose migration provider: %w", err)
	}

	if _, err := provider.Up(ctx); err != nil {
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
