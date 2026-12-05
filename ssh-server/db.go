package main

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	_ "github.com/go-sql-driver/mysql"
	_ "modernc.org/sqlite"
)

// openDB opens the panel database READ-ONLY and verifies the connection.
// Supported inputs (SSH_DB_PATH / SQLALCHEMY_DATABASE_URL):
//   - plain filesystem path, e.g. /var/lib/pasarguard/db.sqlite3  -> SQLite (modernc, pure Go, no cgo)
//   - sqlite:///path, sqlite://path, file:...                       -> SQLite
//   - mysql://user:pass@tcp(host:port)/dbname, or a bare MySQL DSN
//     (user:pass@tcp(...)/dbname)                                  -> MySQL/MariaDB
//   - postgres://... / postgresql://...                             -> REJECTED: no pgx
//     driver is compiled in yet. Fails with a clear message instead
//     of silently starting without a database.
func openDB(dsn string) (*sql.DB, error) {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return nil, errors.New("database path/DSN is empty")
	}
	lower := strings.ToLower(trimmed)
	switch {
	case strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://"):
		return nil, errors.New("PostgreSQL DSN is not supported by this build: no PostgreSQL driver is compiled in (add github.com/jackc/pgx/v5 to go.mod and db.go); refusing to start")
	case strings.HasPrefix(lower, "mysql://") || strings.HasPrefix(lower, "mariadb://"):
		// go-sql-driver/mysql DSN: user:pass@tcp(host:port)/dbname?params
		rest := trimmed[strings.Index(trimmed, "://")+3:]
		mysqlDSN := rest
		if !strings.Contains(mysqlDSN, "?") {
			mysqlDSN += "?parseTime=true"
		}
		db, err := sql.Open("mysql", mysqlDSN)
		if err != nil {
			return nil, fmt.Errorf("open MySQL: %w", err)
		}
		if err := db.Ping(); err != nil {
			return nil, fmt.Errorf("ping MySQL: %w", err)
		}
		db.SetMaxOpenConns(4)
		return db, nil
	case strings.Contains(trimmed, "@tcp(") || strings.Contains(trimmed, "@unix("):
		// Bare MySQL DSN as used by SQLAlchemy-style env vars.
		mysqlDSN := trimmed
		if !strings.Contains(mysqlDSN, "?") {
			mysqlDSN += "?parseTime=true"
		}
		db, err := sql.Open("mysql", mysqlDSN)
		if err != nil {
			return nil, fmt.Errorf("open MySQL: %w", err)
		}
		if err := db.Ping(); err != nil {
			return nil, fmt.Errorf("ping MySQL: %w", err)
		}
		db.SetMaxOpenConns(4)
		return db, nil
	default:
		// SQLite (default). Strip sqlite:// / sqlite:/// prefixes and
		// any query string the caller may have attached.
		path := trimmed
		path = strings.TrimPrefix(path, "sqlite:///")
		path = strings.TrimPrefix(path, "sqlite://")
		path = strings.TrimPrefix(path, "sqlite:")
		if i := strings.Index(path, "?"); i >= 0 {
			path = path[:i]
		}
		if strings.HasPrefix(path, "file:") {
			// Caller gave a full file: URI — pass through, but force
			// read-only mode if not already specified.
			uri := path
			if !strings.Contains(uri, "mode=") {
				sep := "?"
				if strings.Contains(uri, "?") {
					sep = "&"
				}
				uri += sep + "mode=ro&cache=shared&_busy_timeout=5000"
			}
			db, err := sql.Open("sqlite", uri)
			if err != nil {
				return nil, fmt.Errorf("open SQLite: %w", err)
			}
			if err := db.Ping(); err != nil {
				return nil, fmt.Errorf("ping SQLite %q: %w", path, err)
			}
			db.SetMaxOpenConns(1)
			return db, nil
		}
		// Plain path. mode=ro + WAL-friendly busy timeout; the panel
		// runs SQLite in WAL mode, so concurrent readers are safe.
		// Note: ":memory:" is accepted for tests.
		uri := "file:" + path + "?mode=ro&cache=shared&_busy_timeout=5000"
		if path == ":memory:" {
			uri = "file::memory:?cache=shared&mode=ro&_busy_timeout=5000"
		}
		db, err := sql.Open("sqlite", uri)
		if err != nil {
			return nil, fmt.Errorf("open SQLite: %w", err)
		}
		if err := db.Ping(); err != nil {
			return nil, fmt.Errorf("ping SQLite %q: %w", path, err)
		}
		db.SetMaxOpenConns(1)
		return db, nil
	}
}
