// Package sqlite provides a concurrency-safe, timeout-bounded, CGo-free SQLite3 transactional
// interface backed by real SQLite database files on disk using hex-parameterized SQL literals
// and JSON result decoding.
package sqlite

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultCommandTimeout = 30 * time.Second
	maxBusyRetries        = 8
)

func isSQLiteBusyError(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "database is locked") ||
		strings.Contains(lower, "database is busy") ||
		strings.Contains(lower, "database table is locked")
}

func waitBusyBackoff(ctx context.Context, attempt int) error {
	delay := time.Duration(15<<attempt) * time.Millisecond
	if delay > 500*time.Millisecond {
		delay = 500 * time.Millisecond
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// DB manages serialized, timeout-bounded access to a SQLite3 database file.
type DB struct {
	mu      sync.Mutex
	path    string
	bin     string
	timeout time.Duration
}

// Open opens (or creates) a SQLite3 database at dbPath and enables WAL journal mode.
func Open(dbPath string) (*DB, error) {
	bin, err := exec.LookPath("sqlite3")
	if err != nil {
		return nil, fmt.Errorf("sqlite3 binary not found in PATH: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		return nil, fmt.Errorf("create sqlite parent dir: %w", err)
	}

	db := &DB{
		path:    dbPath,
		bin:     bin,
		timeout: defaultCommandTimeout,
	}
	if err := db.Exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;"); err != nil {
		return nil, fmt.Errorf("initialize sqlite pragmas: %w", err)
	}
	return db, nil
}

// Path returns the filesystem path of the SQLite database file.
func (db *DB) Path() string {
	return db.path
}

// Exec executes one or more DDL/DML SQL statements atomically under the DB mutex.
func (db *DB) Exec(sqlScript string) error {
	ctx, cancel := context.WithTimeout(context.Background(), db.timeout)
	defer cancel()
	return db.ExecContext(ctx, sqlScript)
}

// ExecContext executes one or more DDL/DML SQL statements respecting ctx cancellation/deadlines.
func (db *DB) ExecContext(ctx context.Context, sqlScript string) error {
	db.mu.Lock()
	defer db.mu.Unlock()

	fullSQL := "PRAGMA busy_timeout=10000;\nPRAGMA foreign_keys=ON;\n" + sqlScript + "\n"
	for attempt := range maxBusyRetries {
		cmd := exec.CommandContext(ctx, db.bin, "-bail", "-cmd", ".timeout 10000", db.path)
		cmd.Stdin = strings.NewReader(fullSQL)
		var stderr bytes.Buffer
		var stdout bytes.Buffer
		cmd.Stderr = &stderr
		cmd.Stdout = &stdout

		err := cmd.Run()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return fmt.Errorf("sqlite exec cancelled/timed out: %w", ctx.Err())
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if isSQLiteBusyError(msg) && attempt < maxBusyRetries-1 {
			if waitErr := waitBusyBackoff(ctx, attempt); waitErr != nil {
				return fmt.Errorf("sqlite exec cancelled/timed out: %w", waitErr)
			}
			continue
		}
		return fmt.Errorf("sqlite exec failed: %s (%w)", msg, err)
	}
	return nil
}

// QueryJSON executes a SELECT query and unmarshals the sqlite3 -json result array into []T.
func QueryJSON[T any](db *DB, query string) ([]T, error) {
	ctx, cancel := context.WithTimeout(context.Background(), db.timeout)
	defer cancel()
	return QueryJSONContext[T](ctx, db, query)
}

// QueryJSONContext executes a SELECT query respecting ctx cancellation/deadlines.
func QueryJSONContext[T any](ctx context.Context, db *DB, query string) ([]T, error) {
	db.mu.Lock()
	defer db.mu.Unlock()

	for attempt := range maxBusyRetries {
		cmd := exec.CommandContext(ctx, db.bin, "-bail", "-cmd", ".timeout 10000", "-json", db.path, query)
		var stdout bytes.Buffer
		var stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr

		err := cmd.Run()
		if err != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("sqlite query cancelled/timed out: %w", ctx.Err())
			}
			msg := strings.TrimSpace(stderr.String())
			if isSQLiteBusyError(msg) && attempt < maxBusyRetries-1 {
				if waitErr := waitBusyBackoff(ctx, attempt); waitErr != nil {
					return nil, fmt.Errorf("sqlite query cancelled/timed out: %w", waitErr)
				}
				continue
			}
			return nil, fmt.Errorf("sqlite query failed: %s (%w)", msg, err)
		}

		raw := bytes.TrimSpace(stdout.Bytes())
		if len(raw) == 0 {
			return nil, nil
		}

		var rows []T
		if err := json.Unmarshal(raw, &rows); err != nil {
			return nil, fmt.Errorf("decode sqlite json output: %w", err)
		}
		return rows, nil
	}
	return nil, nil
}

// IntegrityCheck runs SQLite's PRAGMA quick_check to detect B-tree or page corruption.
func (db *DB) IntegrityCheck() error {
	type checkRow struct {
		QuickCheck string `json:"quick_check"`
	}
	rows, err := QueryJSON[checkRow](db, "PRAGMA quick_check;")
	if err != nil {
		return err
	}
	if len(rows) == 0 || !strings.EqualFold(rows[0].QuickCheck, "ok") {
		return fmt.Errorf("sqlite integrity check failed: %+v", rows)
	}
	return nil
}

// EnsureColumn idempotently adds colName (colDef) to table if missing (safe schema migration).
func (db *DB) EnsureColumn(table, colName, colDef string) error {
	type colInfo struct {
		Name string `json:"name"`
	}
	cols, err := QueryJSON[colInfo](db, fmt.Sprintf("PRAGMA table_info(%s);", table))
	if err != nil {
		return err
	}
	for _, c := range cols {
		if strings.EqualFold(c.Name, colName) {
			return nil
		}
	}
	return db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s;", table, colName, colDef))
}

// Text encodes an arbitrary UTF-8 Go string as CAST(X'<hex>' AS TEXT), which is 100% immune
// to SQL injection, embedded quotes, newlines, and control characters.
func Text(s string) string {
	if s == "" {
		return "''"
	}
	return "CAST(X'" + hex.EncodeToString([]byte(s)) + "' AS TEXT)"
}

// NullableText returns SQL NULL if s is empty, otherwise Text(s).
func NullableText(s string) string {
	if s == "" {
		return "NULL"
	}
	return Text(s)
}

// BoolInt encodes a Go bool as SQLite integer 1 or 0.
func BoolInt(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// Int64 formats an int64 literal for SQLite.
func Int64(v int64) string {
	return strconv.FormatInt(v, 10)
}

// Float64 formats a float64 literal for SQLite.
func Float64(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}
