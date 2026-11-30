// Package sqlite provides a concurrency-safe, CGo-free SQLite3 transactional interface
// backed by real SQLite database files on disk using hex-parameterized SQL literals
// and JSON result decoding.
package sqlite

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// DB manages serialized access to a SQLite3 database file.
type DB struct {
	mu     sync.Mutex
	path   string
	bin    string
}

// Open opens (or creates) a SQLite3 database at dbPath and enables WAL journal mode.
func Open(dbPath string) (*DB, error) {
	bin, err := exec.LookPath("sqlite3")
	if err != nil {
		return nil, fmt.Errorf("sqlite3 binary not found in PATH: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, fmt.Errorf("create sqlite parent dir: %w", err)
	}

	db := &DB{
		path: dbPath,
		bin:  bin,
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
	db.mu.Lock()
	defer db.mu.Unlock()

	fullSQL := "PRAGMA busy_timeout=5000;\nPRAGMA foreign_keys=ON;\n" + sqlScript + "\n"
	cmd := exec.Command(db.bin, "-bail", db.path)
	cmd.Stdin = strings.NewReader(fullSQL)
	var stderr bytes.Buffer
	var stdout bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Stdout = &stdout

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		return fmt.Errorf("sqlite exec failed: %s (%w)", msg, err)
	}
	return nil
}

// QueryJSON executes a SELECT query and unmarshals the sqlite3 -json result array into []T.
func QueryJSON[T any](db *DB, query string) ([]T, error) {
	db.mu.Lock()
	defer db.mu.Unlock()

	cmd := exec.Command(db.bin, "-bail", "-json", db.path, query)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("sqlite query failed: %s (%w)", strings.TrimSpace(stderr.String()), err)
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
