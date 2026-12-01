package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/crypto"
	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/sqlite"
)

const fixedNanoTimeFormat = "2006-01-02T15:04:05.000000000Z"

var (
	// ErrSpanNotFound indicates a requested span_id does not exist in otel_spans.
	ErrSpanNotFound = errors.New("otel span not found")
	// ErrTamperedSpan indicates an otel_spans row failed SHA-256 or Ed25519 verification.
	ErrTamperedSpan = errors.New("forensic integrity violation: otel_spans verification failed")
)

// TraceDB stores append-only, Ed25519-signed OpenTelemetry GenAI + DFIR spans in SQLite.
type TraceDB struct {
	db     *sqlite.DB
	signer *crypto.Signer
}

type spanRow struct {
	TraceID        string `json:"trace_id"`
	SpanID         string `json:"span_id"`
	ParentSpanID   string `json:"parent_span_id"`
	Name           string `json:"name"`
	StartTime      string `json:"start_time"`
	EndTime        string `json:"end_time"`
	Status         string `json:"status"`
	TrustLevel     string `json:"trust_level"`
	TaintInherited int    `json:"taint_inherited"`
	SnapshotRef    string `json:"snapshot_ref"`
	AttributesJSON string `json:"attributes_json"`
	SpanHash       string `json:"span_hash"`
	Signature      string `json:"signature"`
}

// NewTraceDB initializes the append-only otel_spans schema and indexes on db.
func NewTraceDB(db *sqlite.DB) (*TraceDB, error) {
	return NewTraceDBWithSigner(db, nil)
}

// NewTraceDBWithSigner initializes otel_spans with SQLite immutability triggers and Ed25519 span signing.
func NewTraceDBWithSigner(db *sqlite.DB, signer *crypto.Signer) (*TraceDB, error) {
	ddl := `
CREATE TABLE IF NOT EXISTS otel_spans (
	span_id         TEXT PRIMARY KEY,
	trace_id        TEXT NOT NULL,
	parent_span_id  TEXT NOT NULL DEFAULT '',
	name            TEXT NOT NULL,
	start_time      TEXT NOT NULL,
	end_time        TEXT NOT NULL,
	status          TEXT NOT NULL DEFAULT 'OK',
	trust_level     TEXT NOT NULL DEFAULT '',
	taint_inherited INTEGER NOT NULL DEFAULT 0,
	snapshot_ref    TEXT NOT NULL DEFAULT '',
	attributes_json TEXT NOT NULL,
	span_hash       TEXT NOT NULL DEFAULT '',
	signature       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_otel_spans_trace_id ON otel_spans(trace_id, start_time);
CREATE INDEX IF NOT EXISTS idx_otel_spans_parent ON otel_spans(parent_span_id);
CREATE INDEX IF NOT EXISTS idx_otel_spans_name ON otel_spans(name);

CREATE TRIGGER IF NOT EXISTS trg_otel_spans_no_update
BEFORE UPDATE ON otel_spans
BEGIN
	SELECT RAISE(ABORT, 'forensic violation: otel_spans is strictly append-only (UPDATE forbidden)');
END;

CREATE TRIGGER IF NOT EXISTS trg_otel_spans_no_delete
BEFORE DELETE ON otel_spans
BEGIN
	SELECT RAISE(ABORT, 'forensic violation: otel_spans is strictly append-only (DELETE forbidden)');
END;
`
	if err := db.Exec(ddl); err != nil {
		return nil, fmt.Errorf("init otel_spans schema: %w", err)
	}
	// Idempotent migrations for stores created before span_hash / signature columns were added.
	if err := db.EnsureColumn("otel_spans", "span_hash", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return nil, fmt.Errorf("migrate otel_spans.span_hash: %w", err)
	}
	if err := db.EnsureColumn("otel_spans", "signature", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return nil, fmt.Errorf("migrate otel_spans.signature: %w", err)
	}
	return &TraceDB{db: db, signer: signer}, nil
}

// RecordSpan inserts a finished OpenTelemetry span into SQLite (implements telemetry.SpanSink).
func (t *TraceDB) RecordSpan(sp schema.Span) error {
	_, err := t.RecordSpans([]schema.Span{sp})
	return err
}

// RecordSpans inserts a batch of OpenTelemetry spans inside a single atomic SQLite transaction.
// Duplicate span_ids are rejected to prevent overwriting existing forensic evidence.
func (t *TraceDB) RecordSpans(spans []schema.Span) (int, error) {
	if t.signer != nil && !t.signer.CanSign() {
		return 0, ErrReadOnlyStore
	}
	if len(spans) == 0 {
		return 0, nil
	}
	var b strings.Builder
	b.WriteString("BEGIN IMMEDIATE;\n")
	for _, sp := range spans {
		if sp.Attributes == nil {
			sp.Attributes = map[string]any{}
		}
		attrBytes, err := json.Marshal(sp.Attributes)
		if err != nil {
			return 0, fmt.Errorf("marshal span attributes: %w", err)
		}
		tainted, _ := sp.TaintInherited()
		endTime := sp.EndTime
		if endTime.IsZero() {
			endTime = sp.StartTime
		}

		startStr := sp.StartTime.UTC().Format(fixedNanoTimeFormat)
		endStr := endTime.UTC().Format(fixedNanoTimeFormat)
		trustStr := string(sp.TrustLevel())
		snapRef := sp.SnapshotRef()
		attrStr := string(attrBytes)

		spanHash := computeSpanHash(
			sp.SpanID, sp.TraceID, sp.ParentSpanID, sp.Name,
			startStr, endStr, sp.Status, trustStr, tainted, snapRef, attrStr,
		)
		sig := ""
		if t.signer != nil && t.signer.CanSign() {
			sig, err = t.signer.SignDetachedString("otel_span", spanHash)
			if err != nil {
				return 0, fmt.Errorf("sign span %s: %w", sp.SpanID, err)
			}
		}

		fmt.Fprintf(&b, `INSERT INTO otel_spans (
			span_id, trace_id, parent_span_id, name, start_time, end_time, status,
			trust_level, taint_inherited, snapshot_ref, attributes_json, span_hash, signature
		) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s);`+"\n",
			sqlite.Text(sp.SpanID),
			sqlite.Text(sp.TraceID),
			sqlite.Text(sp.ParentSpanID),
			sqlite.Text(sp.Name),
			sqlite.Text(startStr),
			sqlite.Text(endStr),
			sqlite.Text(sp.Status),
			sqlite.Text(trustStr),
			sqlite.BoolInt(tainted),
			sqlite.Text(snapRef),
			sqlite.Text(attrStr),
			sqlite.Text(spanHash),
			sqlite.Text(sig),
		)
	}
	b.WriteString("COMMIT;")
	if err := t.db.Exec(b.String()); err != nil {
		return 0, err
	}
	return len(spans), nil
}

// VerifySpans audits every row in otel_spans for SHA-256 content integrity, Ed25519 signatures,
// and intact SQLite append-only immutability triggers.
func (t *TraceDB) VerifySpans() (int, error) {
	if err := verifyImmutabilityTriggers(t.db, "otel_spans", map[string]string{
		"trg_otel_spans_no_update": "BEFORE UPDATE",
		"trg_otel_spans_no_delete": "BEFORE DELETE",
	}); err != nil {
		return 0, fmt.Errorf("%w: %w", ErrTamperedSpan, err)
	}
	rows, err := sqlite.QueryJSON[spanRow](t.db, `SELECT * FROM otel_spans ORDER BY rowid ASC;`)
	if err != nil {
		return 0, err
	}
	trustedPub := ""
	if t.signer != nil {
		trustedPub = t.signer.PublicKeyHex()
	}
	for _, r := range rows {
		expectedHash := computeSpanHash(
			r.SpanID, r.TraceID, r.ParentSpanID, r.Name,
			r.StartTime, r.EndTime, r.Status, r.TrustLevel, r.TaintInherited != 0, r.SnapshotRef, r.AttributesJSON,
		)
		if r.SpanHash != expectedHash {
			return 0, fmt.Errorf("%w on span %s: span_hash mismatch", ErrTamperedSpan, r.SpanID)
		}
		if r.Signature != "" {
			if err := crypto.VerifyDetachedString(r.Signature, "otel_span", r.SpanHash, trustedPub); err != nil {
				return 0, fmt.Errorf("%w on span %s: %w", ErrTamperedSpan, r.SpanID, err)
			}
		} else if t.signer != nil {
			return 0, fmt.Errorf("%w on span %s: missing required ed25519 signature", ErrTamperedSpan, r.SpanID)
		}
	}
	return len(rows), nil
}

func computeSpanHash(
	spanID, traceID, parentSpanID, name, startStr, endStr, status, trustLevel string,
	tainted bool,
	snapshotRef, attrsJSON string,
) string {
	return lengthPrefixedHash("otel_span.v2",
		spanID, traceID, parentSpanID, name, startStr, endStr, status, trustLevel,
		strconv.FormatBool(tainted), snapshotRef, attrsJSON,
	)
}

func lengthPrefixedHash(version string, fields ...string) string {
	var b strings.Builder
	b.WriteString(version)
	for _, f := range fields {
		b.WriteByte('|')
		b.WriteString(strconv.Itoa(len(f)))
		b.WriteByte(':')
		b.WriteString(f)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func verifyImmutabilityTriggers(db *sqlite.DB, tableName string, required map[string]string) error {
	type triggerRow struct {
		Name string `json:"name"`
		SQL  string `json:"sql"`
	}
	query := fmt.Sprintf(
		`SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = %s;`,
		sqlite.Text(tableName),
	)
	rows, err := sqlite.QueryJSON[triggerRow](db, query)
	if err != nil {
		return fmt.Errorf("inspect sqlite_master triggers for %s: %w", tableName, err)
	}
	found := make(map[string]string, len(rows))
	for _, r := range rows {
		found[r.Name] = strings.ToUpper(r.SQL)
	}
	for trigName, expectedOp := range required {
		trigSQL, ok := found[trigName]
		if !ok {
			return fmt.Errorf("missing required immutability trigger %s on %s", trigName, tableName)
		}
		if !strings.Contains(trigSQL, expectedOp) || !strings.Contains(trigSQL, "RAISE(ABORT") {
			return fmt.Errorf("tampered immutability trigger %s on %s", trigName, tableName)
		}
	}
	return nil
}

func escapeLikePrefix(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// GetSpan fetches a single Span by exact span_id (or unambiguous prefix >= 8 chars).
func (t *TraceDB) GetSpan(spanID string) (schema.Span, error) {
	spanID = strings.TrimSpace(spanID)
	query := fmt.Sprintf(`SELECT * FROM otel_spans WHERE span_id = %s LIMIT 1;`, sqlite.Text(spanID))
	rows, err := sqlite.QueryJSON[spanRow](t.db, query)
	if err != nil {
		return schema.Span{}, err
	}
	if len(rows) == 0 && len(spanID) >= 8 {
		likePattern := escapeLikePrefix(spanID) + "%"
		prefixQuery := fmt.Sprintf(
			`SELECT * FROM otel_spans WHERE span_id LIKE %s ESCAPE '\' AND substr(span_id, 1, %d) = %s LIMIT 2;`,
			sqlite.Text(likePattern),
			len([]rune(spanID)),
			sqlite.Text(spanID),
		)
		rows, err = sqlite.QueryJSON[spanRow](t.db, prefixQuery)
		if err != nil {
			return schema.Span{}, err
		}
		if len(rows) > 1 {
			return schema.Span{}, fmt.Errorf("ambiguous span_id prefix %q", spanID)
		}
	}
	if len(rows) == 0 {
		return schema.Span{}, fmt.Errorf("%w: %s", ErrSpanNotFound, spanID)
	}
	return decodeSpanRow(rows[0])
}

// GetTraceSpans fetches all spans belonging to traceID ordered chronologically by start_time.
func (t *TraceDB) GetTraceSpans(traceID string) ([]schema.Span, error) {
	traceID = strings.TrimSpace(traceID)
	query := fmt.Sprintf(`SELECT * FROM otel_spans WHERE trace_id = %s ORDER BY start_time ASC, rowid ASC;`, sqlite.Text(traceID))
	rows, err := sqlite.QueryJSON[spanRow](t.db, query)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 && len(traceID) >= 8 {
		likePattern := escapeLikePrefix(traceID) + "%"
		prefixQuery := fmt.Sprintf(
			`SELECT * FROM otel_spans WHERE trace_id LIKE %s ESCAPE '\' AND substr(trace_id, 1, %d) = %s ORDER BY start_time ASC, rowid ASC;`,
			sqlite.Text(likePattern),
			len([]rune(traceID)),
			sqlite.Text(traceID),
		)
		rows, err = sqlite.QueryJSON[spanRow](t.db, prefixQuery)
		if err != nil {
			return nil, err
		}
		if len(rows) > 1 {
			firstTrace := rows[0].TraceID
			for _, r := range rows[1:] {
				if r.TraceID != firstTrace {
					return nil, fmt.Errorf("ambiguous trace_id prefix %q matched multiple traces", traceID)
				}
			}
		}
	}
	return decodeSpanRows(rows)
}

// GetChildren returns direct child spans whose parent_span_id equals parentSpanID.
func (t *TraceDB) GetChildren(parentSpanID string) ([]schema.Span, error) {
	query := fmt.Sprintf(`SELECT * FROM otel_spans WHERE parent_span_id = %s ORDER BY start_time ASC, rowid ASC;`, sqlite.Text(parentSpanID))
	rows, err := sqlite.QueryJSON[spanRow](t.db, query)
	if err != nil {
		return nil, err
	}
	return decodeSpanRows(rows)
}

// GetSiblings returns all spans sharing the same trace_id and parent_span_id (excluding spanID itself).
func (t *TraceDB) GetSiblings(sp schema.Span) ([]schema.Span, error) {
	query := fmt.Sprintf(
		`SELECT * FROM otel_spans WHERE trace_id = %s AND parent_span_id = %s AND span_id != %s ORDER BY start_time ASC, rowid ASC;`,
		sqlite.Text(sp.TraceID),
		sqlite.Text(sp.ParentSpanID),
		sqlite.Text(sp.SpanID),
	)
	rows, err := sqlite.QueryJSON[spanRow](t.db, query)
	if err != nil {
		return nil, err
	}
	return decodeSpanRows(rows)
}

// GetAncestors walks parent_span_id links upward from sp to the root span (closest parent first).
func (t *TraceDB) GetAncestors(sp schema.Span) ([]schema.Span, error) {
	var ancestors []schema.Span
	visited := map[string]bool{sp.SpanID: true}
	currParent := sp.ParentSpanID
	for currParent != "" && !visited[currParent] {
		visited[currParent] = true
		parent, err := t.GetSpan(currParent)
		if err != nil {
			if errors.Is(err, ErrSpanNotFound) {
				break
			}
			return nil, err
		}
		ancestors = append(ancestors, parent)
		currParent = parent.ParentSpanID
	}
	return ancestors, nil
}

// ListTraceIDs returns distinct trace IDs ordered by earliest span start_time.
func (t *TraceDB) ListTraceIDs() ([]string, error) {
	type traceEntry struct {
		TraceID string `json:"trace_id"`
	}
	rows, err := sqlite.QueryJSON[traceEntry](t.db, `SELECT trace_id FROM otel_spans GROUP BY trace_id ORDER BY MIN(start_time) ASC;`)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.TraceID
	}
	return out, nil
}

func decodeSpanRows(rows []spanRow) ([]schema.Span, error) {
	out := make([]schema.Span, 0, len(rows))
	for _, r := range rows {
		sp, err := decodeSpanRow(r)
		if err != nil {
			return nil, err
		}
		out = append(out, sp)
	}
	return out, nil
}

func decodeSpanRow(r spanRow) (schema.Span, error) {
	startTime, err := time.Parse(time.RFC3339Nano, r.StartTime)
	if err != nil {
		return schema.Span{}, fmt.Errorf("parse span start_time %q: %w", r.StartTime, err)
	}
	endTime, err := time.Parse(time.RFC3339Nano, r.EndTime)
	if err != nil {
		endTime = startTime
	}

	attrs := make(map[string]any)
	if r.AttributesJSON != "" {
		if err := json.Unmarshal([]byte(r.AttributesJSON), &attrs); err != nil {
			return schema.Span{}, fmt.Errorf("unmarshal span attributes for %s: %w", r.SpanID, err)
		}
	}

	return schema.Span{
		TraceID:      r.TraceID,
		SpanID:       r.SpanID,
		ParentSpanID: r.ParentSpanID,
		Name:         r.Name,
		StartTime:    startTime,
		EndTime:      endTime,
		Status:       r.Status,
		Attributes:   attrs,
	}, nil
}
