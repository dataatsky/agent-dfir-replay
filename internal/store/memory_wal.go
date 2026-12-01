package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/crypto"
	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/sqlite"
)

const genesisWALHash = "0000000000000000000000000000000000000000000000000000000000000000"

var (
	// ErrMemoryWALNotFound indicates a memory_id has no entries in the provenance ledger.
	ErrMemoryWALNotFound = errors.New("memory_id not found in memory_wal")
	// ErrTamperedWALChain indicates a cryptographic hash-chain or Ed25519 signature break in memory_wal.
	ErrTamperedWALChain = errors.New("forensic integrity violation: memory_wal hash chain or signature broken")
)

// MemoryWAL implements an append-only SQLite provenance ledger with database-level immutability
// triggers, SHA-256 cryptographic hash chaining, and optional Ed25519 non-repudiation signatures.
type MemoryWAL struct {
	mu     sync.Mutex
	db     *sqlite.DB
	signer *crypto.Signer
}

type walRow struct {
	SeqID             int64  `json:"seq_id"`
	MemoryID          string `json:"memory_id"`
	Operation         string `json:"operation"`
	Timestamp         string `json:"timestamp"`
	OriginTraceID     string `json:"origin_trace_id"`
	OriginSpanID      string `json:"origin_span_id"`
	Principal         string `json:"principal"`
	SourceURI         string `json:"source_uri"`
	DocumentVersion   string `json:"document_version"`
	TrustLevel        string `json:"trust_level"`
	ContentSHA256     string `json:"content_sha256"`
	PrevContentSHA256 string `json:"prev_content_sha256"`
	ContentPreview    string `json:"content_preview"`
	ContentFull       string `json:"content_full"`
	PrevWALHash       string `json:"prev_wal_hash"`
	WALHash           string `json:"wal_hash"`
	Signature         string `json:"signature"`
}

// NewMemoryWAL initializes the append-only memory_wal table and protective SQLite triggers.
func NewMemoryWAL(db *sqlite.DB) (*MemoryWAL, error) {
	return NewMemoryWALWithSigner(db, nil)
}

// NewMemoryWALWithSigner initializes MemoryWAL and signs every appended record with signer (if non-nil).
func NewMemoryWALWithSigner(db *sqlite.DB, signer *crypto.Signer) (*MemoryWAL, error) {
	ddl := `
CREATE TABLE IF NOT EXISTS memory_wal (
	seq_id              INTEGER PRIMARY KEY AUTOINCREMENT,
	memory_id           TEXT NOT NULL,
	operation           TEXT NOT NULL CHECK(operation IN ('INSERT', 'UPDATE', 'DELETE')),
	timestamp           TEXT NOT NULL,
	origin_trace_id     TEXT NOT NULL,
	origin_span_id      TEXT NOT NULL,
	principal           TEXT NOT NULL DEFAULT '',
	source_uri          TEXT NOT NULL,
	document_version    TEXT NOT NULL DEFAULT 'v1',
	trust_level         TEXT NOT NULL,
	content_sha256      TEXT NOT NULL,
	prev_content_sha256 TEXT NOT NULL DEFAULT '',
	content_preview     TEXT NOT NULL,
	content_full        TEXT NOT NULL,
	prev_wal_hash       TEXT NOT NULL,
	wal_hash            TEXT NOT NULL,
	signature           TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_memory_wal_mem_id ON memory_wal(memory_id, seq_id);
CREATE INDEX IF NOT EXISTS idx_memory_wal_origin_trace ON memory_wal(origin_trace_id);

CREATE TRIGGER IF NOT EXISTS trg_memory_wal_no_update
BEFORE UPDATE ON memory_wal
BEGIN
	SELECT RAISE(ABORT, 'forensic violation: memory_wal is strictly append-only (UPDATE forbidden)');
END;

CREATE TRIGGER IF NOT EXISTS trg_memory_wal_no_delete
BEFORE DELETE ON memory_wal
BEGIN
	SELECT RAISE(ABORT, 'forensic violation: memory_wal is strictly append-only (DELETE forbidden)');
END;
`
	if err := db.Exec(ddl); err != nil {
		return nil, fmt.Errorf("init memory_wal schema: %w", err)
	}
	if err := db.EnsureColumn("memory_wal", "signature", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return nil, fmt.Errorf("migrate memory_wal.signature: %w", err)
	}
	return &MemoryWAL{db: db, signer: signer}, nil
}

// WALAppendInput specifies the fields needed to record a new memory mutation.
type WALAppendInput struct {
	MemoryID        string
	Operation       schema.WALOperation
	Timestamp       time.Time
	OriginTraceID   string
	OriginSpanID    string
	Principal       string
	SourceURI       string
	DocumentVersion string
	TrustLevel      schema.TrustLevel
	Content         string
}

// Append writes a new immutable provenance record to the Memory WAL, chaining onto the previous entry hash
// and attaching an Ed25519 signature over wal_hash if a Signer is configured.
func (w *MemoryWAL) Append(in WALAppendInput) (schema.MemoryWALRecord, error) {
	if w.signer != nil && !w.signer.CanSign() {
		return schema.MemoryWALRecord{}, ErrReadOnlyStore
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	if in.Operation == "" {
		in.Operation = schema.WALInsert
	}
	if in.Timestamp.IsZero() {
		in.Timestamp = time.Now().UTC()
	} else {
		in.Timestamp = in.Timestamp.UTC()
	}
	if in.DocumentVersion == "" {
		in.DocumentVersion = "v1"
	}

	const maxAppendRetries = 12
	var lastErr error
	for attempt := 0; attempt < maxAppendRetries; attempt++ {
		prevWALHash := genesisWALHash
		lastRows, err := sqlite.QueryJSON[walRow](w.db, `SELECT * FROM memory_wal ORDER BY seq_id DESC LIMIT 1;`)
		if err != nil {
			lastErr = err
			time.Sleep(time.Duration(10*(attempt+1)) * time.Millisecond)
			continue
		}
		var nextSeq int64 = 1
		if len(lastRows) > 0 {
			prevWALHash = lastRows[0].WALHash
			nextSeq = lastRows[0].SeqID + 1
		}

		prevContentSHA := ""
		memRows, err := sqlite.QueryJSON[walRow](
			w.db,
			fmt.Sprintf(`SELECT * FROM memory_wal WHERE memory_id = %s ORDER BY seq_id DESC LIMIT 1;`, sqlite.Text(in.MemoryID)),
		)
		if err != nil {
			lastErr = err
			time.Sleep(time.Duration(10*(attempt+1)) * time.Millisecond)
			continue
		}
		if len(memRows) > 0 {
			prevContentSHA = memRows[0].ContentSHA256
		}

		contentSum := sha256.Sum256([]byte(in.Content))
		contentSHA := hex.EncodeToString(contentSum[:])

		preview := makeContentPreview(in.Content)

		tsStr := in.Timestamp.Format(time.RFC3339Nano)
		walHash := computeWALEntryHash(
			nextSeq,
			in.MemoryID,
			string(in.Operation),
			tsStr,
			in.OriginTraceID,
			in.OriginSpanID,
			in.Principal,
			in.SourceURI,
			in.DocumentVersion,
			string(in.TrustLevel),
			contentSHA,
			prevContentSHA,
			prevWALHash,
		)

		sig := ""
		if w.signer != nil && w.signer.CanSign() {
			sig, err = w.signer.SignDetachedString("wal_record", walHash)
			if err != nil {
				return schema.MemoryWALRecord{}, fmt.Errorf("sign wal entry: %w", err)
			}
		}

		stmt := fmt.Sprintf(`INSERT INTO memory_wal (
			seq_id, memory_id, operation, timestamp, origin_trace_id, origin_span_id,
			principal, source_uri, document_version, trust_level,
			content_sha256, prev_content_sha256, content_preview, content_full,
			prev_wal_hash, wal_hash, signature
		) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s);`,
			sqlite.Int64(nextSeq),
			sqlite.Text(in.MemoryID),
			sqlite.Text(string(in.Operation)),
			sqlite.Text(tsStr),
			sqlite.Text(in.OriginTraceID),
			sqlite.Text(in.OriginSpanID),
			sqlite.Text(in.Principal),
			sqlite.Text(in.SourceURI),
			sqlite.Text(in.DocumentVersion),
			sqlite.Text(string(in.TrustLevel)),
			sqlite.Text(contentSHA),
			sqlite.Text(prevContentSHA),
			sqlite.Text(preview),
			sqlite.Text(in.Content),
			sqlite.Text(prevWALHash),
			sqlite.Text(walHash),
			sqlite.Text(sig),
		)
		if err := w.db.Exec(stmt); err != nil {
			if strings.Contains(err.Error(), "UNIQUE constraint failed") || sqlite.IsBusyError(err.Error()) {
				lastErr = err
				time.Sleep(time.Duration(15*(attempt+1)) * time.Millisecond)
				continue
			}
			return schema.MemoryWALRecord{}, err
		}

		return schema.MemoryWALRecord{
			SeqID:             nextSeq,
			MemoryID:          in.MemoryID,
			Operation:         in.Operation,
			Timestamp:         in.Timestamp,
			OriginTraceID:     in.OriginTraceID,
			OriginSpanID:      in.OriginSpanID,
			Principal:         in.Principal,
			SourceURI:         in.SourceURI,
			DocumentVersion:   in.DocumentVersion,
			TrustLevel:        in.TrustLevel,
			ContentSHA256:     contentSHA,
			PrevContentSHA256: prevContentSHA,
			ContentPreview:    preview,
			ContentFull:       in.Content,
			PrevWALHash:       prevWALHash,
			WALHash:           walHash,
			Signature:         sig,
		}, nil
	}
	return schema.MemoryWALRecord{}, fmt.Errorf("memory_wal append failed after retries: %w", lastErr)
}

// GetHistory returns all chronological WAL mutations for memoryID (oldest first).
func (w *MemoryWAL) GetHistory(memoryID string) ([]schema.MemoryWALRecord, error) {
	query := fmt.Sprintf(`SELECT * FROM memory_wal WHERE memory_id = %s ORDER BY seq_id ASC;`, sqlite.Text(memoryID))
	rows, err := sqlite.QueryJSON[walRow](w.db, query)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrMemoryWALNotFound, memoryID)
	}
	return decodeWALRows(rows)
}

// ListMemoryIDs returns distinct memory_ids recorded in the WAL ordered by first appearance.
func (w *MemoryWAL) ListMemoryIDs() ([]string, error) {
	type memItem struct {
		MemoryID string `json:"memory_id"`
	}
	rows, err := sqlite.QueryJSON[memItem](w.db, `SELECT memory_id FROM memory_wal GROUP BY memory_id ORDER BY MIN(seq_id) ASC;`)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.MemoryID
	}
	return out, nil
}

// GetActiveRecord returns the latest WAL entry for memoryID at or before asOf (or latest overall if asOf.IsZero()).
func (w *MemoryWAL) GetActiveRecord(memoryID string, asOf time.Time) (schema.MemoryWALRecord, error) {
	history, err := w.GetHistory(memoryID)
	if err != nil {
		return schema.MemoryWALRecord{}, err
	}
	if asOf.IsZero() {
		return history[len(history)-1], nil
	}
	var chosen *schema.MemoryWALRecord
	for i := range history {
		if !history[i].Timestamp.After(asOf) {
			chosen = &history[i]
		}
	}
	if chosen == nil {
		return schema.MemoryWALRecord{}, fmt.Errorf("%w: %s had no entry at or before %s", ErrMemoryWALNotFound, memoryID, asOf.UTC().Format(time.RFC3339))
	}
	return *chosen, nil
}

// HeadCheckpoint returns the latest seq_id and wal_hash for out-of-band tail-truncation anchoring.
func (w *MemoryWAL) HeadCheckpoint() (int64, string, error) {
	rows, err := sqlite.QueryJSON[walRow](w.db, `SELECT * FROM memory_wal ORDER BY seq_id DESC LIMIT 1;`)
	if err != nil {
		return 0, "", err
	}
	if len(rows) == 0 {
		return 0, genesisWALHash, nil
	}
	return rows[0].SeqID, rows[0].WALHash, nil
}

// VerifyChainWithHead validates the WAL chain and asserts the chain tip meets expectedMinSeq/expectedHeadHash
// atomically from the same verified snapshot (no TOCTOU race).
func (w *MemoryWAL) VerifyChainWithHead(expectedMinSeq int64, expectedHeadHash string) (int, error) {
	count, seq, head, err := w.verifyChainInternal()
	if err != nil {
		return 0, err
	}
	if expectedMinSeq > 0 && seq < expectedMinSeq {
		return 0, fmt.Errorf("%w: tail truncation detected (head seq_id=%d < expected %d)", ErrTamperedWALChain, seq, expectedMinSeq)
	}
	if expectedHeadHash != "" && !strings.EqualFold(head, strings.TrimSpace(expectedHeadHash)) {
		return 0, fmt.Errorf("%w: head checkpoint mismatch (got %s, expected %s)", ErrTamperedWALChain, head, expectedHeadHash)
	}
	return count, nil
}

// DiffMemory computes point-in-time state diffs across all mutations of memoryID (Artifact #3).
func (w *MemoryWAL) DiffMemory(memoryID string) ([]schema.MemoryDiff, error) {
	history, err := w.GetHistory(memoryID)
	if err != nil {
		return nil, err
	}
	diffs := make([]schema.MemoryDiff, 0, len(history))
	prevContent := ""
	for _, rec := range history {
		afterContent := rec.ContentFull
		afterSHA := rec.ContentSHA256
		if rec.Operation == schema.WALDelete {
			afterContent = ""
			afterSHA = ""
		}
		diffs = append(diffs, schema.MemoryDiff{
			MemoryID:      rec.MemoryID,
			SeqID:         rec.SeqID,
			Operation:     rec.Operation,
			Timestamp:     rec.Timestamp,
			OriginTraceID: rec.OriginTraceID,
			SourceURI:     rec.SourceURI,
			TrustLevel:    rec.TrustLevel,
			BeforeContent: prevContent,
			AfterContent:  afterContent,
			BeforeSHA256:  rec.PrevContentSHA256,
			AfterSHA256:   afterSHA,
		})
		prevContent = afterContent
	}
	return diffs, nil
}

// VerifyChain validates the cryptographic SHA-256 hash chain, content hashes, content_preview,
// per-memory prev_content_sha256 continuity, SQLite immutability triggers, and Ed25519 signatures.
func (w *MemoryWAL) VerifyChain() (int, error) {
	count, _, _, err := w.verifyChainInternal()
	return count, err
}

func (w *MemoryWAL) verifyChainInternal() (int, int64, string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if err := verifyImmutabilityTriggers(w.db, "memory_wal", map[string]string{
		"trg_memory_wal_no_update": "BEFORE UPDATE",
		"trg_memory_wal_no_delete": "BEFORE DELETE",
	}); err != nil {
		return 0, 0, "", fmt.Errorf("%w: %w", ErrTamperedWALChain, err)
	}

	rows, err := sqlite.QueryJSON[walRow](w.db, `SELECT * FROM memory_wal ORDER BY seq_id ASC;`)
	if err != nil {
		return 0, 0, "", err
	}
	expectedPrev := genesisWALHash
	trustedPub := ""
	if w.signer != nil {
		trustedPub = w.signer.PublicKeyHex()
	}

	lastContentSHA := make(map[string]string)
	var headSeq int64
	headHash := genesisWALHash

	for _, r := range rows {
		if r.PrevWALHash != expectedPrev {
			return 0, 0, "", fmt.Errorf("%w at seq_id=%d: prev_wal_hash=%s expected=%s", ErrTamperedWALChain, r.SeqID, r.PrevWALHash, expectedPrev)
		}
		contentSum := sha256.Sum256([]byte(r.ContentFull))
		actualContentSHA := hex.EncodeToString(contentSum[:])
		if actualContentSHA != r.ContentSHA256 {
			return 0, 0, "", fmt.Errorf("%w at seq_id=%d: content_sha256 mismatch", ErrTamperedWALChain, r.SeqID)
		}
		expectedPreview := makeContentPreview(r.ContentFull)
		if r.ContentPreview != expectedPreview {
			return 0, 0, "", fmt.Errorf("%w at seq_id=%d: content_preview mismatch", ErrTamperedWALChain, r.SeqID)
		}
		expectedPrevContent := lastContentSHA[r.MemoryID]
		if r.PrevContentSHA256 != expectedPrevContent {
			return 0, 0, "", fmt.Errorf("%w at seq_id=%d: prev_content_sha256=%s expected=%s", ErrTamperedWALChain, r.SeqID, r.PrevContentSHA256, expectedPrevContent)
		}
		expectedHash := computeWALEntryHash(
			r.SeqID,
			r.MemoryID,
			r.Operation,
			r.Timestamp,
			r.OriginTraceID,
			r.OriginSpanID,
			r.Principal,
			r.SourceURI,
			r.DocumentVersion,
			r.TrustLevel,
			r.ContentSHA256,
			r.PrevContentSHA256,
			r.PrevWALHash,
		)
		if r.WALHash != expectedHash {
			return 0, 0, "", fmt.Errorf("%w at seq_id=%d: wal_hash=%s expected=%s", ErrTamperedWALChain, r.SeqID, r.WALHash, expectedHash)
		}
		if r.Signature != "" {
			if err := crypto.VerifyDetachedString(r.Signature, "wal_record", r.WALHash, trustedPub); err != nil {
				return 0, 0, "", fmt.Errorf("%w at seq_id=%d: %w", ErrTamperedWALChain, r.SeqID, err)
			}
		} else if w.signer != nil {
			return 0, 0, "", fmt.Errorf("%w at seq_id=%d: missing required ed25519 signature", ErrTamperedWALChain, r.SeqID)
		}
		lastContentSHA[r.MemoryID] = r.ContentSHA256
		expectedPrev = r.WALHash
		headSeq = r.SeqID
		headHash = r.WALHash
	}
	return len(rows), headSeq, headHash, nil
}

func makeContentPreview(content string) string {
	preview := strings.TrimSpace(content)
	runes := []rune(preview)
	if len(runes) > 120 {
		return string(runes[:117]) + "..."
	}
	return preview
}

func computeWALEntryHash(
	seq int64,
	memoryID, op, ts, traceID, spanID, principal, sourceURI, docVer, trustLevel, contentSHA, prevContentSHA, prevWALHash string,
) string {
	return lengthPrefixedHash("wal.v2",
		strconv.FormatInt(seq, 10),
		memoryID, op, ts, traceID, spanID, principal, sourceURI, docVer, trustLevel,
		contentSHA, prevContentSHA, prevWALHash,
	)
}

func decodeWALRows(rows []walRow) ([]schema.MemoryWALRecord, error) {
	out := make([]schema.MemoryWALRecord, 0, len(rows))
	for _, r := range rows {
		ts, err := time.Parse(time.RFC3339Nano, r.Timestamp)
		if err != nil {
			return nil, fmt.Errorf("parse wal timestamp %q: %w", r.Timestamp, err)
		}
		out = append(out, schema.MemoryWALRecord{
			SeqID:             r.SeqID,
			MemoryID:          r.MemoryID,
			Operation:         schema.WALOperation(r.Operation),
			Timestamp:         ts,
			OriginTraceID:     r.OriginTraceID,
			OriginSpanID:      r.OriginSpanID,
			Principal:         r.Principal,
			SourceURI:         r.SourceURI,
			DocumentVersion:   r.DocumentVersion,
			TrustLevel:        schema.TrustLevel(r.TrustLevel),
			ContentSHA256:     r.ContentSHA256,
			PrevContentSHA256: r.PrevContentSHA256,
			ContentPreview:    r.ContentPreview,
			ContentFull:       r.ContentFull,
			PrevWALHash:       r.PrevWALHash,
			WALHash:           r.WALHash,
			Signature:         r.Signature,
		})
	}
	return out, nil
}
