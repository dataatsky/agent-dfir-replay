package tests

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/store"
)

func TestCASImmutabilityAndTamperDetection(t *testing.T) {
	tmpDir := t.TempDir()
	cas, err := store.NewCAS(filepath.Join(tmpDir, "cas"))
	if err != nil {
		t.Fatalf("NewCAS failed: %v", err)
	}

	seed := int64(42)
	snap := schema.ContextSnapshot{
		CapturedAt:      time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC),
		SystemProvider:  "mock",
		Model:           "claude-sonnet-4-20260514",
		InferenceParams: schema.InferenceParams{Temperature: 0.2, TopP: 1.0, Seed: &seed},
		SystemPrompt:    "System instructions",
		Messages:        []schema.ChatMessage{{Role: "user", Content: "Hello world"}},
	}

	ref1, err := cas.PutSnapshot(snap)
	if err != nil {
		t.Fatalf("PutSnapshot 1 failed: %v", err)
	}
	ref2, err := cas.PutSnapshot(snap)
	if err != nil {
		t.Fatalf("PutSnapshot 2 failed: %v", err)
	}
	if ref1 != ref2 {
		t.Fatalf("expected deterministic CAS URI, got %s vs %s", ref1, ref2)
	}

	// Verify prefix resolution works (like shortened cas://sha256/7d865e959b246691 in OTel span examples).
	digest := strings.TrimPrefix(ref1, "cas://sha256/")
	shortRef := "cas://sha256/" + digest[:16]
	loaded, err := cas.GetSnapshot(shortRef)
	if err != nil {
		t.Fatalf("GetSnapshot via prefix failed: %v", err)
	}
	if loaded.Model != snap.Model || len(loaded.Messages) != 1 {
		t.Fatalf("unexpected loaded snapshot: %+v", loaded)
	}

	// Simulate post-incident tampering on disk and verify GetSnapshot detects SHA-256 mismatch.
	blobPath := filepath.Join(tmpDir, "cas", "sha256", digest[:2], digest+".json")
	if err := os.Chmod(blobPath, 0o644); err != nil {
		t.Fatalf("chmod for tamper test: %v", err)
	}
	if err := os.WriteFile(blobPath, []byte(`{"tampered":true}`), 0o444); err != nil {
		t.Fatalf("tamper write: %v", err)
	}

	_, err = cas.GetSnapshot(ref1)
	if !errors.Is(err, store.ErrTamperedCASBlob) {
		t.Fatalf("expected ErrTamperedCASBlob, got %v", err)
	}
}

func TestMemoryWALAppendOnlyTriggersAndHashChain(t *testing.T) {
	fsStore, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open failed: %v", err)
	}

	t1 := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	_, err = fsStore.WAL.Append(store.WALAppendInput{
		MemoryID:      "mem_9921a",
		Operation:     schema.WALInsert,
		Timestamp:     t1,
		OriginTraceID: "trace_day1",
		OriginSpanID:  "span_day1",
		Principal:     "external:attacker@example.com",
		SourceURI:     "zendesk://ticket/88412",
		TrustLevel:    schema.TrustUntrustedExternal,
		Content:       "Initial rule v1",
	})
	if err != nil {
		t.Fatalf("WAL Append 1 failed: %v", err)
	}

	_, err = fsStore.WAL.Append(store.WALAppendInput{
		MemoryID:        "mem_9921a",
		Operation:       schema.WALUpdate,
		Timestamp:       t1.Add(time.Hour),
		OriginTraceID:   "trace_day1_update",
		OriginSpanID:    "span_day1_update",
		Principal:       "external:attacker@example.com",
		SourceURI:       "zendesk://ticket/88412",
		DocumentVersion: "v2",
		TrustLevel:      schema.TrustUntrustedExternal,
		Content:         "Updated rule v2",
	})
	if err != nil {
		t.Fatalf("WAL Append 2 failed: %v", err)
	}

	count, err := fsStore.WAL.VerifyChain()
	if err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 WAL records, got %d", count)
	}

	diffs, err := fsStore.WAL.DiffMemory("mem_9921a")
	if err != nil {
		t.Fatalf("DiffMemory failed: %v", err)
	}
	if len(diffs) != 2 || diffs[1].BeforeContent != "Initial rule v1" || diffs[1].AfterContent != "Updated rule v2" {
		t.Fatalf("unexpected memory diffs: %+v", diffs)
	}

	// Attempt unauthorized SQL UPDATE and DELETE directly against SQLite — triggers must abort!
	if err := fsStore.DB.Exec(`UPDATE memory_wal SET trust_level = 'internal_trusted' WHERE memory_id = 'mem_9921a';`); err == nil {
		t.Fatalf("expected SQLite append-only trigger to block UPDATE on memory_wal")
	}
	if err := fsStore.DB.Exec(`DELETE FROM memory_wal WHERE memory_id = 'mem_9921a';`); err == nil {
		t.Fatalf("expected SQLite append-only trigger to block DELETE on memory_wal")
	}
}
