package tests

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/engine"
	"github.com/agent-dfir/dfir-replay/internal/report"
	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/sqlite"
	"github.com/agent-dfir/dfir-replay/internal/store"
)

func TestRobustness_CyclicSpanGraphNoPanic(t *testing.T) {
	fs, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	spans := []schema.Span{
		{
			TraceID: "cyclictrace00001", SpanID: "cyc_span_a", ParentSpanID: "cyc_span_b",
			Name: "agent.run", StartTime: now, EndTime: now.Add(time.Millisecond),
			Attributes: map[string]any{schema.AttrDFIRTrustLevel: "untrusted_external", schema.AttrDFIRTaintInherited: true},
		},
		{
			TraceID: "cyclictrace00001", SpanID: "cyc_span_b", ParentSpanID: "cyc_span_a",
			Name: "gen_ai.chat", StartTime: now.Add(2 * time.Millisecond), EndTime: now.Add(3 * time.Millisecond),
			Attributes: map[string]any{schema.AttrDFIRTrustLevel: "internal_trusted"},
		},
		{
			TraceID: "cyclictrace00001", SpanID: "cyc_span_self", ParentSpanID: "cyc_span_self",
			Name: "tool.call", StartTime: now.Add(4 * time.Millisecond), EndTime: now.Add(5 * time.Millisecond),
			Attributes: map[string]any{schema.AttrDFIRTrustLevel: "privileged_egress", schema.AttrDFIRToolName: "send_email"},
		},
	}
	if _, err := fs.Traces.RecordSpans(spans); err != nil {
		t.Fatal(err)
	}

	rec, err := engine.NewTaintWalker(fs.Traces, fs.WAL).Reconstruct("cyclictrace00001")
	if err != nil {
		t.Fatalf("Reconstruct on cyclic trace failed: %v", err)
	}
	console := report.RenderTraceConsole(rec)
	if !strings.Contains(console, "cycle/depth guard") {
		t.Fatalf("expected cycle/depth guard marker in console tree:\n%s", console)
	}
	md := report.RenderMarkdownReport(rec, nil)
	if !strings.Contains(md, "cyclictrace00001") {
		t.Fatalf("expected valid markdown report for cyclic trace")
	}
}

func TestRobustness_ConcurrentStoreWritesAndKeyCreation(t *testing.T) {
	storeDir := t.TempDir()

	// Spawn 6 goroutines simultaneously calling store.Open on an empty directory (races keypair creation)
	// and writing CAS snapshots + WAL rows + spans concurrently.
	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			fs, err := store.Open(storeDir)
			if err != nil {
				errs <- fmt.Errorf("worker %d store.Open: %w", id, err)
				return
			}
			_, err = fs.CAS.PutSnapshot(schema.ContextSnapshot{
				CapturedAt:     time.Date(2026, 11, 30, 9, 0, id, 0, time.UTC),
				SystemProvider: "mock",
				Model:          "claude-sonnet-4-20260514",
				Messages:       []schema.ChatMessage{{Role: "user", Content: fmt.Sprintf("concurrent msg %d", id)}},
			})
			if err != nil {
				errs <- fmt.Errorf("worker %d PutSnapshot: %w", id, err)
				return
			}
			_, err = fs.WAL.Append(store.WALAppendInput{
				MemoryID:      fmt.Sprintf("mem_conc_%d", id),
				OriginTraceID: fmt.Sprintf("tr_conc_%d", id),
				OriginSpanID:  fmt.Sprintf("sp_conc_%d", id),
				SourceURI:     "internal://concurrent",
				TrustLevel:    schema.TrustInternalTrusted,
				Content:       fmt.Sprintf("record %d", id),
			})
			if err != nil {
				errs <- fmt.Errorf("worker %d WAL.Append: %w", id, err)
				return
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	fs, err := store.Open(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.DB.IntegrityCheck(); err != nil {
		t.Fatalf("SQLite IntegrityCheck failed: %v", err)
	}
	if n, err := fs.CAS.VerifyAll(); err != nil || n != workers {
		t.Fatalf("CAS.VerifyAll failed (n=%d): %v", n, err)
	}
	if n, err := fs.WAL.VerifyChain(); err != nil || n != workers {
		t.Fatalf("WAL.VerifyChain failed (n=%d): %v", n, err)
	}
}

type slowCancelAdapter struct{}

func (s *slowCancelAdapter) Name() string { return "slow" }
func (s *slowCancelAdapter) Complete(ctx context.Context, _ schema.ContextSnapshot, _ uint64) (schema.ModelResponse, error) {
	select {
	case <-ctx.Done():
		return schema.ModelResponse{}, ctx.Err()
	case <-time.After(200 * time.Millisecond):
		return schema.ModelResponse{}, nil
	}
}

func TestRobustness_ContextCancellationDuringAblation(t *testing.T) {
	fs, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ch := schema.RetrievedChunk{ChunkID: "mem_1", Content: "hello"}
	ref, err := fs.CAS.PutSnapshot(schema.ContextSnapshot{
		Model:           "m",
		Messages:        []schema.ChatMessage{{Role: "user", Content: engine.FormatRetrievedContextBlock([]schema.RetrievedChunk{ch})}},
		RetrievedChunks: []schema.RetrievedChunk{ch},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.Traces.RecordSpan(schema.Span{
		TraceID: "tr_cancel", SpanID: "sp_cancel", Name: schema.SpanGenAIChat,
		StartTime: time.Now().UTC(), Attributes: map[string]any{schema.AttrDFIRSnapshotRef: ref},
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()

	_, err = engine.NewAblationEngine(fs.Traces, fs.CAS, &slowCancelAdapter{}).Run(ctx, engine.AblationConfig{
		SpanID: "sp_cancel", DropChunkID: "mem_1", Trials: 20, Concurrency: 4,
	})
	if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context cancellation error, got %v", err)
	}
}

type flakyS3RT struct {
	mu    sync.Mutex
	calls int
}

func (f *flakyS3RT) RoundTrip(_ *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.calls++
	c := f.calls
	f.mu.Unlock()
	if c <= 2 {
		return &http.Response{
			StatusCode: http.StatusServiceUnavailable,
			Body:       io.NopCloser(strings.NewReader("SlowDown")),
			Header:     make(http.Header),
		}, nil
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
		Header:     make(http.Header),
	}, nil
}

func TestRobustness_S3Transient503RetryRecovery(t *testing.T) {
	rt := &flakyS3RT{}
	s3, err := store.NewS3HTTPBackend(store.S3Config{
		Endpoint:       "https://s3.us-east-1.amazonaws.com",
		Bucket:         "b",
		MaxRetries:     3,
		RetryBaseDelay: 5 * time.Millisecond,
		Client:         &http.Client{Transport: rt},
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := s3.GetObject(context.Background(), "sha256/aa/test.json")
	if err != nil {
		t.Fatalf("expected S3 GetObject to succeed after 2 transient 503s, got %v", err)
	}
	if string(data) != `{"ok":true}` || rt.calls != 3 {
		t.Fatalf("unexpected result data=%q calls=%d", string(data), rt.calls)
	}
}

func TestRobustness_LegacySchemaMigration(t *testing.T) {
	dir := t.TempDir()
	db, err := sqlite.Open(filepath.Join(dir, "forensic.db"))
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an older database missing span_hash and signature columns.
	legacyDDL := `
CREATE TABLE otel_spans (
	span_id TEXT PRIMARY KEY,
	trace_id TEXT NOT NULL,
	parent_span_id TEXT NOT NULL DEFAULT '',
	name TEXT NOT NULL,
	start_time TEXT NOT NULL,
	end_time TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'OK',
	trust_level TEXT NOT NULL DEFAULT '',
	taint_inherited INTEGER NOT NULL DEFAULT 0,
	snapshot_ref TEXT NOT NULL DEFAULT '',
	attributes_json TEXT NOT NULL
);`
	if err := db.Exec(legacyDDL); err != nil {
		t.Fatal(err)
	}

	// Opening with store.Open must migrate otel_spans idempotently without error.
	fs, err := store.Open(dir)
	if err != nil {
		t.Fatalf("store.Open on legacy schema failed: %v", err)
	}
	if err := fs.Traces.RecordSpan(schema.Span{
		TraceID: "tr_migrated", SpanID: "sp_migrated", Name: schema.SpanAgentRun,
		StartTime: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("RecordSpan after migration failed: %v", err)
	}
	if n, err := fs.Traces.VerifySpans(); err != nil || n != 1 {
		t.Fatalf("VerifySpans after migration failed (n=%d): %v", n, err)
	}
}
