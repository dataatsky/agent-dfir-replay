// Package server provides the live OpenTelemetry OTLP/HTTP forensic collector daemon
// and the transparent LLM/MCP reverse proxy for zero-code-change production capture.
package server

import (
	"compress/gzip"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/store"
	"github.com/agent-dfir/dfir-replay/internal/telemetry"
)

const defaultMaxBodyBytes int64 = 16 << 20 // 16 MiB

// OTLPServerConfig configures the live OTLP/HTTP forensic ingestion daemon.
type OTLPServerConfig struct {
	ListenAddr   string
	AuthToken    string // Optional Bearer token required on write endpoints
	MaxBodyBytes int64
}

// OTLPServer receives OTLP/HTTP traces, CAS context snapshots, and memory WAL records,
// writing them immediately into the Ed25519-signed forensic evidence store.
type OTLPServer struct {
	store *store.ForensicStore
	cfg   OTLPServerConfig
	mux   *http.ServeMux

	spansIngested     atomic.Int64
	snapshotsIngested atomic.Int64
	walIngested       atomic.Int64
}

// NewOTLPServer constructs a live OTLP/HTTP collector backed by st.
func NewOTLPServer(st *store.ForensicStore, cfg OTLPServerConfig) *OTLPServer {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:4318"
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	s := &OTLPServer{
		store: st,
		cfg:   cfg,
		mux:   http.NewServeMux(),
	}
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("POST /v1/traces", s.withAuth(s.handleTraces))
	s.mux.HandleFunc("POST /v1/snapshots", s.withAuth(s.handleSnapshots))
	s.mux.HandleFunc("POST /v1/memory-wal", s.withAuth(s.handleMemoryWAL))
	return s
}

// Handler returns the HTTP handler for embedding or httptest.
func (s *OTLPServer) Handler() http.Handler {
	return s.mux
}

// ListenAndServe starts the OTLP collector and blocks until ctx is cancelled.
func (s *OTLPServer) ListenAndServe(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           s.mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

func (s *OTLPServer) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.AuthToken != "" {
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.AuthToken)) != 1 {
				writeJSONError(w, http.StatusUnauthorized, "unauthorized: missing or invalid bearer token")
				return
			}
		}
		next(w, r)
	}
}

func (s *OTLPServer) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":             "ok",
		"service":            "dfir-replay-otlp-collector",
		"spans_ingested":     s.spansIngested.Load(),
		"snapshots_ingested": s.snapshotsIngested.Load(),
		"wal_ingested":       s.walIngested.Load(),
	})
}

func (s *OTLPServer) handleTraces(w http.ResponseWriter, r *http.Request) {
	body, err := readBoundedBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("read body: %v", err))
		return
	}
	spans, err := telemetry.ParseTraceExport(body)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid OTLP trace payload: %v", err))
		return
	}

	ingested, err := s.store.Traces.RecordSpans(spans)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("record spans: %v", err))
		return
	}
	s.spansIngested.Add(int64(ingested))

	// OTLP/HTTP ExportTraceServiceResponse JSON shape + DFIR count metadata
	writeJSON(w, http.StatusOK, map[string]any{
		"partialSuccess": map[string]any{},
		"ingested":       ingested,
	})
}

func (s *OTLPServer) handleSnapshots(w http.ResponseWriter, r *http.Request) {
	body, err := readBoundedBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("read body: %v", err))
		return
	}
	var snap schema.ContextSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid snapshot json: %v", err))
		return
	}
	if snap.SchemaVersion == "" {
		snap.SchemaVersion = "dfir.cas.v1"
	}
	if snap.SchemaVersion != "dfir.cas.v1" {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("unsupported schema_version %q", snap.SchemaVersion))
		return
	}
	ref, err := s.store.CAS.PutSnapshot(snap)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("store snapshot: %v", err))
		return
	}
	s.snapshotsIngested.Add(1)
	writeJSON(w, http.StatusOK, map[string]any{
		"snapshot_ref":   ref,
		"schema_version": snap.SchemaVersion,
	})
}

func (s *OTLPServer) handleMemoryWAL(w http.ResponseWriter, r *http.Request) {
	body, err := readBoundedBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("read body: %v", err))
		return
	}
	var payload struct {
		MemoryID        string              `json:"memory_id"`
		Operation       schema.WALOperation `json:"operation"`
		Timestamp       time.Time           `json:"timestamp"`
		OriginTraceID   string              `json:"origin_trace_id"`
		OriginSpanID    string              `json:"origin_span_id"`
		Principal       string              `json:"principal"`
		SourceURI       string              `json:"source_uri"`
		DocumentVersion string              `json:"document_version"`
		TrustLevel      schema.TrustLevel   `json:"trust_level"`
		Content         string              `json:"content"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid memory_wal json: %v", err))
		return
	}
	if payload.MemoryID == "" {
		writeJSONError(w, http.StatusBadRequest, "memory_id is required")
		return
	}
	if payload.TrustLevel == "" {
		payload.TrustLevel = schema.TrustUntrustedExternal
	}
	rec, err := s.store.WAL.Append(store.WALAppendInput{
		MemoryID:        payload.MemoryID,
		Operation:       payload.Operation,
		Timestamp:       payload.Timestamp,
		OriginTraceID:   payload.OriginTraceID,
		OriginSpanID:    payload.OriginSpanID,
		Principal:       payload.Principal,
		SourceURI:       payload.SourceURI,
		DocumentVersion: payload.DocumentVersion,
		TrustLevel:      payload.TrustLevel,
		Content:         payload.Content,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("append memory wal: %v", err))
		return
	}
	s.walIngested.Add(1)
	writeJSON(w, http.StatusOK, map[string]any{
		"seq_id":   rec.SeqID,
		"wal_hash": rec.WALHash,
	})
}

func readBoundedBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	defer func() { _ = r.Body.Close() }()

	var reader io.Reader = r.Body
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			return nil, fmt.Errorf("gzip decode: %w", err)
		}
		defer func() { _ = gz.Close() }()
		reader = io.LimitReader(gz, maxBytes+1)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("payload exceeds limit of %d bytes", maxBytes)
	}
	return data, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
