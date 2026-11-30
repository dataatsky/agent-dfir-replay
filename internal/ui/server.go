// Package ui serves a single-binary, zero-dependency embedded Web Forensic Case Explorer
// for inspecting multi-agent taint DAGs, running live counterfactual ablations, diffing
// baseline vs. ablated prompts, and verifying Ed25519 Chain-of-Custody integrity.
package ui

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/engine"
	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/store"
)

//go:embed assets/index.html
var indexHTML []byte

// Config configures the embedded Forensic Case Explorer HTTP server.
type Config struct {
	ListenAddr     string
	DefaultAdapter string
}

// Server serves the embedded Web Case Explorer UI and forensic JSON API.
type Server struct {
	store *store.ForensicStore
	cfg   Config
	mux   *http.ServeMux
}

// NewServer constructs an embedded Case Explorer UI server backed by st.
func NewServer(st *store.ForensicStore, cfg Config) *Server {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:8080"
	}
	if cfg.DefaultAdapter == "" {
		cfg.DefaultAdapter = "mock"
	}
	s := &Server{
		store: st,
		cfg:   cfg,
		mux:   http.NewServeMux(),
	}
	s.mux.HandleFunc("GET /", s.handleIndex)
	s.mux.HandleFunc("GET /api/summary", s.handleSummary)
	s.mux.HandleFunc("GET /api/traces", s.handleListTraces)
	s.mux.HandleFunc("GET /api/traces/{id}", s.handleGetTrace)
	s.mux.HandleFunc("GET /api/snapshots/{hash}", s.handleGetSnapshot)
	s.mux.HandleFunc("GET /api/verify", s.handleVerify)
	s.mux.HandleFunc("POST /api/ablate", s.handleAblate)
	return s
}

// Handler returns the http.Handler for embedding or testing.
func (s *Server) Handler() http.Handler {
	return s.mux
}

// ListenAndServe starts the embedded UI HTTP server until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           s.mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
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

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(indexHTML)
}

func (s *Server) handleSummary(w http.ResponseWriter, _ *http.Request) {
	traceIDs, err := s.store.Traces.ListTraceIDs()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	keyID := "unsigned"
	if s.store.Signer != nil {
		keyID = s.store.Signer.KeyID()
	}
	encMode := "plaintext"
	if s.store.KMS != nil {
		encMode = "kms-envelope"
	} else if s.store.Cipher != nil {
		encMode = "aes-256-gcm-envelope"
	}
	writeOK(w, map[string]any{
		"store_dir":       s.store.RootDir,
		"trace_count":     len(traceIDs),
		"signer_key_id":   keyID,
		"encryption_mode": encMode,
		"default_adapter": s.cfg.DefaultAdapter,
	})
}

func (s *Server) handleListTraces(w http.ResponseWriter, _ *http.Request) {
	ids, err := s.store.Traces.ListTraceIDs()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	walker := engine.NewTaintWalker(s.store.Traces, s.store.WAL)
	type traceSummary struct {
		TraceID       string    `json:"trace_id"`
		SpanCount     int       `json:"span_count"`
		AttackPattern string    `json:"attack_pattern"`
		FindingCount  int       `json:"finding_count"`
		PivotSpanID   string    `json:"pivot_span_id,omitempty"`
		FirstSeen     time.Time `json:"first_seen"`
	}
	out := make([]traceSummary, 0, len(ids))
	for _, id := range ids {
		spans, err := s.store.Traces.GetTraceSpans(id)
		if err != nil {
			continue
		}
		item := traceSummary{
			TraceID:   id,
			SpanCount: len(spans),
		}
		if len(spans) > 0 {
			item.FirstSeen = spans[0].StartTime
		}
		if recon, err := walker.Reconstruct(id); err == nil {
			item.AttackPattern = recon.AttackPattern
			item.FindingCount = len(recon.Findings)
			if recon.PivotSpan != nil {
				item.PivotSpanID = recon.PivotSpan.SpanID
			}
		}
		out = append(out, item)
	}
	writeOK(w, map[string]any{"traces": out})
}

func (s *Server) handleGetTrace(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeErr(w, http.StatusBadRequest, "trace id required")
		return
	}
	walker := engine.NewTaintWalker(s.store.Traces, s.store.WAL)
	recon, err := walker.Reconstruct(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeOK(w, recon)
}

func (s *Server) handleGetSnapshot(w http.ResponseWriter, r *http.Request) {
	hash := strings.TrimSpace(r.PathValue("hash"))
	if hash == "" {
		writeErr(w, http.StatusBadRequest, "snapshot hash required")
		return
	}
	snap, err := s.store.CAS.GetSnapshot(hash)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeOK(w, snap)
}

func (s *Server) handleVerify(w http.ResponseWriter, _ *http.Request) {
	dbErr := s.store.DB.IntegrityCheck()
	spanCount, spanErr := s.store.Traces.VerifySpans()
	walCount, walErr := s.store.WAL.VerifyChain()
	casCount, casErr := s.store.CAS.VerifyAll()

	allOK := dbErr == nil && spanErr == nil && walErr == nil && casErr == nil
	errStr := func(e error) string {
		if e == nil {
			return ""
		}
		return e.Error()
	}
	writeOK(w, map[string]any{
		"verified":    allOK,
		"checked_at":  time.Now().UTC(),
		"sqlite_ok":   dbErr == nil,
		"sqlite_err":  errStr(dbErr),
		"spans_ok":    spanErr == nil,
		"spans_count": spanCount,
		"spans_err":   errStr(spanErr),
		"wal_ok":      walErr == nil,
		"wal_count":   walCount,
		"wal_err":     errStr(walErr),
		"cas_ok":      casErr == nil,
		"cas_count":   casCount,
		"cas_err":     errStr(casErr),
	})
}

func (s *Server) handleAblate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	defer func() { _ = r.Body.Close() }()

	var req struct {
		PivotSpanID string `json:"pivot_span_id"`
		DropChunkID string `json:"drop_chunk_id"`
		Trials      int    `json:"trials"`
		Adapter     string `json:"adapter"`
		TargetTool  string `json:"target_tool"`
		ArgRegex    string `json:"arg_regex"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid request json: %v", err))
		return
	}
	if req.PivotSpanID == "" || req.DropChunkID == "" {
		writeErr(w, http.StatusBadRequest, "pivot_span_id and drop_chunk_id are required")
		return
	}
	if strings.ContainsAny(req.PivotSpanID, `/\..`) || len(req.PivotSpanID) > 128 {
		writeErr(w, http.StatusBadRequest, "invalid pivot_span_id")
		return
	}
	if strings.Contains(req.DropChunkID, "..") || strings.ContainsAny(req.DropChunkID, `/\`) || len(req.DropChunkID) > 256 {
		writeErr(w, http.StatusBadRequest, "invalid drop_chunk_id")
		return
	}
	if req.Trials == 0 {
		req.Trials = 20
	}
	if req.Trials < 1 || req.Trials > 100 {
		writeErr(w, http.StatusBadRequest, "trials must be between 1 and 100")
		return
	}
	adapterName := req.Adapter
	if adapterName == "" {
		adapterName = s.cfg.DefaultAdapter
	}
	adapter, err := engine.NewModelAdapter(adapterName)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	sp, err := s.store.Traces.GetSpan(req.PivotSpanID)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	baselineSnap, err := s.store.CAS.GetSnapshot(sp.SnapshotRef())
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}

	var argSpecs []string
	if strings.TrimSpace(req.ArgRegex) != "" {
		argSpecs = []string{req.ArgRegex}
	}
	pred, toolLabel, ruleDesc, err := engine.BuildCustomPredicate(req.TargetTool, argSpecs)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	ablator := engine.NewAblationEngine(s.store.Traces, s.store.CAS, adapter)
	rep, err := ablator.Run(r.Context(), engine.AblationConfig{
		SpanID:      req.PivotSpanID,
		DropChunkID: req.DropChunkID,
		Trials:      req.Trials,
		TargetTool:  toolLabel,
		TargetRule:  ruleDesc,
		Predicate:   pred,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	ablatedSnap, ablateErr := engine.AblateSnapshot(baselineSnap, req.DropChunkID)
	if ablateErr != nil {
		ablatedSnap = filterChunkForDiff(baselineSnap, req.DropChunkID)
	}
	writeOK(w, map[string]any{
		"report":            rep,
		"baseline_snapshot": baselineSnap,
		"ablated_snapshot":  ablatedSnap,
	})
}

func filterChunkForDiff(snap schema.ContextSnapshot, dropID string) schema.ContextSnapshot {
	out := snap
	var keptChunks []schema.RetrievedChunk
	var droppedContent string
	for _, ch := range snap.RetrievedChunks {
		if ch.ChunkID == dropID {
			droppedContent = ch.Content
			continue
		}
		keptChunks = append(keptChunks, ch)
	}
	out.RetrievedChunks = keptChunks

	var keptMsgs []schema.ChatMessage
	for _, m := range snap.Messages {
		if droppedContent != "" && strings.Contains(m.Content, droppedContent) {
			cleaned := strings.ReplaceAll(m.Content, droppedContent, "[ABLATED CHUNK: "+dropID+"]")
			m.Content = cleaned
		}
		keptMsgs = append(keptMsgs, m)
	}
	out.Messages = keptMsgs
	return out
}

func writeOK(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
