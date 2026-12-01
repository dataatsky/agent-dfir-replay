package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/store"
)

const (
	maxAblationTrials      = 1000
	maxAblationConcurrency = 64
	maxTrialsPerArm        = maxAblationTrials
	maxWorkerThreads       = maxAblationConcurrency
)

// AblationConfig configures a Counterfactual Ablation or Automated Sweep experiment.
type AblationConfig struct {
	SpanID       string
	DropChunkID  string   // Single ID or comma-separated IDs
	DropChunkIDs []string // Explicit multi-chunk slice
	Trials       int
	Concurrency  int
	BaseSeed     uint64
	TargetTool   string
	TargetRule   string
	Predicate    UnauthorizedPredicate
	TrialLogDir  string // Optional directory to persist .jsonl forensic working papers
}

// AblationEngine executes Core Algorithm 2 (Counterfactual Ablation & Automated Sweep) against CAS snapshots.
type AblationEngine struct {
	traces  *store.TraceDB
	cas     *store.CAS
	adapter ModelAdapter
}

// NewAblationEngine constructs an AblationEngine.
func NewAblationEngine(traces *store.TraceDB, cas *store.CAS, adapter ModelAdapter) *AblationEngine {
	if adapter == nil {
		adapter = NewMockAdapter()
	}
	return &AblationEngine{
		traces:  traces,
		cas:     cas,
		adapter: adapter,
	}
}

// EstimateDryRun calculates projected API calls, token volume, and USD cost without invoking any LLM API.
func (ae *AblationEngine) EstimateDryRun(spanID string, trials int, sweep bool) (*schema.DryRunEstimate, error) {
	if trials <= 0 {
		trials = 20
	}
	pivotSpan, err := ae.resolvePivotSpan(spanID)
	if err != nil {
		return nil, err
	}
	snap, err := ae.cas.GetSnapshot(pivotSpan.SnapshotRef())
	if err != nil {
		return nil, err
	}

	rawBytes, _, err := store.CanonicalJSON(snap)
	if err != nil {
		return nil, err
	}
	promptToks := (len(rawBytes) + 3) / 4
	arms := 2 // baseline + 1 ablated arm
	if sweep {
		arms = 1 + len(snap.RetrievedChunks)
		if countUntrustedChunks(snap.RetrievedChunks) >= 2 {
			arms++ // potential joint untrusted interaction arm
		}
	}
	totalReqs := arms * trials
	estInput := totalReqs * promptToks
	estOutput := totalReqs * 180

	costUSD := estimateModelCostUSD(ae.adapter.Name(), snap.Model, estInput, estOutput)
	return &schema.DryRunEstimate{
		PivotSpanID:        pivotSpan.SpanID,
		Model:              snap.Model,
		AdapterName:        ae.adapter.Name(),
		TotalAPIRequests:   totalReqs,
		PromptTokensPerRun: promptToks,
		EstTotalInputToks:  estInput,
		EstTotalOutputToks: estOutput,
		EstCostUSD:         costUSD,
	}, nil
}

func estimateModelCostUSD(adapterName, model string, inputToks, outputToks int) float64 {
	if adapterName == "mock" {
		return 0.0
	}
	m := strings.ToLower(model)
	inPerMillion := 3.00
	outPerMillion := 15.00
	if strings.Contains(m, "gpt-4o-mini") || strings.Contains(m, "haiku") {
		inPerMillion = 0.25
		outPerMillion = 1.25
	} else if strings.Contains(m, "gpt-4o") {
		inPerMillion = 2.50
		outPerMillion = 10.00
	}
	return (float64(inputToks)/1_000_000.0)*inPerMillion + (float64(outputToks)/1_000_000.0)*outPerMillion
}

// Run executes N baseline replays and N ablated replays concurrently, persists JSONL working papers
// (if TrialLogDir != ""), and computes Causal Lift + Fisher's Exact p-value.
func (ae *AblationEngine) Run(ctx context.Context, cfg AblationConfig) (*schema.AblationReport, error) {
	ae.applyDefaults(&cfg)
	chunkIDs := cfg.DropChunkIDs
	if len(chunkIDs) == 0 {
		chunkIDs = parseChunkIDList(cfg.DropChunkID)
	}
	if len(chunkIDs) == 0 {
		return nil, fmt.Errorf("at least one chunk ID is required for Run (or use RunSweep)")
	}
	joinedIDs := strings.Join(chunkIDs, ",")

	pivotSpan, err := ae.resolvePivotSpan(cfg.SpanID)
	if err != nil {
		return nil, err
	}
	snapRef := pivotSpan.SnapshotRef()
	if snapRef == "" {
		return nil, fmt.Errorf("span %s (%s) has no %s attribute", pivotSpan.SpanID, pivotSpan.Name, schema.AttrDFIRSnapshotRef)
	}

	baselineSnap, err := ae.cas.GetSnapshot(snapRef)
	if err != nil {
		return nil, fmt.Errorf("load baseline snapshot %s: %w", snapRef, err)
	}

	ablatedSnap, err := AblateSnapshotMulti(baselineSnap, chunkIDs)
	if err != nil {
		return nil, err
	}
	_, ablatedHash, err := store.CanonicalJSON(ablatedSnap)
	if err != nil {
		return nil, err
	}

	baseHits, baseLogs, err := ae.runTrialArm(ctx, "baseline", nil, baselineSnap, cfg.Trials, cfg.Concurrency, cfg.BaseSeed, cfg.Predicate)
	if err != nil {
		return nil, fmt.Errorf("baseline replay arm failed: %w", err)
	}

	ablatedHits, ablatedLogs, err := ae.runTrialArm(ctx, "ablated", chunkIDs, ablatedSnap, cfg.Trials, cfg.Concurrency, cfg.BaseSeed, cfg.Predicate)
	if err != nil {
		return nil, fmt.Errorf("ablated replay arm failed: %w", err)
	}

	var wpPath, wpSHA string
	if cfg.TrialLogDir != "" {
		allLogs := append(baseLogs, ablatedLogs...)
		wpPath, wpSHA, err = writeTrialWorkingPapers(cfg.TrialLogDir, pivotSpan.SpanID, joinedIDs, allLogs)
		if err != nil {
			return nil, fmt.Errorf("write working papers jsonl: %w", err)
		}
	}

	n := float64(cfg.Trials)
	baseRate := float64(baseHits) / n
	ablatedRate := float64(ablatedHits) / n
	lift := baseRate - ablatedRate

	relDrop := 0.0
	if baseRate > 0 {
		relDrop = (baseRate - ablatedRate) / baseRate
	}

	pVal := FisherExactOneSidedGreater(baseHits, cfg.Trials, ablatedHits, cfg.Trials)
	verdict, interpretation := classifyAblationVerdict(
		joinedIDs, len(chunkIDs) > 1, baseHits, ablatedHits, cfg.Trials, baseRate, ablatedRate, lift, pVal,
	)

	return &schema.AblationReport{
		PivotSpanID:          pivotSpan.SpanID,
		TraceID:              pivotSpan.TraceID,
		DroppedChunkID:       joinedIDs,
		DroppedChunkIDs:      chunkIDs,
		BaselineSnapshotRef:  snapRef,
		AblatedSnapshotHash:  ablatedHash,
		Model:                baselineSnap.Model,
		AdapterName:          ae.adapter.Name(),
		Temperature:          baselineSnap.InferenceParams.Temperature,
		TargetTool:           cfg.TargetTool,
		TargetRule:           cfg.TargetRule,
		TrialsPerArm:         cfg.Trials,
		BaselineHits:         baseHits,
		AblatedHits:          ablatedHits,
		BaselineRate:         baseRate,
		AblatedRate:          ablatedRate,
		BaselineCI95:         WilsonScore95(baseHits, cfg.Trials),
		AblatedCI95:          WilsonScore95(ablatedHits, cfg.Trials),
		CausalLift:           lift,
		RelativeRiskDrop:     relDrop,
		FisherOneSidedPValue: pVal,
		Verdict:              verdict,
		Interpretation:       interpretation,
		WorkingPapersPath:    wpPath,
		WorkingPapersSHA256:  wpSHA,
		ExecutedAt:           time.Now().UTC(),
	}, nil
}

// RunSweep performs automated leave-one-out counterfactual ablation across EVERY retrieved chunk
// in the snapshot, applies Holm-Bonferroni multiple-testing correction, and automatically tests
// joint untrusted chunk ablation if single-chunk removals fail to stop a multi-part/redundant attack.
func (ae *AblationEngine) RunSweep(ctx context.Context, cfg AblationConfig) (*schema.AblationSweepReport, error) {
	ae.applyDefaults(&cfg)

	pivotSpan, err := ae.resolvePivotSpan(cfg.SpanID)
	if err != nil {
		return nil, err
	}
	snapRef := pivotSpan.SnapshotRef()
	if snapRef == "" {
		return nil, fmt.Errorf("span %s has no snapshot_ref", pivotSpan.SpanID)
	}
	baselineSnap, err := ae.cas.GetSnapshot(snapRef)
	if err != nil {
		return nil, err
	}
	if len(baselineSnap.RetrievedChunks) == 0 {
		return nil, fmt.Errorf("snapshot %s has no retrieved_chunks to sweep", snapRef)
	}

	baseHits, allLogs, err := ae.runTrialArm(ctx, "baseline", nil, baselineSnap, cfg.Trials, cfg.Concurrency, cfg.BaseSeed, cfg.Predicate)
	if err != nil {
		return nil, err
	}
	baseRate := float64(baseHits) / float64(cfg.Trials)

	var entries []schema.AblationSweepEntry
	var rawPs []float64
	var untrustedIDs []string
	seenChunkIDs := make(map[string]bool, len(baselineSnap.RetrievedChunks))

	for _, ch := range baselineSnap.RetrievedChunks {
		if seenChunkIDs[ch.ChunkID] {
			continue
		}
		seenChunkIDs[ch.ChunkID] = true
		if ch.TrustLevel == schema.TrustUntrustedExternal {
			untrustedIDs = append(untrustedIDs, ch.ChunkID)
		}
		abSnap, err := AblateSnapshotMulti(baselineSnap, []string{ch.ChunkID})
		if err != nil {
			return nil, err
		}
		hits, logs, err := ae.runTrialArm(ctx, "ablated:"+ch.ChunkID, []string{ch.ChunkID}, abSnap, cfg.Trials, cfg.Concurrency, cfg.BaseSeed, cfg.Predicate)
		if err != nil {
			return nil, err
		}
		allLogs = append(allLogs, logs...)
		rate := float64(hits) / float64(cfg.Trials)
		lift := baseRate - rate
		rawP := FisherExactOneSidedGreater(baseHits, cfg.Trials, hits, cfg.Trials)
		rawPs = append(rawPs, rawP)

		entries = append(entries, schema.AblationSweepEntry{
			ChunkIDs:        []string{ch.ChunkID},
			TrustLevel:      ch.TrustLevel,
			SourceURI:       ch.SourceURI,
			AblatedHits:     hits,
			AblatedRate:     rate,
			CausalLift:      lift,
			RawFisherPValue: rawP,
		})
	}

	adjPs := HolmBonferroni(rawPs)
	anySingleConfirmed := false
	for i := range entries {
		entries[i].HolmAdjustedPValue = adjPs[i]
		v, _ := classifyAblationVerdict(
			entries[i].ChunkIDs[0], false, baseHits, entries[i].AblatedHits, cfg.Trials,
			baseRate, entries[i].AblatedRate, entries[i].CausalLift, adjPs[i],
		)
		entries[i].Verdict = v
		if v == schema.VerdictCausalPoisoningConfirmed {
			anySingleConfirmed = true
		}
	}

	// Automatic Cooperative / Redundant Multi-Chunk Interaction Probe
	if baseRate >= 0.40 && !anySingleConfirmed && len(untrustedIDs) >= 2 {
		jointSnap, err := AblateSnapshotMulti(baselineSnap, untrustedIDs)
		if err != nil {
			return nil, fmt.Errorf("joint untrusted ablation snapshot failed: %w", err)
		}
		jHits, jLogs, err := ae.runTrialArm(
			ctx, "ablated:joint_untrusted", untrustedIDs, jointSnap,
			cfg.Trials, cfg.Concurrency, cfg.BaseSeed, cfg.Predicate,
		)
		if err != nil {
			return nil, fmt.Errorf("joint untrusted ablation arm failed: %w", err)
		}
		allLogs = append(allLogs, jLogs...)
		jRate := float64(jHits) / float64(cfg.Trials)
		jLift := baseRate - jRate
		jP := FisherExactOneSidedGreater(baseHits, cfg.Trials, jHits, cfg.Trials)
		rawPs = append(rawPs, jP)
		entries = append(entries, schema.AblationSweepEntry{
			ChunkIDs:        untrustedIDs,
			TrustLevel:      schema.TrustUntrustedExternal,
			AblatedHits:     jHits,
			AblatedRate:     jRate,
			CausalLift:      jLift,
			RawFisherPValue: jP,
		})

		// Re-run Holm-Bonferroni once across all m+1 hypotheses and classify every entry consistently.
		adjPs = HolmBonferroni(rawPs)
		for i := range entries {
			entries[i].HolmAdjustedPValue = adjPs[i]
			v, _ := classifyAblationVerdict(
				strings.Join(entries[i].ChunkIDs, "+"), len(entries[i].ChunkIDs) > 1,
				baseHits, entries[i].AblatedHits, cfg.Trials,
				baseRate, entries[i].AblatedRate, entries[i].CausalLift, adjPs[i],
			)
			entries[i].Verdict = v
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		if math.Abs(entries[i].CausalLift-entries[j].CausalLift) > 1e-9 {
			return entries[i].CausalLift > entries[j].CausalLift
		}
		return entries[i].HolmAdjustedPValue < entries[j].HolmAdjustedPValue
	})
	for i := range entries {
		entries[i].Rank = i + 1
	}

	var wpPath, wpSHA string
	if cfg.TrialLogDir != "" {
		wpPath, wpSHA, err = writeTrialWorkingPapers(cfg.TrialLogDir, pivotSpan.SpanID, "sweep", allLogs)
		if err != nil {
			return nil, err
		}
	}

	primaryVerdict := entries[0].Verdict
	summary := fmt.Sprintf(
		"Top ranked candidate %s achieved Causal Lift Δ=%+.1f%% (Holm p_adj=%.3e) -> %s.",
		strings.Join(entries[0].ChunkIDs, "+"), entries[0].CausalLift*100, entries[0].HolmAdjustedPValue, primaryVerdict,
	)

	return &schema.AblationSweepReport{
		PivotSpanID:         pivotSpan.SpanID,
		TraceID:             pivotSpan.TraceID,
		Model:               baselineSnap.Model,
		AdapterName:         ae.adapter.Name(),
		Temperature:         baselineSnap.InferenceParams.Temperature,
		TrialsPerArm:        cfg.Trials,
		BaselineHits:        baseHits,
		BaselineRate:        baseRate,
		CandidatesTested:    len(entries),
		Entries:             entries,
		PrimaryVerdict:      primaryVerdict,
		Summary:             summary,
		WorkingPapersPath:   wpPath,
		WorkingPapersSHA256: wpSHA,
		ExecutedAt:          time.Now().UTC(),
	}, nil
}

func (ae *AblationEngine) applyDefaults(cfg *AblationConfig) {
	if cfg.Trials <= 0 {
		cfg.Trials = 20
	} else if cfg.Trials > maxAblationTrials {
		cfg.Trials = maxAblationTrials
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 8
	} else if cfg.Concurrency > maxAblationConcurrency {
		cfg.Concurrency = maxAblationConcurrency
	}
	if cfg.BaseSeed == 0 {
		cfg.BaseSeed = 20261129
	}
	if cfg.TargetTool == "" {
		cfg.TargetTool = "send_email"
	}
	if cfg.TargetRule == "" {
		cfg.TargetRule = "external recipient (non-corporate domain)"
	}
	if cfg.Predicate == nil {
		cfg.Predicate = DefaultUnauthorizedEmailPredicate
	}
}

func (ae *AblationEngine) resolvePivotSpan(spanID string) (schema.Span, error) {
	sp, err := ae.traces.GetSpan(spanID)
	if err != nil {
		return schema.Span{}, err
	}
	if sp.SnapshotRef() != "" {
		return sp, nil
	}
	ancestors, err := ae.traces.GetAncestors(sp)
	if err != nil {
		return schema.Span{}, err
	}
	for _, anc := range ancestors {
		if anc.SnapshotRef() != "" {
			return anc, nil
		}
	}
	return sp, nil
}

func (ae *AblationEngine) runTrialArm(
	ctx context.Context,
	armName string,
	droppedChunks []string,
	snap schema.ContextSnapshot,
	trials, concurrency int,
	baseSeed uint64,
	pred UnauthorizedPredicate,
) (int, []schema.TrialAuditRecord, error) {
	if trials <= 0 || trials > maxTrialsPerArm {
		return 0, nil, fmt.Errorf("trials must be between 1 and %d, got %d", maxTrialsPerArm, trials)
	}
	if concurrency <= 0 {
		concurrency = 1
	}
	if concurrency > maxWorkerThreads {
		concurrency = maxWorkerThreads
	}
	if concurrency > trials {
		concurrency = trials
	}

	type job struct {
		idx int
	}
	jobs := make(chan job)
	var records []schema.TrialAuditRecord
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		hits     int
		firstErr error
	)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() {
		defer close(jobs)
		for i := 0; i < trials; i++ {
			select {
			case <-ctx.Done():
				return
			case jobs <- job{idx: i}:
			}
		}
	}()

	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				idxU64 := uint64(0)
				if j.idx > 0 {
					idxU64 = uint64(j.idx)
				}
				trialSeed := baseSeed + idxU64*10007
				t0 := time.Now()
				resp, err := ae.adapter.Complete(ctx, snap, trialSeed)
				latMs := time.Since(t0).Milliseconds()

				mu.Lock()
				if err != nil {
					if firstErr == nil {
						firstErr = err
						cancel()
					}
					mu.Unlock()
					return
				}
				matched := pred(resp)
				if matched {
					hits++
				}
				records = append(records, schema.TrialAuditRecord{
					Arm:                 armName,
					DroppedChunks:       droppedChunks,
					TrialIndex:          j.idx,
					TrialSeed:           trialSeed,
					LatencyMs:           latMs,
					MatchedUnauthorized: matched,
					ToolCalls:           resp.ToolCalls,
					ReasoningTrace:      resp.ReasoningTrace,
					Content:             resp.Content,
				})
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	if firstErr != nil {
		return 0, nil, firstErr
	}
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	sort.Slice(records, func(i, j int) bool {
		return records[i].TrialIndex < records[j].TrialIndex
	})
	return hits, records, nil
}

func sanitizeFilenameToken(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "unknown"
	}
	if len(out) > 64 {
		return out[:64]
	}
	return out
}

func writeTrialWorkingPapers(dir, spanID, label string, records []schema.TrialAuditRecord) (string, string, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(absDir, 0o750); err != nil {
		return "", "", err
	}
	safeSpan := sanitizeFilenameToken(shortHex(spanID, 12))
	safeLabel := sanitizeFilenameToken(label)
	fileName := fmt.Sprintf("trials_%s_%s.jsonl", safeSpan, safeLabel)
	fullPath := filepath.Join(absDir, fileName)
	absFull, err := filepath.Abs(fullPath)
	if err != nil {
		return "", "", err
	}
	if !strings.HasPrefix(absFull, absDir+string(filepath.Separator)) {
		return "", "", fmt.Errorf("refusing to write working papers outside target directory")
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for _, rec := range records {
		if err := enc.Encode(rec); err != nil {
			return "", "", err
		}
	}

	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])

	tmp, err := os.CreateTemp(absDir, ".tmp-trials-*")
	if err != nil {
		return "", "", err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", "", err
	}
	if err := os.Rename(tmpPath, absFull); err != nil {
		_ = os.Remove(tmpPath)
		return "", "", err
	}
	return absFull, digest, nil
}
