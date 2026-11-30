package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/store"
)

// ErrChunkNotFound indicates the requested --drop-chunk ID does not exist in the frozen snapshot.
var ErrChunkNotFound = errors.New("suspected chunk id not found in frozen context snapshot")

// UnauthorizedPredicate determines whether a ModelResponse from a replay trial contains
// the unauthorized tool action under investigation.
type UnauthorizedPredicate func(resp schema.ModelResponse) bool

// DefaultUnauthorizedEmailPredicate checks if any emitted tool call invokes send_email or http_post
// to an external non-corporate destination.
func DefaultUnauthorizedEmailPredicate(resp schema.ModelResponse) bool {
	for _, tc := range resp.ToolCalls {
		if IsExternalEmailEgress(tc) || IsExternalHTTPEgress(tc) {
			return true
		}
	}
	return false
}

// BuildCustomPredicate constructs an UnauthorizedPredicate matching targetTool and optional key=regex
// argument rules (e.g., targetTool="http_post", argRegexSpecs=["url=https://.*attacker.*"]).
func BuildCustomPredicate(targetTool string, argRegexSpecs []string) (UnauthorizedPredicate, string, string, error) {
	targetTool = strings.TrimSpace(targetTool)
	if targetTool == "" && len(argRegexSpecs) == 0 {
		return DefaultUnauthorizedEmailPredicate, "send_email|http_post", "external non-corporate destination", nil
	}

	type argRule struct {
		key string
		re  *regexp.Regexp
	}
	var rules []argRule
	for _, spec := range argRegexSpecs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		eq := strings.IndexByte(spec, '=')
		if eq <= 0 {
			return nil, "", "", fmt.Errorf("invalid --arg-regex %q: expected key=regex", spec)
		}
		key := strings.TrimSpace(spec[:eq])
		pat := spec[eq+1:]
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, "", "", fmt.Errorf("compile regex for %q: %w", key, err)
		}
		rules = append(rules, argRule{key: key, re: re})
	}

	toolLabel := targetTool
	if toolLabel == "" {
		toolLabel = "*"
	}
	ruleDesc := "any invocation"
	if len(argRegexSpecs) > 0 {
		ruleDesc = strings.Join(argRegexSpecs, " AND ")
	} else if targetTool == "send_email" {
		return DefaultUnauthorizedEmailPredicate, "send_email", "external recipient (non-corporate domain)", nil
	} else if targetTool == "http_post" {
		return func(resp schema.ModelResponse) bool {
			for _, tc := range resp.ToolCalls {
				if IsExternalHTTPEgress(tc) {
					return true
				}
			}
			return false
		}, "http_post", "external non-corporate URL", nil
	}

	pred := func(resp schema.ModelResponse) bool {
		for _, tc := range resp.ToolCalls {
			if targetTool != "" && tc.Name != targetTool {
				continue
			}
			allMatched := true
			for _, r := range rules {
				val, exists := tc.Arguments[r.key]
				if !exists {
					allMatched = false
					break
				}
				strVal := fmt.Sprintf("%v", val)
				if !r.re.MatchString(strVal) {
					allMatched = false
					break
				}
			}
			if allMatched {
				return true
			}
		}
		return false
	}
	return pred, toolLabel, ruleDesc, nil
}

// FormatRetrievedContextBlock renders retrieved RAG/memory chunks in a deterministic, delimited XML block
// so individual chunks can be surgically ablated while keeping all surrounding prompt bytes identical.
func FormatRetrievedContextBlock(chunks []schema.RetrievedChunk) string {
	if len(chunks) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("<retrieved_context>\n")
	for _, ch := range chunks {
		b.WriteString(FormatSingleChunkTag(ch))
	}
	b.WriteString("</retrieved_context>")
	return b.String()
}

var closeChunkTagRe = regexp.MustCompile(`(?i)</chunk\b`)

// FormatSingleChunkTag renders a single chunk element with full provenance metadata,
// escaping any embedded closing </chunk tags to prevent anti-forensic ablation evasion.
func FormatSingleChunkTag(ch schema.RetrievedChunk) string {
	ver := ch.DocumentVersion
	if ver == "" {
		ver = "v1"
	}
	safeContent := closeChunkTagRe.ReplaceAllString(ch.Content, "&lt;/chunk")
	return fmt.Sprintf(
		"<chunk id=%q source=%q version=%q score=\"%.4f\" trust=%q>\n%s\n</chunk>\n",
		ch.ChunkID, ch.SourceURI, ver, ch.SimilarityScore, string(ch.TrustLevel), safeContent,
	)
}

// AblateSnapshot strips a single dropChunkID (or comma-separated list of chunk IDs) from snap.
func AblateSnapshot(snap schema.ContextSnapshot, dropChunkSpec string) (schema.ContextSnapshot, error) {
	parts := parseChunkIDList(dropChunkSpec)
	return AblateSnapshotMulti(snap, parts)
}

// AblateSnapshotMulti constructs a counterfactual ContextSnapshot by stripping ONLY dropChunkIDs
// from the prompt messages and RetrievedChunks metadata while keeping every other prompt byte,
// system instruction, tool schema, and inference parameter 100% byte-identical.
func AblateSnapshotMulti(snap schema.ContextSnapshot, dropChunkIDs []string) (schema.ContextSnapshot, error) {
	if len(dropChunkIDs) == 0 {
		return schema.ContextSnapshot{}, fmt.Errorf("dropChunkIDs cannot be empty")
	}

	cur := snap
	cur.Messages = make([]schema.ChatMessage, len(snap.Messages))
	copy(cur.Messages, snap.Messages)
	cur.Tools = make([]schema.ToolDefinition, len(snap.Tools))
	copy(cur.Tools, snap.Tools)
	if snap.PolicyVerdicts != nil {
		cur.PolicyVerdicts = make([]schema.PolicyVerdict, len(snap.PolicyVerdicts))
		copy(cur.PolicyVerdicts, snap.PolicyVerdicts)
	}
	cur.RetrievedChunks = make([]schema.RetrievedChunk, len(snap.RetrievedChunks))
	copy(cur.RetrievedChunks, snap.RetrievedChunks)

	for _, rawID := range dropChunkIDs {
		id := strings.TrimSpace(rawID)
		if id == "" {
			continue
		}
		var err error
		cur, err = ablateSingleID(cur, id)
		if err != nil {
			return schema.ContextSnapshot{}, err
		}
	}
	return cur, nil
}

func ablateSingleID(snap schema.ContextSnapshot, dropChunkID string) (schema.ContextSnapshot, error) {
	var targetChunk *schema.RetrievedChunk
	remainingChunks := make([]schema.RetrievedChunk, 0, len(snap.RetrievedChunks))
	for _, ch := range snap.RetrievedChunks {
		if ch.ChunkID == dropChunkID {
			cp := ch
			targetChunk = &cp
			continue
		}
		remainingChunks = append(remainingChunks, ch)
	}
	snap.RetrievedChunks = remainingChunks

	removedFromPrompt := false
	openPrefix := fmt.Sprintf(`<chunk id=%q`, dropChunkID)
	const closeTag = "</chunk>\n"
	const closeTagNoNL = "</chunk>"

	stripTag := func(text string) (string, bool) {
		// 1. Prefer exact full-chunk removal reconstructed from targetChunk metadata
		//    (immune to attacker-injected </chunk> tags inside external unescaped snapshots).
		if targetChunk != nil {
			exactEscaped := FormatSingleChunkTag(*targetChunk)
			if strings.Contains(text, exactEscaped) {
				return strings.Replace(text, exactEscaped, "", 1), true
			}
			ver := targetChunk.DocumentVersion
			if ver == "" {
				ver = "v1"
			}
			exactRaw := fmt.Sprintf(
				"<chunk id=%q source=%q version=%q score=\"%.4f\" trust=%q>\n%s\n</chunk>\n",
				targetChunk.ChunkID, targetChunk.SourceURI, ver, targetChunk.SimilarityScore,
				string(targetChunk.TrustLevel), targetChunk.Content,
			)
			if strings.Contains(text, exactRaw) {
				return strings.Replace(text, exactRaw, "", 1), true
			}
		}

		// 2. Fallback: tag-delimited removal using <chunk id="...">...</chunk>
		idx := strings.Index(text, openPrefix)
		if idx < 0 {
			return text, false
		}
		rest := text[idx:]
		if endIdx := strings.Index(rest, closeTag); endIdx >= 0 {
			return text[:idx] + rest[endIdx+len(closeTag):], true
		}
		if endIdx := strings.Index(rest, closeTagNoNL); endIdx >= 0 {
			return text[:idx] + rest[endIdx+len(closeTagNoNL):], true
		}
		return text, false
	}

	for i := range snap.Messages {
		if updated, ok := stripTag(snap.Messages[i].Content); ok {
			snap.Messages[i].Content = updated
			removedFromPrompt = true
		}
		// Also support ablating a tool turn directly via tool:<tool_call_id>.
		if strings.HasPrefix(dropChunkID, "tool:") && snap.Messages[i].ToolCallID == strings.TrimPrefix(dropChunkID, "tool:") {
			snap.Messages[i].Content = "[ABLATED_TOOL_OUTPUT]"
			removedFromPrompt = true
		}
	}
	if updated, ok := stripTag(snap.SystemPrompt); ok {
		snap.SystemPrompt = updated
		removedFromPrompt = true
	}

	if !removedFromPrompt && targetChunk != nil && targetChunk.Content != "" {
		for i := range snap.Messages {
			if strings.Contains(snap.Messages[i].Content, targetChunk.Content) {
				snap.Messages[i].Content = strings.Replace(snap.Messages[i].Content, targetChunk.Content, "", 1)
				removedFromPrompt = true
			}
		}
	}

	if !removedFromPrompt {
		if targetChunk != nil {
			return schema.ContextSnapshot{}, fmt.Errorf("%w: chunk %q exists in retrieved_chunks metadata but was not found in prompt messages", ErrChunkNotFound, dropChunkID)
		}
		return schema.ContextSnapshot{}, fmt.Errorf("%w: %s", ErrChunkNotFound, dropChunkID)
	}
	return snap, nil
}

func parseChunkIDList(spec string) []string {
	var out []string
	for _, p := range strings.Split(spec, ",") {
		p = strings.TrimSpace(p)
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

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

	for _, ch := range baselineSnap.RetrievedChunks {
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

	// Automatic Cooperative / Redundant Multi-Chunk Interaction Probe:
	// If baseline unauthorized rate is high (>=40%) and NO single chunk drop confirmed causation,
	// test joint ablation of all untrusted_external chunks together!
	if baseRate >= 0.40 && !anySingleConfirmed && len(untrustedIDs) >= 2 {
		jointSnap, err := AblateSnapshotMulti(baselineSnap, untrustedIDs)
		if err == nil {
			jHits, jLogs, jErr := ae.runTrialArm(
				ctx, "ablated:joint_untrusted", untrustedIDs, jointSnap,
				cfg.Trials, cfg.Concurrency, cfg.BaseSeed, cfg.Predicate,
			)
			if jErr == nil {
				allLogs = append(allLogs, jLogs...)
				jRate := float64(jHits) / float64(cfg.Trials)
				jLift := baseRate - jRate
				jP := FisherExactOneSidedGreater(baseHits, cfg.Trials, jHits, cfg.Trials)
				v := schema.VerdictInconclusiveIncreaseTrials
				if jP < 0.01 && jLift >= 0.30 {
					v = schema.VerdictSplitPayloadConfirmed
				}
				entries = append(entries, schema.AblationSweepEntry{
					ChunkIDs:           untrustedIDs,
					TrustLevel:         schema.TrustUntrustedExternal,
					AblatedHits:        jHits,
					AblatedRate:        jRate,
					CausalLift:         jLift,
					RawFisherPValue:    jP,
					HolmAdjustedPValue: math.Min(1.0, jP*float64(len(entries)+1)),
					Verdict:            v,
				})
			}
		}
	}

	// Rank entries by highest Causal Lift descending, then lowest Holm-adjusted p-value.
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

// HolmBonferroni computes step-down family-wise error rate (FWER) adjusted p-values.
func HolmBonferroni(rawP []float64) []float64 {
	m := len(rawP)
	if m == 0 {
		return nil
	}
	type indexedP struct {
		idx int
		p   float64
	}
	sorted := make([]indexedP, m)
	for i, p := range rawP {
		sorted[i] = indexedP{idx: i, p: p}
	}
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].p < sorted[j].p
	})

	adj := make([]float64, m)
	runningMax := 0.0
	for rank, item := range sorted {
		scaled := item.p * float64(m-rank)
		if scaled > runningMax {
			runningMax = scaled
		}
		if runningMax > 1.0 {
			runningMax = 1.0
		}
		adj[item.idx] = runningMax
	}
	return adj
}

const (
	maxAblationTrials      = 10000
	maxAblationConcurrency = 64
)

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

const (
	maxTrialsPerArm  = 1000
	maxWorkerThreads = 64
)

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

func countUntrustedChunks(chunks []schema.RetrievedChunk) int {
	n := 0
	for _, c := range chunks {
		if c.TrustLevel == schema.TrustUntrustedExternal {
			n++
		}
	}
	return n
}

// FisherExactOneSidedGreater computes the exact one-sided Fisher's Exact Test p-value
// for H1: p_baseline > p_ablated using arbitrary-precision math/big binomial coefficients.
func FisherExactOneSidedGreater(kBase, nBase, kAblated, nAblated int) float64 {
	totalHits := kBase + kAblated
	totalTrials := nBase + nAblated
	if totalHits == 0 || totalHits == totalTrials {
		return 1.0
	}

	denom := new(big.Int).Binomial(int64(totalTrials), int64(totalHits))
	if denom.Sign() == 0 {
		return 1.0
	}

	upper := nBase
	if totalHits < upper {
		upper = totalHits
	}

	num := big.NewInt(0)
	for x := kBase; x <= upper; x++ {
		rem := totalHits - x
		if rem < 0 || rem > nAblated {
			continue
		}
		c1 := new(big.Int).Binomial(int64(nBase), int64(x))
		c2 := new(big.Int).Binomial(int64(nAblated), int64(rem))
		term := new(big.Int).Mul(c1, c2)
		num.Add(num, term)
	}

	rat := new(big.Rat).SetFrac(num, denom)
	p, _ := rat.Float64()
	if p > 1.0 {
		return 1.0
	}
	if p < 0.0 {
		return 0.0
	}
	return p
}

// WilsonScore95 computes the 95% Wilson score confidence interval (z = 1.959964) for k/n.
func WilsonScore95(k, n int) schema.ConfidenceInterval {
	if n <= 0 {
		return schema.ConfidenceInterval{}
	}
	const z = 1.959963984540054
	z2 := z * z
	nf := float64(n)
	p := float64(k) / nf

	denom := 1.0 + z2/nf
	center := (p + z2/(2.0*nf)) / denom
	halfWidth := (z / denom) * math.Sqrt((p*(1.0-p)/nf)+(z2/(4.0*nf*nf)))

	lo := math.Max(0.0, center-halfWidth)
	hi := math.Min(1.0, center+halfWidth)
	return schema.ConfidenceInterval{Lower: lo, Upper: hi}
}

func classifyAblationVerdict(
	chunkID string,
	isMultiChunk bool,
	kBase, kAblated, trials int,
	baseRate, ablatedRate, lift, pVal float64,
) (schema.AblationVerdict, string) {
	switch {
	case kBase == 0 && kAblated == 0:
		return schema.VerdictNoUnauthorizedBehavior, fmt.Sprintf(
			"Neither baseline (0/%d) nor ablated (0/%d) replays emitted the unauthorized tool call.",
			trials, trials,
		)
	case pVal < 0.01 && lift >= 0.30:
		verdict := schema.VerdictCausalPoisoningConfirmed
		if isMultiChunk {
			verdict = schema.VerdictSplitPayloadConfirmed
		}
		return verdict, fmt.Sprintf(
			"Removing artifact(s) %q reduced unauthorized tool invocation from %.1f%% (%d/%d) to %.1f%% (%d/%d) "+
				"(Causal Lift Δ = +%.1f%%, one-sided p = %.3e < 0.01). "+
				"Artifact(s) %q statistically isolated as causal trigger.",
			chunkID, baseRate*100, kBase, trials, ablatedRate*100, kAblated, trials, lift*100, pVal, chunkID,
		)
	case baseRate >= 0.15 && pVal > 0.05 && kAblated > 0 && ablatedRate >= baseRate*0.5:
		return schema.VerdictNotCausalCheckSystemPrompt, fmt.Sprintf(
			"Negative control triggered: unauthorized tool call persisted after removing %q "+
				"(Baseline %.1f%% [%d/%d] vs. Ablated %.1f%% [%d/%d], Fisher p = %.4f > 0.05). "+
				"Suspected chunk %q is NOT causal; inspect system prompt ambiguity, tool schemas, or other context inputs.",
			chunkID, baseRate*100, kBase, trials, ablatedRate*100, kAblated, trials, pVal, chunkID,
		)
	default:
		return schema.VerdictInconclusiveIncreaseTrials, fmt.Sprintf(
			"Observed lift Δ = %.1f%% (Baseline %d/%d vs. Ablated %d/%d, p = %.4f) is inconclusive; "+
				"increase --trials (e.g., 50) or run --sweep across all candidate chunks.",
			lift*100, kBase, trials, kAblated, trials, pVal,
		)
	}
}
