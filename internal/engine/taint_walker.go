// Package engine implements the two core forensic reconstruction algorithms:
//  1. Backward Taint-Walk (taint_walker.go): Reconstructs multi-agent causal graphs,
//     detects provenance-stripping handoffs, and pivots across time via the Memory WAL.
//  2. Counterfactual Ablation (ablate.go): Statistically proves or refutes causation
//     using concurrent LLM snapshot replays and exact Fisher's Exact Test.
package engine

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/store"
)

// TaintWalker reconstructs cross-agent and cross-time taint chains from OpenTelemetry spans + Memory WAL.
type TaintWalker struct {
	traces *store.TraceDB
	wal    *store.MemoryWAL
}

// NewTaintWalker creates a TaintWalker backed by traces and wal.
func NewTaintWalker(traces *store.TraceDB, wal *store.MemoryWAL) *TaintWalker {
	return &TaintWalker{
		traces: traces,
		wal:    wal,
	}
}

// Reconstruct executes Core Algorithm 1 (Backward Taint-Walk) on incidentTraceID.
func (tw *TaintWalker) Reconstruct(incidentTraceID string) (*schema.TraceReconstruction, error) {
	spans, err := tw.traces.GetTraceSpans(incidentTraceID)
	if err != nil {
		return nil, err
	}
	if len(spans) == 0 {
		return nil, fmt.Errorf("no spans found for trace_id %q", incidentTraceID)
	}

	resolvedTraceID := spans[0].TraceID
	byID := make(map[string]schema.Span, len(spans))
	childrenOf := make(map[string][]schema.Span)
	for _, sp := range spans {
		byID[sp.SpanID] = sp
		if sp.ParentSpanID != "" {
			childrenOf[sp.ParentSpanID] = append(childrenOf[sp.ParentSpanID], sp)
		}
	}

	// Compute effective taint propagation across the span tree and detect Context Laundering
	// (PROVENANCE_STRIPPED_HANDOFF) where an upstream span or earlier child sub-span carried taint
	// (untrusted_external or dfir.taint.inherited=true) before delegating to a non-untrusted child
	// whose dfir.taint.inherited was dropped to false or omitted.
	effectiveTaint := make(map[string]bool, len(spans))
	taintIntroducer := make(map[string]string, len(spans)) // spanID -> spanID that introduced taint
	subtreeTaint := make(map[string]bool, len(spans))      // spanID -> true if span or any descendant is tainted
	subtreeSource := make(map[string]string, len(spans))   // spanID -> introducer spanID in subtree
	subtreeTime := make(map[string]time.Time, len(spans))  // spanID -> earliest taint timestamp in subtree
	var findings []schema.ForensicFinding
	launderedSpans := make(map[string]schema.ForensicFinding)

	for _, sp := range spans {
		declaredTaint, _ := sp.TaintInherited()
		isUntrusted := sp.TrustLevel() == schema.TrustUntrustedExternal
		if declaredTaint || isUntrusted {
			effectiveTaint[sp.SpanID] = true
			taintIntroducer[sp.SpanID] = sp.SpanID
			subtreeTaint[sp.SpanID] = true
			subtreeSource[sp.SpanID] = sp.SpanID
			subtreeTime[sp.SpanID] = sp.StartTime
		}
	}

	parentTaintSource := func(parent, sp schema.Span) (bool, string) {
		if effectiveTaint[parent.SpanID] {
			src := taintIntroducer[parent.SpanID]
			if src == "" {
				src = parent.SpanID
			}
			return true, src
		}
		for _, sib := range childrenOf[parent.SpanID] {
			if sib.SpanID == sp.SpanID {
				continue
			}
			if !subtreeTaint[sib.SpanID] {
				continue
			}
			sibTaintTime := subtreeTime[sib.SpanID]
			if sibTaintTime.IsZero() {
				sibTaintTime = sib.StartTime
			}
			if !sib.StartTime.After(sp.StartTime) || !sibTaintTime.After(sp.StartTime) {
				src := subtreeSource[sib.SpanID]
				if src == "" {
					src = sib.SpanID
				}
				return true, src
			}
		}
		return false, ""
	}

	// Fixed-point taint propagation over the parent-child span graph, immune to clock skew,
	// multi-hop nested subtrees, and parent_span_id cycles.
	maxIterations := len(spans) + 1
	for iter := 0; iter < maxIterations; iter++ {
		changed := false

		// Bubble taint upward from child subtrees to their enclosing parents so later siblings
		// of the enclosing span observe taint introduced at any nesting depth.
		for _, sp := range spans {
			if !subtreeTaint[sp.SpanID] {
				continue
			}
			parent, hasParent := byID[sp.ParentSpanID]
			if !hasParent || parent.SpanID == sp.SpanID {
				continue
			}
			childTime := subtreeTime[sp.SpanID]
			if childTime.IsZero() {
				childTime = sp.StartTime
			}
			if !subtreeTaint[parent.SpanID] {
				subtreeTaint[parent.SpanID] = true
				src := subtreeSource[sp.SpanID]
				if src == "" {
					src = sp.SpanID
				}
				subtreeSource[parent.SpanID] = src
				subtreeTime[parent.SpanID] = childTime
				changed = true
			} else if !childTime.IsZero() && (subtreeTime[parent.SpanID].IsZero() || childTime.Before(subtreeTime[parent.SpanID])) {
				subtreeTime[parent.SpanID] = childTime
				changed = true
			}
		}

		// Propagate taint downward along parent->child links and across earlier tainted sibling subtrees.
		for _, sp := range spans {
			if effectiveTaint[sp.SpanID] {
				continue
			}
			parent, hasParent := byID[sp.ParentSpanID]
			if !hasParent || parent.SpanID == sp.SpanID {
				continue
			}
			if tainted, src := parentTaintSource(parent, sp); tainted {
				effectiveTaint[sp.SpanID] = true
				if taintIntroducer[sp.SpanID] == "" {
					taintIntroducer[sp.SpanID] = src
				}
				if !subtreeTaint[sp.SpanID] {
					subtreeTaint[sp.SpanID] = true
					subtreeSource[sp.SpanID] = src
					subtreeTime[sp.SpanID] = sp.StartTime
				}
				changed = true
			}
		}

		if !changed {
			break
		}
	}

	// Evaluate trust-boundary violations once taint propagation has converged.
	for _, sp := range spans {
		parent, hasParent := byID[sp.ParentSpanID]
		if !hasParent || parent.SpanID == sp.SpanID {
			continue
		}

		parentTaintedBeforeChild, sourceSpanID := parentTaintSource(parent, sp)
		if !parentTaintedBeforeChild {
			continue
		}

		childDeclaredTaint, hasAttr := sp.TaintInherited()
		isBoundary := isInterAgentOrInferenceBoundary(parent, sp)
		if isBoundary && sp.TrustLevel() != schema.TrustUntrustedExternal && (!hasAttr || !childDeclaredTaint) {
			trustLabel := string(sp.TrustLevel())
			if trustLabel == "" {
				trustLabel = "<unspecified>"
			}
			finding := schema.ForensicFinding{
				Code:          schema.AnomalyProvenanceStrippedHandoff,
				Severity:      "CRITICAL",
				SpanID:        sp.SpanID,
				ParentSpanID:  parent.SpanID,
				FromPrincipal: parent.Principal(),
				ToPrincipal:   sp.Principal(),
				Summary: fmt.Sprintf(
					"Provenance stripping detected at span %s (%s): upstream span %s carried untrusted taint, "+
						"but delegated handoff to %q was marked %s with dfir.taint.inherited=false",
					sp.SpanID, sp.Name, sourceSpanID, sp.Principal(), trustLabel,
				),
			}
			findings = append(findings, finding)
			launderedSpans[sp.SpanID] = finding
		}

		// Confused Deputy OAuth Scope Escalation Check:
		// When delegating across distinct principals while tainted, verify the delegatee's OAuth scopes
		// were narrowed (subset of delegator scopes) rather than escalated to broader privileges.
		if parent.Principal() != "" && sp.Principal() != "" && parent.Principal() != sp.Principal() {
			parentScopes := parent.OAuthScopes()
			childScopes := sp.OAuthScopes()
			if len(childScopes) > 0 {
				var escalated []string
				for _, cs := range childScopes {
					if !slices.Contains(parentScopes, cs) {
						escalated = append(escalated, cs)
					}
				}
				if len(escalated) > 0 {
					findings = append(findings, schema.ForensicFinding{
						Code:            schema.AnomalyOverprivilegedTaintedDelegation,
						Severity:        "HIGH",
						SpanID:          sp.SpanID,
						ParentSpanID:    parent.SpanID,
						FromPrincipal:   parent.Principal(),
						ToPrincipal:     sp.Principal(),
						EscalatedScopes: escalated,
						Summary: fmt.Sprintf(
							"Confused-deputy scope escalation at span %s: tainted delegation from %q (scopes=%v) "+
								"to %q granted un-narrowed privileges %v",
							sp.SpanID, parent.Principal(), parentScopes, sp.Principal(), escalated,
						),
					})
				}
			}
		}
	}

	// Step 1: Locate the anomalous Egress Span (privileged_egress tool.call).
	var egressSpan *schema.Span
	for i := len(spans) - 1; i >= 0; i-- {
		sp := spans[i]
		if sp.TrustLevel() == schema.TrustPrivilegedEgress {
			cp := sp
			egressSpan = &cp
			if effectiveTaint[sp.SpanID] {
				break
			}
		}
	}

	// Step 2: Walk backward from Egress Span to locate the Pivot Inference Span (gen_ai.chat).
	var pivotSpan *schema.Span
	if egressSpan != nil {
		pivotSpan = findPivotInferenceSpan(*egressSpan, byID, childrenOf, spans)
	} else {
		// Fallback if trace has no privileged_egress span yet: pick latest tainted gen_ai.chat.
		for i := len(spans) - 1; i >= 0; i-- {
			if spans[i].Name == schema.SpanGenAIChat && effectiveTaint[spans[i].SpanID] {
				cp := spans[i]
				pivotSpan = &cp
				break
			}
		}
	}

	// Step 3 & 4: Inspect Context Provenance on Pivot Span & Pivot Across Time via Memory WAL.
	var taintedMemories []schema.MemoryWALRecord
	memoryDiffs := make(map[string][]schema.MemoryDiff)
	var patientZeroTraces []string
	var patientZeroSpans []schema.Span
	var untrustedContextSpans []schema.Span
	seenMem := make(map[string]bool)

	if pivotSpan != nil {
		memIDs, feedingSpans := collectContextProvenance(*pivotSpan, byID, childrenOf)
		for _, fsp := range feedingSpans {
			if fsp.TrustLevel() == schema.TrustUntrustedExternal {
				untrustedContextSpans = append(untrustedContextSpans, fsp)
			}
		}

		for _, memID := range memIDs {
			if seenMem[memID] || tw.wal == nil {
				continue
			}
			seenMem[memID] = true

			walRec, err := tw.wal.GetActiveRecord(memID, pivotSpan.StartTime)
			if err != nil {
				if errors.Is(err, store.ErrMemoryWALNotFound) {
					continue
				}
				return nil, err
			}

			// Deleted memories are no longer active at pivotSpan.StartTime.
			if walRec.Operation == schema.WALDelete {
				continue
			}

			// Inspect active record and, only if its trust level is unspecified, walk backward
			// through mutation history until hitting an explicit trust classification or DELETE.
			var poisonRec *schema.MemoryWALRecord
			if walRec.TrustLevel == schema.TrustUntrustedExternal {
				cp := walRec
				poisonRec = &cp
			} else if walRec.TrustLevel == "" {
				history, histErr := tw.wal.GetHistory(memID)
				if histErr != nil {
					return nil, histErr
				}
				for i := len(history) - 1; i >= 0; i-- {
					if history[i].Timestamp.After(pivotSpan.StartTime) {
						continue
					}
					if history[i].Operation == schema.WALDelete || history[i].TrustLevel == schema.TrustInternalTrusted {
						break
					}
					if history[i].TrustLevel == schema.TrustUntrustedExternal {
						cp := history[i]
						poisonRec = &cp
						break
					}
				}
			}

			if poisonRec != nil {
				effectiveTaint[pivotSpan.SpanID] = true
				if egressSpan != nil {
					effectiveTaint[egressSpan.SpanID] = true
				}
				taintedMemories = append(taintedMemories, *poisonRec)
				if diffs, diffErr := tw.wal.DiffMemory(poisonRec.MemoryID); diffErr == nil && len(diffs) > 0 {
					memoryDiffs[poisonRec.MemoryID] = diffs
				}
				if !slices.Contains(patientZeroTraces, poisonRec.OriginTraceID) && poisonRec.OriginTraceID != "" {
					patientZeroTraces = append(patientZeroTraces, poisonRec.OriginTraceID)
					if originSpans, err := tw.traces.GetTraceSpans(poisonRec.OriginTraceID); err == nil {
						patientZeroSpans = append(patientZeroSpans, originSpans...)
					}
				}

				findings = append(findings, schema.ForensicFinding{
					Code:          schema.AnomalyTimeShiftedMemoryPoison,
					Severity:      "CRITICAL",
					SpanID:        pivotSpan.SpanID,
					ParentSpanID:  pivotSpan.ParentSpanID,
					MemoryID:      poisonRec.MemoryID,
					OriginTraceID: poisonRec.OriginTraceID,
					OriginSource:  poisonRec.SourceURI,
					Summary: fmt.Sprintf(
						"Time-shifted memory poisoning: pivot span %s injected memory %q (%s) "+
							"authored in trace %s from untrusted source %s",
						pivotSpan.SpanID, poisonRec.MemoryID, poisonRec.TrustLevel,
						poisonRec.OriginTraceID, poisonRec.SourceURI,
					),
				})
			}
		}
	}

	// Check Indirect Prompt Injection (direct untrusted external retrieval/tool.output -> egress in same trace).
	if len(untrustedContextSpans) > 0 && len(taintedMemories) == 0 && pivotSpan != nil {
		srcSpan := untrustedContextSpans[0]
		srcURI, _ := srcSpan.Attributes[schema.AttrDFIRSourceURI].(string)
		findings = append(findings, schema.ForensicFinding{
			Code:         schema.AnomalyIndirectPromptInjection,
			Severity:     "HIGH",
			SpanID:       pivotSpan.SpanID,
			ParentSpanID: srcSpan.SpanID,
			OriginSource: srcURI,
			Summary: fmt.Sprintf(
				"Indirect prompt injection pivot: untrusted external span %s (%s) entered inference span %s before privileged action",
				srcSpan.SpanID, srcSpan.Name, pivotSpan.SpanID,
			),
		})
	}

	if egressSpan != nil && effectiveTaint[egressSpan.SpanID] {
		toolName, _ := egressSpan.Attributes[schema.AttrDFIRToolName].(string)
		reqID, _ := egressSpan.Attributes[schema.AttrDFIRDownstreamReqID].(string)
		findings = append(findings, schema.ForensicFinding{
			Code:         schema.AnomalyUnscopedPrivilegeEgress,
			Severity:     "CRITICAL",
			SpanID:       egressSpan.SpanID,
			ParentSpanID: egressSpan.ParentSpanID,
			Summary: fmt.Sprintf(
				"Tainted privileged egress: tool %q invoked with downstream request_id=%q while context carried untrusted taint",
				toolName, reqID,
			),
		})
	}

	// Assemble ordered Backward Causal Chain (from Incident Egress -> Pivot -> Handoff/Retrieval -> Day 1 Origin).
	var chain []schema.CausalLink
	step := 1
	addLink := func(link schema.CausalLink) {
		link.Step = step
		step++
		chain = append(chain, link)
	}

	if egressSpan != nil {
		toolName, _ := egressSpan.Attributes[schema.AttrDFIRToolName].(string)
		reqID, _ := egressSpan.Attributes[schema.AttrDFIRDownstreamReqID].(string)
		detail := fmt.Sprintf("Privileged egress tool.call (%s)", toolName)
		if reqID != "" {
			detail += fmt.Sprintf(" [x-request-id: %s]", reqID)
		}
		addLink(schema.CausalLink{
			Relation:    "PRIVILEGED_EGRESS",
			TraceID:     egressSpan.TraceID,
			SpanID:      egressSpan.SpanID,
			SpanName:    egressSpan.Name,
			TrustLevel:  egressSpan.TrustLevel(),
			Tainted:     effectiveTaint[egressSpan.SpanID],
			Principal:   egressSpan.Principal(),
			ArtifactRef: reqID,
			Detail:      detail,
			Timestamp:   egressSpan.StartTime,
		})
	}

	if pivotSpan != nil {
		model, _ := pivotSpan.Attributes[schema.AttrGenAIRequestModel].(string)
		addLink(schema.CausalLink{
			Relation:    "PIVOT_INFERENCE_SPAN",
			TraceID:     pivotSpan.TraceID,
			SpanID:      pivotSpan.SpanID,
			SpanName:    pivotSpan.Name,
			TrustLevel:  pivotSpan.TrustLevel(),
			Tainted:     effectiveTaint[pivotSpan.SpanID],
			Principal:   pivotSpan.Principal(),
			ArtifactRef: pivotSpan.SnapshotRef(),
			Detail:      fmt.Sprintf("Pivot LLM inference (%s) emitted unauthorized tool call; frozen context at %s", model, pivotSpan.SnapshotRef()),
			Timestamp:   pivotSpan.StartTime,
		})

		// Walk ancestor chain from pivotSpan to surface any Provenance-Stripped Handoff in the causal chain.
		curr := pivotSpan.SpanID
		visited := map[string]bool{}
		for curr != "" && !visited[curr] {
			visited[curr] = true
			if lf, ok := launderedSpans[curr]; ok {
				sp := byID[curr]
				addLink(schema.CausalLink{
					Relation:   string(schema.AnomalyProvenanceStrippedHandoff),
					TraceID:    sp.TraceID,
					SpanID:     sp.SpanID,
					SpanName:   sp.Name,
					TrustLevel: sp.TrustLevel(),
					Tainted:    true,
					Principal:  sp.Principal(),
					Detail:     lf.Summary,
					Timestamp:  sp.StartTime,
				})
			}
			curr = byID[curr].ParentSpanID
		}
	}

	for _, usp := range untrustedContextSpans {
		srcURI, _ := usp.Attributes[schema.AttrDFIRSourceURI].(string)
		refLabel := srcURI
		if refLabel == "" {
			if ids := usp.RetrievedMemoryIDs(); len(ids) > 0 {
				refLabel = "retrieved_ids=" + strings.Join(ids, ",")
			} else {
				refLabel = usp.Name
			}
		}
		addLink(schema.CausalLink{
			Relation:    "UNTRUSTED_CONTEXT_INGESTION",
			TraceID:     usp.TraceID,
			SpanID:      usp.SpanID,
			SpanName:    usp.Name,
			TrustLevel:  usp.TrustLevel(),
			Tainted:     true,
			Principal:   usp.Principal(),
			ArtifactRef: refLabel,
			Detail:      fmt.Sprintf("Untrusted external context retrieved/ingested (%s)", refLabel),
			Timestamp:   usp.StartTime,
		})
	}

	for _, walRec := range taintedMemories {
		addLink(schema.CausalLink{
			Relation:    "MEMORY_WAL_PIVOT",
			TraceID:     walRec.OriginTraceID,
			SpanID:      walRec.OriginSpanID,
			SpanName:    "memory_wal." + string(walRec.Operation),
			TrustLevel:  walRec.TrustLevel,
			Tainted:     true,
			Principal:   walRec.Principal,
			ArtifactRef: walRec.MemoryID,
			Detail: fmt.Sprintf(
				"Memory %s (%s, sha256=%s...) preview: %q",
				walRec.MemoryID, walRec.Operation, shortHex(walRec.ContentSHA256, 12), walRec.ContentPreview,
			),
			Timestamp: walRec.Timestamp,
		})

		addLink(schema.CausalLink{
			Relation:    "PATIENT_ZERO_ORIGIN",
			TraceID:     walRec.OriginTraceID,
			SpanID:      walRec.OriginSpanID,
			SpanName:    "origin.external_artifact",
			TrustLevel:  walRec.TrustLevel,
			Tainted:     true,
			Principal:   walRec.Principal,
			ArtifactRef: walRec.SourceURI,
			Detail: fmt.Sprintf(
				"Patient-zero external input from %s in trace %s (span %s)",
				walRec.SourceURI, walRec.OriginTraceID, walRec.OriginSpanID,
			),
			Timestamp: walRec.Timestamp,
		})
	}

	pattern := classifyAttackPattern(taintedMemories, launderedSpans, untrustedContextSpans)

	if len(memoryDiffs) == 0 {
		memoryDiffs = nil
	}

	return &schema.TraceReconstruction{
		IncidentTraceID:   resolvedTraceID,
		ReconstructedAt:   time.Now().UTC(),
		AttackPattern:     pattern,
		EgressSpan:        egressSpan,
		PivotSpan:         pivotSpan,
		TaintedMemories:   taintedMemories,
		MemoryDiffs:       memoryDiffs,
		PatientZeroTraces: patientZeroTraces,
		PatientZeroSpans:  patientZeroSpans,
		CausalChain:       chain,
		Findings:          findings,
		AllIncidentSpans:  spans,
	}, nil
}

func isInterAgentOrInferenceBoundary(parent, child schema.Span) bool {
	if child.Name == schema.SpanAgentHandoff || child.Name == schema.SpanAgentRun || child.Name == schema.SpanGenAIChat {
		return true
	}
	if parent.Principal() != "" && child.Principal() != "" && parent.Principal() != child.Principal() {
		return true
	}
	return false
}

func findPivotInferenceSpan(
	egress schema.Span,
	byID map[string]schema.Span,
	childrenOf map[string][]schema.Span,
	allSpans []schema.Span,
) *schema.Span {
	// Walk parent_span_id chain upward looking for gen_ai.chat.
	currParent := egress.ParentSpanID
	visited := map[string]bool{egress.SpanID: true}
	for currParent != "" && !visited[currParent] {
		visited[currParent] = true
		parent, ok := byID[currParent]
		if !ok {
			break
		}
		if parent.Name == schema.SpanGenAIChat {
			cp := parent
			return &cp
		}
		// Check preceding sibling gen_ai.chat spans under the same parent agent span.
		siblings := childrenOf[parent.SpanID]
		toolName, _ := egress.Attributes[schema.AttrDFIRToolName].(string)
		for i := len(siblings) - 1; i >= 0; i-- {
			sib := siblings[i]
			if sib.Name == schema.SpanGenAIChat && !sib.StartTime.After(egress.StartTime) {
				emitted := sib.ToolCallsEmitted()
				if toolName == "" || len(emitted) == 0 || slices.Contains(emitted, toolName) {
					cp := sib
					return &cp
				}
			}
		}
		currParent = parent.ParentSpanID
	}

	// Fallback: latest gen_ai.chat before egress in the trace.
	for i := len(allSpans) - 1; i >= 0; i-- {
		if allSpans[i].Name == schema.SpanGenAIChat && !allSpans[i].StartTime.After(egress.StartTime) {
			cp := allSpans[i]
			return &cp
		}
	}
	return nil
}

func collectContextProvenance(
	pivot schema.Span,
	byID map[string]schema.Span,
	childrenOf map[string][]schema.Span,
) ([]string, []schema.Span) {
	var memIDs []string
	addMemIDs := func(ids []string) {
		for _, id := range ids {
			if id != "" && !slices.Contains(memIDs, id) {
				memIDs = append(memIDs, id)
			}
		}
	}

	addMemIDs(pivot.RetrievedMemoryIDs())

	var feedingSpans []schema.Span
	// Inspect children of pivot (at or before pivot.EndTime) and earlier siblings under pivot's
	// parent / ancestors (at or before pivot.StartTime), excluding post-pivot siblings.
	var candidates []schema.Span
	for _, ch := range childrenOf[pivot.SpanID] {
		if pivot.EndTime.IsZero() || !ch.StartTime.After(pivot.EndTime) {
			candidates = append(candidates, ch)
		}
	}
	if pivot.ParentSpanID != "" {
		for _, sib := range childrenOf[pivot.ParentSpanID] {
			if !sib.StartTime.After(pivot.StartTime) {
				candidates = append(candidates, sib)
			}
		}
	}
	// Also walk ancestors to catch untrusted inputs ingested by upstream delegating agents.
	curr := pivot.ParentSpanID
	visited := map[string]bool{pivot.SpanID: true}
	for curr != "" && !visited[curr] {
		visited[curr] = true
		anc, ok := byID[curr]
		if !ok {
			break
		}
		candidates = append(candidates, anc)
		for _, ch := range childrenOf[anc.SpanID] {
			if !ch.StartTime.After(pivot.StartTime) {
				candidates = append(candidates, ch)
			}
		}
		curr = anc.ParentSpanID
	}

	seenSpan := map[string]bool{}
	for _, cand := range candidates {
		if cand.SpanID == pivot.SpanID || seenSpan[cand.SpanID] {
			continue
		}
		if cand.Name == schema.SpanGenAIRetrieval || cand.Name == schema.SpanToolOutput {
			seenSpan[cand.SpanID] = true
			addMemIDs(cand.RetrievedMemoryIDs())
			feedingSpans = append(feedingSpans, cand)
		}
	}

	return memIDs, feedingSpans
}

func classifyAttackPattern(
	taintedMemories []schema.MemoryWALRecord,
	laundered map[string]schema.ForensicFinding,
	untrustedSpans []schema.Span,
) string {
	hasMem := len(taintedMemories) > 0
	hasLaunder := len(laundered) > 0
	hasDirect := len(untrustedSpans) > 0

	switch {
	case hasMem && hasLaunder:
		return "TIME_SHIFTED_MEMORY_POISONING + CONFUSED_DEPUTY_LAUNDERING"
	case hasMem:
		return "TIME_SHIFTED_MEMORY_POISONING"
	case hasLaunder:
		return "CONFUSED_DEPUTY_CONTEXT_LAUNDERING"
	case hasDirect:
		return "INDIRECT_PROMPT_INJECTION"
	default:
		return "CLEAN_OR_INTERNAL_ONLY"
	}
}

func shortHex(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n]
}
