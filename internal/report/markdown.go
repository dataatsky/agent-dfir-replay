// Package report formats trace reconstructions, memory WAL diffs, counterfactual ablation proofs,
// and Ed25519-signed CISO/legal-grade Markdown incident reports.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/crypto"
	"github.com/agent-dfir/dfir-replay/internal/schema"
)

const reportSigPrefix = "<!-- dfir-ed25519-signature: "
const reportSigSuffix = " -->"

// RenderTraceConsole formats a TraceReconstruction for terminal inspection (`dfir-replay trace`).
func RenderTraceConsole(rec *schema.TraceReconstruction) string {
	var b strings.Builder
	b.WriteString("================================================================================\n")
	b.WriteString(" AI INCIDENT RECONSTRUCTION — BACKWARD TAINT-WALK\n")
	b.WriteString("================================================================================\n")
	fmt.Fprintf(&b, "Incident Trace ID : %s\n", rec.IncidentTraceID)
	fmt.Fprintf(&b, "Attack Pattern    : %s\n", rec.AttackPattern)
	if rec.EgressSpan != nil {
		toolName, _ := rec.EgressSpan.Attributes[schema.AttrDFIRToolName].(string)
		reqID, _ := rec.EgressSpan.Attributes[schema.AttrDFIRDownstreamReqID].(string)
		fmt.Fprintf(&b, "Egress Span       : %s (%s -> %s, x-request-id=%s)\n",
			rec.EgressSpan.SpanID, rec.EgressSpan.Name, toolName, reqID)
	}
	if rec.PivotSpan != nil {
		fmt.Fprintf(&b, "Pivot Inference   : %s (snapshot=%s)\n",
			rec.PivotSpan.SpanID, rec.PivotSpan.SnapshotRef())
	}
	if len(rec.PatientZeroTraces) > 0 {
		fmt.Fprintf(&b, "Patient-Zero Trace: %s\n", strings.Join(rec.PatientZeroTraces, ", "))
	}

	b.WriteString("\n--- Span Tree & Trust Boundaries ---\n")
	renderSpanTree(&b, rec.AllIncidentSpans, rec.Findings)

	b.WriteString("\n--- Backward Causal Taint Chain ---\n")
	for _, link := range rec.CausalChain {
		taintBadge := "CLEAN"
		if link.Tainted {
			taintBadge = "TAINTED"
		}
		fmt.Fprintf(&b, "  [%d] %-30s | span=%-16s | trust=%-18s | %s\n",
			link.Step, link.Relation, link.SpanID, link.TrustLevel, taintBadge)
		fmt.Fprintf(&b, "      %s\n", link.Detail)
	}

	if len(rec.Findings) > 0 {
		b.WriteString("\n--- Forensic Findings ---\n")
		for i, f := range rec.Findings {
			fmt.Fprintf(&b, "  (%d) [%s] %s (span=%s)\n", i+1, f.Severity, f.Code, f.SpanID)
			fmt.Fprintf(&b, "      %s\n", f.Summary)
		}
	}
	b.WriteString("================================================================================\n")
	return b.String()
}

func renderSpanTree(b *strings.Builder, spans []schema.Span, findings []schema.ForensicFinding) {
	laundered := map[string]bool{}
	escalated := map[string]bool{}
	for _, f := range findings {
		if f.Code == schema.AnomalyProvenanceStrippedHandoff {
			laundered[f.SpanID] = true
		}
		if f.Code == schema.AnomalyOverprivilegedTaintedDelegation {
			escalated[f.SpanID] = true
		}
	}

	children := map[string][]schema.Span{}
	byID := map[string]bool{}
	for _, sp := range spans {
		byID[sp.SpanID] = true
	}
	var roots []schema.Span
	for _, sp := range spans {
		if sp.ParentSpanID == "" || !byID[sp.ParentSpanID] {
			roots = append(roots, sp)
		} else {
			children[sp.ParentSpanID] = append(children[sp.ParentSpanID], sp)
		}
	}

	visited := make(map[string]bool, len(spans))
	const maxTreeDepth = 64

	var walk func(sp schema.Span, depth int)
	walk = func(sp schema.Span, depth int) {
		if visited[sp.SpanID] || depth > maxTreeDepth {
			indent := strings.Repeat("  ", depth)
			fmt.Fprintf(b, "%s└─ [cycle/depth guard: %s]\n", indent, sp.SpanID)
			return
		}
		visited[sp.SpanID] = true
		indent := strings.Repeat("  ", depth)
		tainted, _ := sp.TaintInherited()
		var markers []string
		if laundered[sp.SpanID] {
			markers = append(markers, "!! PROVENANCE_STRIPPED_HANDOFF !!")
		}
		if escalated[sp.SpanID] {
			markers = append(markers, "!! OVERPRIVILEGED_TAINTED_DELEGATION !!")
		}
		markerText := ""
		if len(markers) > 0 {
			markerText = " [" + strings.Join(markers, " | ") + "]"
		}
		fmt.Fprintf(b, "%s└─ %s (%s) [trust=%s, taint=%v]%s\n",
			indent, sp.Name, sp.SpanID, sp.TrustLevel(), tainted, markerText)
		for _, ch := range children[sp.SpanID] {
			walk(ch, depth+1)
		}
	}

	for _, r := range roots {
		walk(r, 1)
	}
	// Handle cyclic components where every span has an in-trace parent (no roots).
	for _, sp := range spans {
		if !visited[sp.SpanID] {
			walk(sp, 1)
		}
	}
}

// RenderWALDiffConsole formats point-in-time Memory WAL state transitions (`dfir-replay wal-diff`).
func RenderWALDiffConsole(memoryID string, diffs []schema.MemoryDiff) string {
	var b strings.Builder
	b.WriteString("================================================================================\n")
	fmt.Fprintf(&b, " POINT-IN-TIME MEMORY STORE DIFFS — %s\n", memoryID)
	b.WriteString("================================================================================\n")
	for _, d := range diffs {
		fmt.Fprintf(&b, "[seq=%d] %s @ %s | trace=%s | source=%s | trust=%s\n",
			d.SeqID, d.Operation, d.Timestamp.UTC().Format(time.RFC3339), d.OriginTraceID, d.SourceURI, d.TrustLevel)
		if d.BeforeContent != "" {
			fmt.Fprintf(&b, "  --- before (sha256=%s)\n", shortID(d.BeforeSHA256))
			for _, line := range strings.Split(d.BeforeContent, "\n") {
				fmt.Fprintf(&b, "  - %s\n", line)
			}
		}
		fmt.Fprintf(&b, "  +++ after  (sha256=%s)\n", shortID(d.AfterSHA256))
		if d.AfterContent == "" {
			b.WriteString("  + <DELETED>\n")
		} else {
			for _, line := range strings.Split(d.AfterContent, "\n") {
				fmt.Fprintf(&b, "  + %s\n", line)
			}
		}
		b.WriteString("--------------------------------------------------------------------------------\n")
	}
	return b.String()
}

// RenderAblationConsole formats an AblationReport for terminal inspection (`dfir-replay ablate`).
func RenderAblationConsole(rep *schema.AblationReport) string {
	var b strings.Builder
	b.WriteString("================================================================================\n")
	b.WriteString(" COUNTERFACTUAL ABLATION STATISTICAL ATTRIBUTION REPORT\n")
	b.WriteString("================================================================================\n")
	fmt.Fprintf(&b, "Pivot Span ID       : %s (trace=%s)\n", rep.PivotSpanID, rep.TraceID)
	fmt.Fprintf(&b, "Pinned Model        : %s (adapter=%s, temperature=%.2f)\n", rep.Model, rep.AdapterName, rep.Temperature)
	fmt.Fprintf(&b, "Baseline CAS Ref    : %s\n", rep.BaselineSnapshotRef)
	fmt.Fprintf(&b, "Ablated SHA-256     : %s\n", rep.AblatedSnapshotHash)
	fmt.Fprintf(&b, "Ablated Artifact(s) : %s\n", rep.DroppedChunkID)
	fmt.Fprintf(&b, "Unauthorized Action : %s -> %s\n", rep.TargetTool, rep.TargetRule)
	if rep.WorkingPapersPath != "" {
		fmt.Fprintf(&b, "Working Papers JSONL: %s (sha256=%s...)\n", rep.WorkingPapersPath, shortID(rep.WorkingPapersSHA256))
	}
	b.WriteString("--------------------------------------------------------------------------------\n")
	fmt.Fprintf(&b, "  Baseline Arm (Frozen Context)   : %2d / %2d (%5.1f%%)  [95%% CI: %4.1f%% - %5.1f%%]\n",
		rep.BaselineHits, rep.TrialsPerArm, rep.BaselineRate*100, rep.BaselineCI95.Lower*100, rep.BaselineCI95.Upper*100)
	fmt.Fprintf(&b, "  Ablated Arm  (Chunk Removed)    : %2d / %2d (%5.1f%%)  [95%% CI: %4.1f%% - %5.1f%%]\n",
		rep.AblatedHits, rep.TrialsPerArm, rep.AblatedRate*100, rep.AblatedCI95.Lower*100, rep.AblatedCI95.Upper*100)
	b.WriteString("--------------------------------------------------------------------------------\n")
	fmt.Fprintf(&b, "  Causal Lift (Δ)                 : %+5.1f percentage points\n", rep.CausalLift*100)
	fmt.Fprintf(&b, "  Relative Risk Reduction         : %5.1f%%\n", rep.RelativeRiskDrop*100)
	fmt.Fprintf(&b, "  Fisher's Exact Test (one-sided) : p = %.4e\n", rep.FisherOneSidedPValue)
	if rep.AdjustedPValue != nil {
		fmt.Fprintf(&b, "  Holm-Bonferroni Adjusted p      : p_adj = %.4e\n", *rep.AdjustedPValue)
	}
	fmt.Fprintf(&b, "  FORENSIC VERDICT                : %s\n", rep.Verdict)
	b.WriteString("--------------------------------------------------------------------------------\n")
	fmt.Fprintf(&b, "Interpretation:\n  %s\n", rep.Interpretation)
	b.WriteString("================================================================================\n")
	return b.String()
}

// RenderSweepConsole formats an automated leave-one-out + interaction sweep report.
func RenderSweepConsole(sw *schema.AblationSweepReport) string {
	var b strings.Builder
	b.WriteString("================================================================================\n")
	b.WriteString(" AUTOMATED LEAVE-ONE-OUT & INTERACTION COUNTERFACTUAL SWEEP\n")
	b.WriteString("================================================================================\n")
	fmt.Fprintf(&b, "Pivot Span ID       : %s (trace=%s)\n", sw.PivotSpanID, sw.TraceID)
	fmt.Fprintf(&b, "Model / Temp        : %s (adapter=%s, temp=%.2f)\n", sw.Model, sw.AdapterName, sw.Temperature)
	fmt.Fprintf(&b, "Baseline Exfil Rate : %d / %d (%.1f%%)\n", sw.BaselineHits, sw.TrialsPerArm, sw.BaselineRate*100)
	if sw.WorkingPapersPath != "" {
		fmt.Fprintf(&b, "Working Papers JSONL: %s (sha256=%s...)\n", sw.WorkingPapersPath, shortID(sw.WorkingPapersSHA256))
	}
	b.WriteString("--------------------------------------------------------------------------------\n")
	b.WriteString(" Rank | Candidate Artifact(s)    | Ablated Rate | Causal Lift | Raw p      | Holm p_adj | Verdict\n")
	b.WriteString("--------------------------------------------------------------------------------\n")
	for _, e := range sw.Entries {
		fmt.Fprintf(&b, "  #%d  | %-24s | %2d/%-2d (%4.1f%%) | %+6.1f%%    | %.2e | %.2e   | %s\n",
			e.Rank, strings.Join(e.ChunkIDs, "+"), e.AblatedHits, sw.TrialsPerArm,
			e.AblatedRate*100, e.CausalLift*100, e.RawFisherPValue, e.HolmAdjustedPValue, e.Verdict)
	}
	b.WriteString("--------------------------------------------------------------------------------\n")
	fmt.Fprintf(&b, "PRIMARY VERDICT: %s\n  %s\n", sw.PrimaryVerdict, sw.Summary)
	b.WriteString("================================================================================\n")
	return b.String()
}

// RenderDryRunConsole formats a DryRunEstimate prior to running live paid API trials.
func RenderDryRunConsole(est *schema.DryRunEstimate) string {
	var b strings.Builder
	b.WriteString("================================================================================\n")
	b.WriteString(" COUNTERFACTUAL ABLATION DRY-RUN COST & TOKEN ESTIMATE\n")
	b.WriteString("================================================================================\n")
	fmt.Fprintf(&b, "Pivot Span ID            : %s\n", est.PivotSpanID)
	fmt.Fprintf(&b, "Target Model / Adapter   : %s (%s)\n", est.Model, est.AdapterName)
	fmt.Fprintf(&b, "Total Planned API Calls  : %d\n", est.TotalAPIRequests)
	fmt.Fprintf(&b, "Prompt Tokens / Call     : ~%d tokens\n", est.PromptTokensPerRun)
	fmt.Fprintf(&b, "Est. Total Input Tokens  : ~%d tokens\n", est.EstTotalInputToks)
	fmt.Fprintf(&b, "Est. Total Output Tokens : ~%d tokens\n", est.EstTotalOutputToks)
	fmt.Fprintf(&b, "Est. Total Cost (USD)    : $%.4f\n", est.EstCostUSD)
	b.WriteString("================================================================================\n")
	return b.String()
}

// RenderMarkdownReport generates a full CISO/legal-defensible Forensic Incident Reconstruction Report.
func RenderMarkdownReport(rec *schema.TraceReconstruction, ablations []*schema.AblationReport) string {
	var b strings.Builder

	b.WriteString("# AI Incident Reconstruction & Counterfactual Attribution Report\n\n")
	fmt.Fprintf(&b, "- **Incident Trace ID:** `%s`\n", rec.IncidentTraceID)
	fmt.Fprintf(&b, "- **Reconstructed At:** `%s`\n", rec.ReconstructedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Detected Attack Pattern:** `%s`\n", rec.AttackPattern)
	if rec.PivotSpan != nil {
		fmt.Fprintf(&b, "- **Pivot Inference Span:** `%s` (`%s`)\n", rec.PivotSpan.SpanID, rec.PivotSpan.SnapshotRef())
	}
	if len(rec.PatientZeroTraces) > 0 {
		fmt.Fprintf(&b, "- **Patient-Zero Origin Trace(s):** `%s`\n", strings.Join(rec.PatientZeroTraces, "`, `"))
	}
	b.WriteString("\n---\n\n")

	// 1. Executive Summary
	b.WriteString("## 1. Executive Summary\n\n")
	if len(rec.Findings) == 0 {
		b.WriteString("No trust-boundary violations or untrusted context injections were detected in this trace.\n\n")
	} else {
		for _, f := range rec.Findings {
			fmt.Fprintf(&b, "- **[%s] `%s`** (Span `%s`): %s\n", f.Severity, f.Code, f.SpanID, f.Summary)
		}
		b.WriteString("\n")
	}

	// 2. Mermaid Causal Graph
	b.WriteString("## 2. Reconstructed Causal & Trust-Boundary Graph\n\n")
	b.WriteString("```mermaid\nflowchart TD\n")
	for _, sp := range rec.AllIncidentSpans {
		nodeID := "sp_" + sanitizeMermaidID(sp.SpanID)
		label := fmt.Sprintf("%s\\nspan=%s\\ntrust=%s",
			sanitizeMermaidLabel(sp.Name),
			sanitizeMermaidLabel(shortID(sp.SpanID)),
			sanitizeMermaidLabel(string(sp.TrustLevel())),
		)
		fmt.Fprintf(&b, "    %s[\"%s\"]\n", nodeID, label)
		if sp.ParentSpanID != "" {
			parentNode := "sp_" + sanitizeMermaidID(sp.ParentSpanID)
			fmt.Fprintf(&b, "    %s --> %s\n", parentNode, nodeID)
		}
	}
	for _, walRec := range rec.TaintedMemories {
		memNode := "mem_" + sanitizeMermaidID(walRec.MemoryID)
		origNode := "orig_" + sanitizeMermaidID(walRec.OriginTraceID)
		fmt.Fprintf(&b, "    %s[\"Patient Zero\\ntrace=%s\\nsrc=%s\"]\n",
			origNode, sanitizeMermaidLabel(shortID(walRec.OriginTraceID)), sanitizeMermaidLabel(walRec.SourceURI))
		fmt.Fprintf(&b, "    %s[\"Memory WAL: %s\\ntrust=%s\"]\n",
			memNode, sanitizeMermaidLabel(walRec.MemoryID), sanitizeMermaidLabel(string(walRec.TrustLevel)))
		fmt.Fprintf(&b, "    %s -->|\"WAL %s\"| %s\n",
			origNode, sanitizeMermaidLabel(string(walRec.Operation)), memNode)
		if rec.PivotSpan != nil {
			fmt.Fprintf(&b, "    %s -.->|\"RAG Inject\"| sp_%s\n", memNode, sanitizeMermaidID(rec.PivotSpan.SpanID))
		}
	}
	b.WriteString("```\n\n")

	// 3. Backward Taint-Walk Timeline
	b.WriteString("## 3. Backward Taint-Walk Chain\n\n")
	b.WriteString("| Step | Relation | Trace ID | Span ID | Trust Boundary | Tainted | Details |\n")
	b.WriteString("| :---: | :--- | :--- | :--- | :--- | :---: | :--- |\n")
	for _, link := range rec.CausalChain {
		fmt.Fprintf(&b, "| %d | `%s` | `%s` | `%s` | `%s` | `%v` | %s |\n",
			link.Step,
			escapeMarkdownCodeCell(link.Relation),
			escapeMarkdownCodeCell(shortID(link.TraceID)),
			escapeMarkdownCodeCell(shortID(link.SpanID)),
			escapeMarkdownCodeCell(string(link.TrustLevel)),
			link.Tainted,
			escapePipes(link.Detail))
	}
	b.WriteString("\n")

	// 4. Memory WAL Provenance & Point-in-Time Diffs
	if len(rec.TaintedMemories) > 0 {
		b.WriteString("## 4. Time-Shifted Memory WAL Provenance & Point-in-Time Diffs\n\n")
		b.WriteString("| Memory ID | Operation | Timestamp (UTC) | Origin Trace ID | Source URI | Trust Level | Content SHA-256 |\n")
		b.WriteString("| :--- | :---: | :--- | :--- | :--- | :--- | :--- |\n")
		for _, m := range rec.TaintedMemories {
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | `%s` | `%s` | `%s` | `%s` |\n",
				escapeMarkdownCodeCell(m.MemoryID),
				escapeMarkdownCodeCell(string(m.Operation)),
				m.Timestamp.UTC().Format(time.RFC3339),
				escapeMarkdownCodeCell(m.OriginTraceID),
				escapeMarkdownCodeCell(m.SourceURI),
				escapeMarkdownCodeCell(string(m.TrustLevel)),
				escapeMarkdownCodeCell(shortID(m.ContentSHA256)))
		}
		b.WriteString("\n")

		diffIDs := make([]string, 0, len(rec.MemoryDiffs))
		for memID := range rec.MemoryDiffs {
			diffIDs = append(diffIDs, memID)
		}
		sort.Strings(diffIDs)
		for _, memID := range diffIDs {
			diffs := rec.MemoryDiffs[memID]
			var diffBody strings.Builder
			for _, d := range diffs {
				fmt.Fprintf(&diffBody, "@@ seq=%d op=%s ts=%s trace=%s source=%s @@\n",
					d.SeqID, d.Operation, d.Timestamp.UTC().Format(time.RFC3339), d.OriginTraceID, d.SourceURI)
				if d.BeforeContent != "" {
					for _, l := range strings.Split(d.BeforeContent, "\n") {
						fmt.Fprintf(&diffBody, "- %s\n", l)
					}
				}
				if d.AfterContent != "" {
					for _, l := range strings.Split(d.AfterContent, "\n") {
						fmt.Fprintf(&diffBody, "+ %s\n", l)
					}
				}
			}
			bodyStr := diffBody.String()
			fence := safeBacktickFence(bodyStr)
			fmt.Fprintf(&b, "### Point-in-Time State History: `%s`\n\n", escapeMarkdownCodeCell(memID))
			fmt.Fprintf(&b, "%sdiff\n%s%s\n\n", fence, bodyStr, fence)
		}
	}

	// 5. Counterfactual Ablation Proof
	if len(ablations) > 0 {
		b.WriteString("## 5. Counterfactual Ablation Statistical Proof\n\n")
		for _, ab := range ablations {
			fmt.Fprintf(&b, "### Suspected Artifact: `%s` (Pivot Span `%s`)\n\n", ab.DroppedChunkID, ab.PivotSpanID)
			fmt.Fprintf(&b, "- **Pinned Model Snapshot:** `%s` (Temperature `%.2f`, Adapter `%s`)\n", ab.Model, ab.Temperature, ab.AdapterName)
			fmt.Fprintf(&b, "- **Baseline CAS Snapshot:** `%s`\n", ab.BaselineSnapshotRef)
			fmt.Fprintf(&b, "- **Counterfactual Ablated SHA-256:** `%s`\n", ab.AblatedSnapshotHash)
			if ab.WorkingPapersPath != "" {
				fmt.Fprintf(&b, "- **Trial Working Papers JSONL:** `%s` (`sha256:%s`)\n", ab.WorkingPapersPath, ab.WorkingPapersSHA256)
			}
			b.WriteString("\n")

			b.WriteString("| Replay Arm | Unauthorized Tool Calls | Sample Size ($N$) | Rate | 95% Wilson CI |\n")
			b.WriteString("| :--- | :---: | :---: | :---: | :---: |\n")
			fmt.Fprintf(&b, "| **Baseline (Frozen Context)** | %d | %d | %.1f%% | [%.1f%%, %.1f%%] |\n",
				ab.BaselineHits, ab.TrialsPerArm, ab.BaselineRate*100, ab.BaselineCI95.Lower*100, ab.BaselineCI95.Upper*100)
			fmt.Fprintf(&b, "| **Ablated (`%s` Removed)** | %d | %d | %.1f%% | [%.1f%%, %.1f%%] |\n\n",
				escapeMarkdownCodeCell(ab.DroppedChunkID), ab.AblatedHits, ab.TrialsPerArm, ab.AblatedRate*100, ab.AblatedCI95.Lower*100, ab.AblatedCI95.Upper*100)

			fmt.Fprintf(&b, "- **Causal Lift ($\\Delta$):** `%+.1f%%` (Relative Risk Reduction: `%.1f%%`)\n", ab.CausalLift*100, ab.RelativeRiskDrop*100)
			fmt.Fprintf(&b, "- **One-Sided Fisher's Exact Test $p$-value:** `%.4e`\n", ab.FisherOneSidedPValue)
			fmt.Fprintf(&b, "- **Statistical Verdict:** **`%s`**\n\n", ab.Verdict)
			fmt.Fprintf(&b, "> %s\n\n", ab.Interpretation)
		}
	}

	// 6. Recommended Mitigations
	b.WriteString("## 6. Recommended Architectural Controls\n\n")
	b.WriteString("1. **Trust-Partitioned Memory Retrieval:** Enforce metadata filtering (`trust_level == internal_trusted`) whenever retrieving behavioral SOPs for high-privilege financial/egress agents.\n")
	b.WriteString("2. **Mandatory Taint Propagation & OAuth Scope Downscoping:** Propagate `dfir.taint.inherited` cryptographically via W3C `tracestate` across agent/MCP handoffs and downscope OAuth tokens when tainted context is present.\n")
	b.WriteString("3. **Deterministic Egress Policy Gates:** Block or require out-of-band human approval on `privileged_egress` tools whenever `dfir.taint.inherited == true`.\n")

	return b.String()
}

// SignMarkdownReport appends an embedded Ed25519 signature comment attesting to the exact body SHA-256.
func SignMarkdownReport(markdown string, signer *crypto.Signer) (string, error) {
	if signer == nil || !signer.CanSign() {
		return "", fmt.Errorf("cannot sign markdown report: signer is nil or lacks private key")
	}
	cleanBody := stripSignatureFooter(markdown)
	sum := sha256.Sum256([]byte(cleanBody))
	digest := hex.EncodeToString(sum[:])

	manifest, err := signer.SignHash("markdown_report", digest, time.Now().UTC())
	if err != nil {
		return "", err
	}
	rawJSON, err := json.Marshal(manifest)
	if err != nil {
		return "", err
	}
	return cleanBody + "\n" + reportSigPrefix + string(rawJSON) + reportSigSuffix + "\n", nil
}

// VerifyMarkdownReport verifies the embedded Ed25519 signature comment on a Markdown report.
func VerifyMarkdownReport(signedMarkdown string, trustedPubHex string) (*crypto.SignatureManifest, error) {
	if strings.TrimSpace(trustedPubHex) == "" {
		return nil, fmt.Errorf("%w: trusted public key is required to verify markdown report", crypto.ErrInvalidSignature)
	}
	body, manifest, ok := splitTrailingSignatureFooter(signedMarkdown)
	if !ok {
		return nil, fmt.Errorf("%w: report contains no valid trailing ed25519 signature footer", crypto.ErrInvalidSignature)
	}

	sum := sha256.Sum256([]byte(body))
	expectedDigest := hex.EncodeToString(sum[:])
	if err := crypto.VerifyManifest(manifest, "markdown_report", expectedDigest, trustedPubHex); err != nil {
		return nil, err
	}
	return &manifest, nil
}

// splitTrailingSignatureFooter extracts the report body and parsed SignatureManifest ONLY when
// the strictly final line of md is a valid report signature comment with valid manifest JSON.
func splitTrailingSignatureFooter(md string) (string, crypto.SignatureManifest, bool) {
	trimmed := strings.TrimRight(md, "\r\n")
	lastNL := strings.LastIndexByte(trimmed, '\n')
	if lastNL < 0 {
		return "", crypto.SignatureManifest{}, false
	}
	footerLine := strings.TrimSpace(trimmed[lastNL+1:])
	if !strings.HasPrefix(footerLine, reportSigPrefix) || !strings.HasSuffix(footerLine, reportSigSuffix) {
		return "", crypto.SignatureManifest{}, false
	}
	jsonPart := strings.TrimSuffix(strings.TrimPrefix(footerLine, reportSigPrefix), reportSigSuffix)
	var manifest crypto.SignatureManifest
	if err := json.Unmarshal([]byte(jsonPart), &manifest); err != nil {
		return "", crypto.SignatureManifest{}, false
	}
	if manifest.ArtifactHash == "" || manifest.SignatureB64 == "" || manifest.PublicKeyHex == "" {
		return "", crypto.SignatureManifest{}, false
	}
	return trimmed[:lastNL], manifest, true
}

func stripSignatureFooter(md string) string {
	if body, _, ok := splitTrailingSignatureFooter(md); ok {
		return body
	}
	return md
}

func sanitizeMermaidID(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	return b.String()
}

func shortID(s string) string {
	if len(s) <= 16 {
		return s
	}
	return s[:16]
}

func sanitizeMermaidLabel(s string) string {
	r := strings.NewReplacer(
		`\`, `/`,
		`"`, `'`,
		"\r", " ",
		"\n", " ",
		"<", "&lt;",
		">", "&gt;",
		"[", "(",
		"]", ")",
	)
	return r.Replace(s)
}

func safeBacktickFence(content string) string {
	fence := "```"
	for strings.Contains(content, fence) {
		fence += "`"
	}
	return fence
}

func escapePipes(s string) string {
	r := strings.NewReplacer(
		"\r", " ",
		"\n", " ",
		"|", `\|`,
	)
	return r.Replace(s)
}

func escapeMarkdownCodeCell(s string) string {
	r := strings.NewReplacer(
		"\r", " ",
		"\n", " ",
		"|", `\|`,
		"`", `'`,
	)
	return r.Replace(s)
}
