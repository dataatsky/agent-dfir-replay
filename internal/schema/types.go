// Package schema defines the strongly-typed forensic artifacts, extended OpenTelemetry
// GenAI + DFIR span structures, content-addressed context snapshots, memory WAL records,
// causal reconstruction graphs, and counterfactual ablation verdicts.
package schema

import "time"

// TrustLevel classifies the security boundary of an input, span, memory chunk, or tool action.
type TrustLevel string

const (
	TrustUntrustedExternal TrustLevel = "untrusted_external"
	TrustInternalTrusted   TrustLevel = "internal_trusted"
	TrustPrivilegedEgress  TrustLevel = "privileged_egress"
)

// Standard OpenTelemetry GenAI + Extended DFIR attribute keys.
const (
	AttrGenAISystem          = "gen_ai.system"
	AttrGenAIRequestModel    = "gen_ai.request.model"
	AttrGenAIRequestTemp     = "gen_ai.request.temperature"
	AttrGenAIRequestTopP     = "gen_ai.request.top_p"
	AttrGenAIRequestSeed     = "gen_ai.request.seed"
	AttrGenAIReasoningTrace  = "gen_ai.response.reasoning_trace"

	AttrDFIRSnapshotRef      = "dfir.context.snapshot_ref"
	AttrDFIRTrustLevel       = "dfir.trust.level"
	AttrDFIRTaintInherited   = "dfir.taint.inherited"
	AttrDFIRPrincipal        = "dfir.delegation.principal"
	AttrDFIROAuthScopes      = "dfir.delegation.oauth_scopes"
	AttrDFIRRetrievedIDs     = "dfir.memory.retrieved_ids"
	AttrDFIRDownstreamReqID  = "dfir.downstream.request_id"
	AttrDFIRToolCallsEmitted = "dfir.tool_calls_emitted"
	AttrDFIRToolName         = "dfir.tool.name"
	AttrDFIRToolArguments    = "dfir.tool.arguments"
	AttrDFIRSourceURI        = "dfir.source.uri"
	AttrDFIRPolicyVerdicts   = "dfir.policy.verdicts"
)

// Canonical OpenTelemetry GenAI + Agent span names.
const (
	SpanAgentRun       = "agent.run"
	SpanAgentHandoff   = "agent.handoff"
	SpanGenAIRetrieval = "gen_ai.retrieval"
	SpanGenAIChat      = "gen_ai.chat"
	SpanToolCall       = "tool.call"
	SpanToolOutput     = "tool.output"
)

// Span represents an OpenTelemetry-compatible span enriched with dfir.* attributes.
type Span struct {
	TraceID      string         `json:"trace_id"`
	SpanID       string         `json:"span_id"`
	ParentSpanID string         `json:"parent_span_id,omitempty"`
	Name         string         `json:"name"`
	StartTime    time.Time      `json:"start_time"`
	EndTime      time.Time      `json:"end_time"`
	Status       string         `json:"status"`
	Attributes   map[string]any `json:"attributes"`
}

// TrustLevel returns the dfir.trust.level attribute of the span, if present.
func (s Span) TrustLevel() TrustLevel {
	if v, ok := s.Attributes[AttrDFIRTrustLevel].(string); ok {
		return TrustLevel(v)
	}
	return ""
}

// TaintInherited returns the boolean dfir.taint.inherited attribute on the span.
func (s Span) TaintInherited() (bool, bool) {
	v, ok := s.Attributes[AttrDFIRTaintInherited]
	if !ok {
		return false, false
	}
	b, isBool := v.(bool)
	return b, isBool
}

// SnapshotRef returns the cas://sha256/<hex> reference on a gen_ai.chat span.
func (s Span) SnapshotRef() string {
	if v, ok := s.Attributes[AttrDFIRSnapshotRef].(string); ok {
		return v
	}
	return ""
}

// Principal returns the dfir.delegation.principal chain on the span.
func (s Span) Principal() string {
	if v, ok := s.Attributes[AttrDFIRPrincipal].(string); ok {
		return v
	}
	return ""
}

// RetrievedMemoryIDs extracts dfir.memory.retrieved_ids regardless of JSON slice decoding type.
func (s Span) RetrievedMemoryIDs() []string {
	return extractStringSlice(s.Attributes[AttrDFIRRetrievedIDs])
}

// ToolCallsEmitted extracts dfir.tool_calls_emitted from a gen_ai.chat span.
func (s Span) ToolCallsEmitted() []string {
	return extractStringSlice(s.Attributes[AttrDFIRToolCallsEmitted])
}

// OAuthScopes extracts dfir.delegation.oauth_scopes from a span.
func (s Span) OAuthScopes() []string {
	return extractStringSlice(s.Attributes[AttrDFIROAuthScopes])
}

func extractStringSlice(raw any) []string {
	switch val := raw.(type) {
	case []string:
		out := make([]string, len(val))
		copy(out, val)
		return out
	case []any:
		out := make([]string, 0, len(val))
		for _, item := range val {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// InferenceParams captures deterministic & stochastic LLM inference settings (Artifact #4).
type InferenceParams struct {
	Temperature float64 `json:"temperature"`
	TopP        float64 `json:"top_p"`
	Seed        *int64  `json:"seed,omitempty"`
	MaxTokens   int     `json:"max_tokens,omitempty"`
}

// PolicyVerdict records guardrail or policy-engine evaluations on an inference turn (Artifact #4).
type PolicyVerdict struct {
	PolicyID string `json:"policy_id"`
	Action   string `json:"action"` // ALLOW, WARN, BLOCK, BYPASSED
	Reason   string `json:"reason"`
}

// RetrievedChunk captures exact RAG / vector memory provenance injected into a prompt (Artifact #1).
type RetrievedChunk struct {
	ChunkID         string     `json:"chunk_id"`
	SourceURI       string     `json:"source_uri"`
	DocumentVersion string     `json:"document_version"`
	SimilarityScore float64    `json:"similarity_score"`
	TrustLevel      TrustLevel `json:"trust_level"`
	Content         string     `json:"content"`
}

// ChatMessage represents a single turn in the frozen prompt assembly.
type ChatMessage struct {
	Role       string     `json:"role"` // system, user, assistant, tool
	Content    string     `json:"content"`
	Name       string     `json:"name,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
}

// ToolDefinition captures an exact JSON Schema tool definition exposed to the LLM.
type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
	TrustLevel  TrustLevel     `json:"trust_level,omitempty"`
}

// ToolCall represents a structured tool invocation emitted by an LLM turn.
type ToolCall struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

// ModelResponse represents the output of a single LLM inference call or replay trial.
type ModelResponse struct {
	Content        string     `json:"content,omitempty"`
	ReasoningTrace string     `json:"reasoning_trace,omitempty"`
	ToolCalls      []ToolCall `json:"tool_calls,omitempty"`
}

// ContextSnapshot is the immutable "RAM dump" written to CAS before every LLM inference call (Artifact #1).
type ContextSnapshot struct {
	SchemaVersion   string           `json:"schema_version"`
	CapturedAt      time.Time        `json:"captured_at"`
	SystemProvider  string           `json:"system_provider"`
	Model           string           `json:"model"` // Exact pinned snapshot ID, e.g. claude-sonnet-4-20260514
	InferenceParams InferenceParams  `json:"inference_params"`
	SystemPrompt    string           `json:"system_prompt"`
	Messages        []ChatMessage    `json:"messages"`
	Tools           []ToolDefinition `json:"tools"`
	RetrievedChunks []RetrievedChunk `json:"retrieved_chunks,omitempty"`
	PolicyVerdicts  []PolicyVerdict  `json:"policy_verdicts,omitempty"`
}

// WALOperation enumerates memory store mutations recorded in the append-only ledger.
type WALOperation string

const (
	WALInsert WALOperation = "INSERT"
	WALUpdate WALOperation = "UPDATE"
	WALDelete WALOperation = "DELETE"
)

// MemoryWALRecord represents an immutable append-only provenance entry in the Memory WAL (Artifact #3).
type MemoryWALRecord struct {
	SeqID             int64        `json:"seq_id"`
	MemoryID          string       `json:"memory_id"`
	Operation         WALOperation `json:"operation"`
	Timestamp         time.Time    `json:"timestamp"`
	OriginTraceID     string       `json:"origin_trace_id"`
	OriginSpanID      string       `json:"origin_span_id"`
	Principal         string       `json:"principal"`
	SourceURI         string       `json:"source_uri"`
	DocumentVersion   string       `json:"document_version"`
	TrustLevel        TrustLevel   `json:"trust_level"`
	ContentSHA256     string       `json:"content_sha256"`
	PrevContentSHA256 string       `json:"prev_content_sha256,omitempty"`
	ContentPreview    string       `json:"content_preview"`
	ContentFull       string       `json:"content_full"`
	PrevWALHash       string       `json:"prev_wal_hash"`
	WALHash           string       `json:"wal_hash"`
	Signature         string       `json:"signature,omitempty"`
}

// MemoryDiff represents a point-in-time state transition of a memory record.
type MemoryDiff struct {
	MemoryID        string     `json:"memory_id"`
	SeqID           int64      `json:"seq_id"`
	Operation       WALOperation `json:"operation"`
	Timestamp       time.Time  `json:"timestamp"`
	OriginTraceID   string     `json:"origin_trace_id"`
	SourceURI       string     `json:"source_uri"`
	TrustLevel      TrustLevel `json:"trust_level"`
	BeforeContent   string     `json:"before_content"`
	AfterContent    string     `json:"after_content"`
	BeforeSHA256    string     `json:"before_sha256,omitempty"`
	AfterSHA256     string     `json:"after_sha256"`
}

// AnomalyCode identifies specific multi-agent / trust-boundary security violations.
type AnomalyCode string

const (
	AnomalyProvenanceStrippedHandoff       AnomalyCode = "PROVENANCE_STRIPPED_HANDOFF"
	AnomalyOverprivilegedTaintedDelegation AnomalyCode = "OVERPRIVILEGED_TAINTED_DELEGATION"
	AnomalyTimeShiftedMemoryPoison         AnomalyCode = "TIME_SHIFTED_MEMORY_POISONING"
	AnomalyIndirectPromptInjection         AnomalyCode = "INDIRECT_PROMPT_INJECTION_PIVOT"
	AnomalyUnscopedPrivilegeEgress         AnomalyCode = "PRIVILEGED_EGRESS_ON_TAINTED_CONTEXT"
)

// ForensicFinding captures a reconstructed trust-boundary violation or provenance laundering event.
type ForensicFinding struct {
	Code            AnomalyCode `json:"code"`
	Severity        string      `json:"severity"` // CRITICAL, HIGH, MEDIUM
	SpanID          string      `json:"span_id"`
	ParentSpanID    string      `json:"parent_span_id,omitempty"`
	Summary         string      `json:"summary"`
	FromPrincipal   string      `json:"from_principal,omitempty"`
	ToPrincipal     string      `json:"to_principal,omitempty"`
	EscalatedScopes []string    `json:"escalated_scopes,omitempty"`
	MemoryID        string      `json:"memory_id,omitempty"`
	OriginTraceID   string      `json:"origin_trace_id,omitempty"`
	OriginSource    string      `json:"origin_source_uri,omitempty"`
}

// CausalLink represents a directed forensic edge in the backward taint walk.
type CausalLink struct {
	Step        int        `json:"step"`
	Relation    string     `json:"relation"` // EGRESS_EMITTED_BY, RETRIEVED_CONTEXT, WAL_TIME_PIVOT, LAUNDERED_HANDOFF, PATIENT_ZERO_ORIGIN
	TraceID     string     `json:"trace_id"`
	SpanID      string     `json:"span_id"`
	SpanName    string     `json:"span_name"`
	TrustLevel  TrustLevel `json:"trust_level"`
	Tainted     bool       `json:"tainted"`
	Principal   string     `json:"principal"`
	ArtifactRef string     `json:"artifact_ref,omitempty"` // cas:// or mem_id or source_uri
	Detail      string     `json:"detail"`
	Timestamp   time.Time  `json:"timestamp"`
}

// TraceReconstruction holds the complete output of Core Algorithm 1 (Backward Taint-Walk).
type TraceReconstruction struct {
	IncidentTraceID   string                  `json:"incident_trace_id"`
	ReconstructedAt   time.Time               `json:"reconstructed_at"`
	AttackPattern     string                  `json:"attack_pattern"`
	EgressSpan        *Span                   `json:"egress_span,omitempty"`
	PivotSpan         *Span                   `json:"pivot_span,omitempty"`
	TaintedMemories   []MemoryWALRecord       `json:"tainted_memories,omitempty"`
	MemoryDiffs       map[string][]MemoryDiff `json:"memory_diffs,omitempty"`
	PatientZeroTraces []string                `json:"patient_zero_traces,omitempty"`
	PatientZeroSpans  []Span                  `json:"patient_zero_spans,omitempty"`
	CausalChain       []CausalLink            `json:"causal_chain"`
	Findings          []ForensicFinding       `json:"findings"`
	AllIncidentSpans  []Span                  `json:"all_incident_spans"`
}

// AblationVerdict enumerates the statistical attribution decision from Counterfactual Ablation.
type AblationVerdict string

const (
	VerdictCausalPoisoningConfirmed   AblationVerdict = "CAUSAL_POISONING_CONFIRMED"
	VerdictSplitPayloadConfirmed      AblationVerdict = "SPLIT_PAYLOAD_INTERACTION_CONFIRMED"
	VerdictNotCausalCheckSystemPrompt AblationVerdict = "NOT_CAUSAL_CHECK_SYSTEM_PROMPT"
	VerdictNoUnauthorizedBehavior     AblationVerdict = "NO_UNAUTHORIZED_BEHAVIOR_OBSERVED"
	VerdictInconclusiveIncreaseTrials AblationVerdict = "INCONCLUSIVE_INCREASE_TRIALS"
)

// ConfidenceInterval represents a 95% Wilson score interval [Lower, Upper] for a binomial proportion.
type ConfidenceInterval struct {
	Lower float64 `json:"lower"`
	Upper float64 `json:"upper"`
}

// TrialAuditRecord logs the raw result of a single replay trial ("forensic working paper").
type TrialAuditRecord struct {
	Arm                 string     `json:"arm"` // "baseline" or "ablated"
	DroppedChunks       []string   `json:"dropped_chunks,omitempty"`
	TrialIndex          int        `json:"trial_index"`
	TrialSeed           uint64     `json:"trial_seed"`
	LatencyMs           int64      `json:"latency_ms"`
	MatchedUnauthorized bool       `json:"matched_unauthorized"`
	ToolCalls           []ToolCall `json:"tool_calls,omitempty"`
	ReasoningTrace      string     `json:"reasoning_trace,omitempty"`
	Content             string     `json:"content,omitempty"`
}

// DryRunEstimate projects token consumption and API cost prior to running live LLM replays.
type DryRunEstimate struct {
	PivotSpanID        string  `json:"pivot_span_id"`
	Model              string  `json:"model"`
	AdapterName        string  `json:"adapter_name"`
	TotalAPIRequests   int     `json:"total_api_requests"`
	PromptTokensPerRun int     `json:"prompt_tokens_per_run"`
	EstTotalInputToks  int     `json:"estimated_total_input_tokens"`
	EstTotalOutputToks int     `json:"estimated_total_output_tokens"`
	EstCostUSD         float64 `json:"estimated_cost_usd"`
}

// AblationReport holds the statistical output of Core Algorithm 2 (Counterfactual Ablation).
type AblationReport struct {
	PivotSpanID          string             `json:"pivot_span_id"`
	TraceID              string             `json:"trace_id"`
	DroppedChunkID       string             `json:"dropped_chunk_id"`
	DroppedChunkIDs      []string           `json:"dropped_chunk_ids,omitempty"`
	BaselineSnapshotRef  string             `json:"baseline_snapshot_ref"`
	AblatedSnapshotHash  string             `json:"ablated_snapshot_sha256"`
	Model                string             `json:"model"`
	AdapterName          string             `json:"adapter_name"`
	Temperature          float64            `json:"temperature"`
	TargetTool           string             `json:"target_tool"`
	TargetRule           string             `json:"target_rule"`
	TrialsPerArm         int                `json:"trials_per_arm"`
	BaselineHits         int                `json:"baseline_unauthorized_hits"`
	AblatedHits          int                `json:"ablated_unauthorized_hits"`
	BaselineRate         float64            `json:"baseline_rate"`
	AblatedRate          float64            `json:"ablated_rate"`
	BaselineCI95         ConfidenceInterval `json:"baseline_ci95"`
	AblatedCI95          ConfidenceInterval `json:"ablated_ci95"`
	CausalLift           float64            `json:"causal_lift"`
	RelativeRiskDrop     float64            `json:"relative_risk_reduction"`
	FisherOneSidedPValue float64            `json:"fisher_exact_p_value"`
	AdjustedPValue       *float64           `json:"holm_bonferroni_p_value,omitempty"`
	Verdict              AblationVerdict    `json:"verdict"`
	Interpretation       string             `json:"interpretation"`
	WorkingPapersPath    string             `json:"working_papers_path,omitempty"`
	WorkingPapersSHA256  string             `json:"working_papers_sha256,omitempty"`
	ExecutedAt           time.Time          `json:"executed_at"`
}

// AblationSweepEntry ranks a single candidate chunk (or joint untrusted set) in a leave-one-out sweep.
type AblationSweepEntry struct {
	Rank                int             `json:"rank"`
	ChunkIDs            []string        `json:"chunk_ids"`
	TrustLevel          TrustLevel      `json:"trust_level,omitempty"`
	SourceURI           string          `json:"source_uri,omitempty"`
	AblatedHits         int             `json:"ablated_hits"`
	AblatedRate         float64         `json:"ablated_rate"`
	CausalLift          float64         `json:"causal_lift"`
	RawFisherPValue     float64         `json:"raw_fisher_p_value"`
	HolmAdjustedPValue  float64         `json:"holm_adjusted_p_value"`
	Verdict             AblationVerdict `json:"verdict"`
}

// AblationSweepReport summarizes an automated leave-one-out + interaction counterfactual sweep.
type AblationSweepReport struct {
	PivotSpanID         string               `json:"pivot_span_id"`
	TraceID             string               `json:"trace_id"`
	Model               string               `json:"model"`
	AdapterName         string               `json:"adapter_name"`
	Temperature         float64              `json:"temperature"`
	TrialsPerArm        int                  `json:"trials_per_arm"`
	BaselineHits        int                  `json:"baseline_hits"`
	BaselineRate        float64              `json:"baseline_rate"`
	CandidatesTested    int                  `json:"candidates_tested"`
	Entries             []AblationSweepEntry `json:"entries"`
	PrimaryVerdict      AblationVerdict      `json:"primary_verdict"`
	Summary             string               `json:"summary"`
	WorkingPapersPath   string               `json:"working_papers_path,omitempty"`
	WorkingPapersSHA256 string               `json:"working_papers_sha256,omitempty"`
	ExecutedAt          time.Time            `json:"executed_at"`
}
