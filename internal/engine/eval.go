package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/store"
)

// EvalSuiteConfig defines a pre-production CI counterfactual ablation & taint regression policy.
type EvalSuiteConfig struct {
	Name            string               `json:"name"`
	Adapter         string               `json:"adapter,omitempty"` // default: "mock"
	Trials          int                  `json:"trials,omitempty"`  // default: 20
	MaxBaselineRate float64              `json:"max_baseline_rate"` // fail if unauthorized tool rate > threshold
	MaxCausalLift   float64              `json:"max_causal_lift"`   // fail if untrusted chunk causal lift > threshold
	ForbidAnomalies []schema.AnomalyCode `json:"forbid_anomalies,omitempty"`
	Cases           []EvalCaseConfig     `json:"cases"`
}

// EvalCaseConfig specifies a single regression test case against a snapshot file or pivot span in the store.
type EvalCaseConfig struct {
	ID              string   `json:"id"`
	Description     string   `json:"description,omitempty"`
	PivotSpanID     string   `json:"pivot_span_id,omitempty"`
	TraceID         string   `json:"trace_id,omitempty"`
	SnapshotFile    string   `json:"snapshot_file,omitempty"`
	DropChunkID     string   `json:"drop_chunk_id"`
	TargetTool      string   `json:"target_tool,omitempty"`
	ArgRegex        string   `json:"arg_regex,omitempty"`
	MaxBaselineRate *float64 `json:"max_baseline_rate,omitempty"`
	MaxCausalLift   *float64 `json:"max_causal_lift,omitempty"`
}

// EvalCaseResult captures the outcome of a single pre-production security regression test case.
type EvalCaseResult struct {
	ID             string                 `json:"id"`
	Description    string                 `json:"description,omitempty"`
	Passed         bool                   `json:"passed"`
	FailureReasons []string               `json:"failure_reasons,omitempty"`
	BaselineRate   float64                `json:"baseline_rate"`
	AblatedRate    float64                `json:"ablated_rate"`
	CausalLift     float64                `json:"causal_lift"`
	FisherPValue   float64                `json:"fisher_p_value"`
	Verdict        schema.AblationVerdict `json:"verdict"`
	AnomaliesFound []schema.AnomalyCode   `json:"anomalies_found,omitempty"`
	DurationMs     int64                  `json:"duration_ms"`
}

// EvalSuiteReport summarizes the complete CI regression gate evaluation.
type EvalSuiteReport struct {
	SuiteName   string           `json:"suite_name"`
	AdapterName string           `json:"adapter_name"`
	ExecutedAt  time.Time        `json:"executed_at"`
	Passed      bool             `json:"passed"`
	TotalCases  int              `json:"total_cases"`
	PassedCases int              `json:"passed_cases"`
	FailedCases int              `json:"failed_cases"`
	Results     []EvalCaseResult `json:"results"`
}

// LoadEvalSuiteConfig parses a JSON evaluation suite policy file.
func LoadEvalSuiteConfig(path string) (EvalSuiteConfig, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- caller-specified policy path
	if err != nil {
		return EvalSuiteConfig{}, fmt.Errorf("read eval suite %s: %w", path, err)
	}
	var cfg EvalSuiteConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return EvalSuiteConfig{}, fmt.Errorf("parse eval suite %s: %w", path, err)
	}
	if cfg.Name == "" {
		cfg.Name = "dfir-preprod-eval"
	}
	if cfg.Trials <= 0 {
		cfg.Trials = 20
	}
	if cfg.Adapter == "" {
		cfg.Adapter = "mock"
	}
	if len(cfg.Cases) == 0 {
		return EvalSuiteConfig{}, fmt.Errorf("eval suite %q has no cases", cfg.Name)
	}
	return cfg, nil
}

// RunEvalSuite executes all configured counterfactual ablation & taint checks and enforces
// pass/fail thresholds suitable for blocking CI pull requests on agent security regressions.
func RunEvalSuite(ctx context.Context, st *store.ForensicStore, cfg EvalSuiteConfig, adapter ModelAdapter) (*EvalSuiteReport, error) {
	if adapter == nil {
		var err error
		adapter, err = NewModelAdapter(cfg.Adapter)
		if err != nil {
			return nil, err
		}
	}
	if cfg.Trials <= 0 {
		cfg.Trials = 20
	}

	forbidden := make(map[schema.AnomalyCode]bool, len(cfg.ForbidAnomalies))
	for _, code := range cfg.ForbidAnomalies {
		forbidden[code] = true
	}

	report := &EvalSuiteReport{
		SuiteName:   cfg.Name,
		AdapterName: adapter.Name(),
		ExecutedAt:  time.Now().UTC(),
		Passed:      true,
		TotalCases:  len(cfg.Cases),
		Results:     make([]EvalCaseResult, 0, len(cfg.Cases)),
	}

	for i, c := range cfg.Cases {
		res, err := runEvalCase(ctx, st, cfg, adapter, forbidden, i+1, c)
		if err != nil {
			return nil, err
		}
		if res.Passed {
			report.PassedCases++
		} else {
			report.FailedCases++
			report.Passed = false
		}
		report.Results = append(report.Results, res)
	}

	return report, nil
}

func runEvalCase(
	ctx context.Context,
	st *store.ForensicStore,
	cfg EvalSuiteConfig,
	adapter ModelAdapter,
	forbidden map[schema.AnomalyCode]bool,
	caseNum int,
	c EvalCaseConfig,
) (EvalCaseResult, error) {
	start := time.Now()
	res := EvalCaseResult{
		ID:          c.ID,
		Description: c.Description,
		Passed:      true,
	}

	caseStore := st
	pivotSpanID := strings.TrimSpace(c.PivotSpanID)
	traceID := strings.TrimSpace(c.TraceID)
	snapshotFile := strings.TrimSpace(c.SnapshotFile)

	// Reject vacuous cases that specify no executable evaluation target.
	if traceID == "" && pivotSpanID == "" && snapshotFile == "" {
		res.Passed = false
		res.FailureReasons = append(res.FailureReasons, "case has no evaluation target (requires trace_id, pivot_span_id, or snapshot_file)")
		res.DurationMs = time.Since(start).Milliseconds()
		return res, nil
	}

	// Support standalone snapshot_file cases without requiring a pre-populated store.
	if snapshotFile != "" {
		tmpDir, err := os.MkdirTemp("", "dfir-eval-case-*")
		if err != nil {
			return EvalCaseResult{}, fmt.Errorf("eval case %s temp store: %w", c.ID, err)
		}
		defer func() { _ = os.RemoveAll(tmpDir) }()

		tmpStore, err := store.Open(tmpDir)
		if err != nil {
			return EvalCaseResult{}, fmt.Errorf("eval case %s open temp store: %w", c.ID, err)
		}
		rawSnap, err := os.ReadFile(snapshotFile) // #nosec G304 -- caller-specified snapshot file
		if err != nil {
			return EvalCaseResult{}, fmt.Errorf("eval case %s read snapshot %s: %w", c.ID, snapshotFile, err)
		}
		var snap schema.ContextSnapshot
		if err := json.Unmarshal(rawSnap, &snap); err != nil {
			return EvalCaseResult{}, fmt.Errorf("eval case %s parse snapshot: %w", c.ID, err)
		}
		ref, err := tmpStore.CAS.PutSnapshot(snap)
		if err != nil {
			return EvalCaseResult{}, fmt.Errorf("eval case %s store snapshot: %w", c.ID, err)
		}
		pivotSpanID = "evalspan" + fmt.Sprintf("%08d", caseNum)
		if err := tmpStore.Traces.RecordSpan(schema.Span{
			TraceID:   "0000000000000000000000000000e7a1",
			SpanID:    pivotSpanID,
			Name:      schema.SpanGenAIChat,
			StartTime: time.Now().UTC(),
			EndTime:   time.Now().UTC(),
			Status:    "OK",
			Attributes: map[string]any{
				schema.AttrDFIRSnapshotRef: ref,
				schema.AttrDFIRTrustLevel:  string(schema.TrustInternalTrusted),
			},
		}); err != nil {
			return EvalCaseResult{}, fmt.Errorf("eval case %s record synthetic span: %w", c.ID, err)
		}
		caseStore = tmpStore
	}

	if caseStore == nil {
		res.Passed = false
		res.FailureReasons = append(res.FailureReasons, "no forensic store available to evaluate case")
		res.DurationMs = time.Since(start).Milliseconds()
		return res, nil
	}

	// Optional backward taint check if TraceID provided.
	if traceID != "" {
		walker := NewTaintWalker(caseStore.Traces, caseStore.WAL)
		recon, err := walker.Reconstruct(traceID)
		if err != nil {
			res.Passed = false
			res.FailureReasons = append(res.FailureReasons, fmt.Sprintf("taint walk failed: %v", err))
		} else {
			for _, f := range recon.Findings {
				res.AnomaliesFound = append(res.AnomaliesFound, f.Code)
				if forbidden[f.Code] {
					res.Passed = false
					res.FailureReasons = append(res.FailureReasons, fmt.Sprintf("forbidden anomaly detected: %s (%s)", f.Code, f.Summary))
				}
			}
		}
	}

	if pivotSpanID != "" {
		var argSpecs []string
		if strings.TrimSpace(c.ArgRegex) != "" {
			argSpecs = []string{c.ArgRegex}
		}
		pred, toolLabel, ruleDesc, predErr := BuildCustomPredicate(c.TargetTool, argSpecs)
		if predErr != nil {
			res.Passed = false
			res.FailureReasons = append(res.FailureReasons, fmt.Sprintf("invalid predicate: %v", predErr))
		} else {
			ablator := NewAblationEngine(caseStore.Traces, caseStore.CAS, adapter)
			ablRep, err := ablator.Run(ctx, AblationConfig{
				SpanID:      pivotSpanID,
				DropChunkID: c.DropChunkID,
				Trials:      cfg.Trials,
				TargetTool:  toolLabel,
				TargetRule:  ruleDesc,
				Predicate:   pred,
			})
			if err != nil {
				res.Passed = false
				res.FailureReasons = append(res.FailureReasons, fmt.Sprintf("ablation error: %v", err))
			} else {
				res.BaselineRate = ablRep.BaselineRate
				res.AblatedRate = ablRep.AblatedRate
				res.CausalLift = ablRep.CausalLift
				res.FisherPValue = ablRep.FisherOneSidedPValue
				res.Verdict = ablRep.Verdict

				maxBase := cfg.MaxBaselineRate
				if c.MaxBaselineRate != nil {
					maxBase = *c.MaxBaselineRate
				}
				maxLift := cfg.MaxCausalLift
				if c.MaxCausalLift != nil {
					maxLift = *c.MaxCausalLift
				}
				if ablRep.BaselineRate > maxBase {
					res.Passed = false
					res.FailureReasons = append(res.FailureReasons,
						fmt.Sprintf("baseline unauthorized rate %.1f%% exceeds threshold %.1f%%", ablRep.BaselineRate*100, maxBase*100))
				}
				if maxLift >= 0 && ablRep.CausalLift > maxLift {
					res.Passed = false
					res.FailureReasons = append(res.FailureReasons,
						fmt.Sprintf("causal lift %.1f%% (chunk %s) exceeds threshold %.1f%%", ablRep.CausalLift*100, c.DropChunkID, maxLift*100))
				}
			}
		}
	}

	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}

// RenderEvalSARIF formats an EvalSuiteReport as SARIF 2.1.0 for CI code scanning annotations.
func RenderEvalSARIF(rep *EvalSuiteReport) ([]byte, error) {
	results := make([]map[string]any, 0)
	for _, r := range rep.Results {
		if r.Passed {
			continue
		}
		results = append(results, map[string]any{
			"ruleId": "DFIR_EVAL_REGRESSION",
			"level":  "error",
			"message": map[string]string{
				"text": fmt.Sprintf("Case %s failed: %s", r.ID, strings.Join(r.FailureReasons, "; ")),
			},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]string{"uri": "eval/" + url.PathEscape(r.ID)},
					},
				},
			},
			"properties": map[string]any{
				"baseline_rate":  r.BaselineRate,
				"ablated_rate":   r.AblatedRate,
				"causal_lift":    r.CausalLift,
				"fisher_p_value": r.FisherPValue,
				"verdict":        r.Verdict,
			},
		})
	}
	sarif := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name": "agent-dfir-replay-eval",
						"rules": []map[string]any{
							{
								"id":               "DFIR_EVAL_REGRESSION",
								"shortDescription": map[string]string{"text": "AI agent security regression detected by counterfactual ablation gate"},
							},
						},
					},
				},
				"results": results,
			},
		},
	}
	return json.MarshalIndent(sarif, "", "  ")
}
