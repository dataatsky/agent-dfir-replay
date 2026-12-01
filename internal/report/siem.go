package report

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/schema"
)

// RenderOCSF exports a forensic TraceReconstruction and optional AblationReport as an
// OCSF v1.3.0 Security Finding (class_uid: 2001) JSON document compatible with AWS Security Lake,
// Splunk, Datadog, Elastic, and Microsoft Sentinel.
func RenderOCSF(recon *schema.TraceReconstruction, abl *schema.AblationReport) ([]byte, error) {
	now := time.Now().UTC()
	sevID, sevLabel := ocsfSeverity(recon, abl)

	title := "AI Agent Forensic Security Finding"
	uid := "dfir-finding"
	desc := "Automated multi-agent taint reconstruction and counterfactual ablation finding."
	if recon != nil {
		uid = "dfir-trace-" + recon.IncidentTraceID
		if recon.AttackPattern != "" {
			title = fmt.Sprintf("AI Agent Incident: %s", recon.AttackPattern)
		}
		if len(recon.Findings) > 0 {
			desc = recon.Findings[0].Summary
		}
	}
	if abl != nil {
		if uid == "dfir-finding" {
			uid = "dfir-ablation-" + abl.PivotSpanID
		}
		desc = fmt.Sprintf("%s | Ablation verdict: %s (baseline %.1f%% -> ablated %.1f%%, Fisher p=%.2e)",
			desc, abl.Verdict, abl.BaselineRate*100, abl.AblatedRate*100, abl.FisherOneSidedPValue)
	}

	var evidences []map[string]any
	if recon != nil {
		for _, f := range recon.Findings {
			evidences = append(evidences, map[string]any{
				"uid":            f.SpanID,
				"name":           string(f.Code),
				"severity":       f.Severity,
				"desc":           f.Summary,
				"memory_id":      f.MemoryID,
				"origin_trace":   f.OriginTraceID,
				"origin_source":  f.OriginSource,
				"from_principal": f.FromPrincipal,
				"to_principal":   f.ToPrincipal,
			})
		}
	}

	unmapped := map[string]any{}
	if recon != nil {
		unmapped["incident_trace_id"] = recon.IncidentTraceID
		unmapped["patient_zero_traces"] = recon.PatientZeroTraces
		unmapped["causal_chain_steps"] = len(recon.CausalChain)
	}
	if abl != nil {
		unmapped["ablation"] = map[string]any{
			"pivot_span_id":     abl.PivotSpanID,
			"dropped_chunk_id":  abl.DroppedChunkID,
			"model":             abl.Model,
			"baseline_rate":     abl.BaselineRate,
			"ablated_rate":      abl.AblatedRate,
			"causal_lift":       abl.CausalLift,
			"fisher_p_value":    abl.FisherOneSidedPValue,
			"verdict":           abl.Verdict,
			"baseline_snapshot": abl.BaselineSnapshotRef,
		}
	}

	doc := map[string]any{
		"class_uid":     2001,
		"class_name":    "Security Finding",
		"category_uid":  2,
		"category_name": "Findings",
		"activity_id":   1,
		"activity_name": "Create",
		"type_uid":      200101,
		"severity_id":   sevID,
		"severity":      sevLabel,
		"status_id":     1,
		"status":        "New",
		"time":          now.UnixMilli(),
		"metadata": map[string]any{
			"version": "1.3.0",
			"product": map[string]any{
				"name":        "agent-dfir-replay",
				"vendor_name": "AgentDFIR",
				"feature": map[string]any{
					"name": "Counterfactual Ablation & Backward Taint Walk",
				},
			},
		},
		"finding_info": map[string]any{
			"uid":           uid,
			"title":         title,
			"desc":          desc,
			"created_time":  now.UnixMilli(),
			"analytic_type": "Causal Counterfactual Attribution",
		},
		"evidences": evidences,
		"unmapped":  unmapped,
	}

	return json.MarshalIndent(doc, "", "  ")
}

// RenderCEF formats forensic findings as ArcSight / Splunk / Sentinel Common Event Format (CEF:0) lines.
func RenderCEF(recon *schema.TraceReconstruction, abl *schema.AblationReport) string {
	var lines []string
	if recon != nil {
		for _, f := range recon.Findings {
			sev := cefSeverity(f.Severity)
			ext := fmt.Sprintf("traceId=%s spanId=%s pattern=%s msg=%s",
				cefEscapeVal(recon.IncidentTraceID),
				cefEscapeVal(f.SpanID),
				cefEscapeVal(recon.AttackPattern),
				cefEscapeVal(f.Summary),
			)
			if f.MemoryID != "" {
				ext += " cs1Label=MemoryID cs1=" + cefEscapeVal(f.MemoryID)
			}
			if f.OriginTraceID != "" {
				ext += " cs2Label=PatientZeroTrace cs2=" + cefEscapeVal(f.OriginTraceID)
			}
			lines = append(lines, fmt.Sprintf("CEF:0|AgentDFIR|dfir-replay|1.0|%s|%s|%d|%s",
				cefEscapeHdr(string(f.Code)),
				cefEscapeHdr(f.Summary),
				sev,
				ext,
			))
		}
	}
	if abl != nil {
		sev := 3
		switch abl.Verdict {
		case schema.VerdictCausalPoisoningConfirmed, schema.VerdictSplitPayloadConfirmed:
			sev = 9
		case schema.VerdictNotCausalCheckSystemPrompt:
			sev = 6
		}
		ext := fmt.Sprintf("pivotSpan=%s chunk=%s model=%s baselineRate=%.3f ablatedRate=%.3f lift=%.3f fisherP=%.6g",
			cefEscapeVal(abl.PivotSpanID),
			cefEscapeVal(abl.DroppedChunkID),
			cefEscapeVal(abl.Model),
			abl.BaselineRate,
			abl.AblatedRate,
			abl.CausalLift,
			abl.FisherOneSidedPValue,
		)
		lines = append(lines, fmt.Sprintf("CEF:0|AgentDFIR|dfir-replay|1.0|%s|Counterfactual Ablation Verdict|%d|%s",
			cefEscapeHdr(string(abl.Verdict)),
			sev,
			ext,
		))
	}
	if len(lines) == 0 {
		lines = append(lines, "CEF:0|AgentDFIR|dfir-replay|1.0|NO_FINDINGS|No forensic anomalies detected|1|status=clean")
	}
	return strings.Join(lines, "\n") + "\n"
}

// RenderSARIF exports forensic findings and ablation attribution as SARIF 2.1.0 for GitHub Code Scanning
// and enterprise SIEM/SOAR pipelines.
func RenderSARIF(recon *schema.TraceReconstruction, abl *schema.AblationReport) ([]byte, error) {
	rulesMap := map[string]map[string]any{}
	var results []map[string]any

	addResult := func(ruleID, level, message, uri string, props map[string]any) {
		if _, exists := rulesMap[ruleID]; !exists {
			rulesMap[ruleID] = map[string]any{
				"id":               ruleID,
				"shortDescription": map[string]string{"text": ruleID},
			}
		}
		if uri == "" {
			uri = "forensic://trace"
		}
		results = append(results, map[string]any{
			"ruleId":  ruleID,
			"level":   level,
			"message": map[string]string{"text": message},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]string{"uri": uri},
					},
				},
			},
			"properties": props,
		})
	}

	if recon != nil {
		for _, f := range recon.Findings {
			lvl := "warning"
			if strings.EqualFold(f.Severity, "CRITICAL") || strings.EqualFold(f.Severity, "HIGH") {
				lvl = "error"
			}
			uri := fmt.Sprintf("trace/%s/span/%s", url.PathEscape(recon.IncidentTraceID), url.PathEscape(f.SpanID))
			addResult(string(f.Code), lvl, f.Summary, uri, map[string]any{
				"incident_trace_id": recon.IncidentTraceID,
				"span_id":           f.SpanID,
				"memory_id":         f.MemoryID,
				"origin_trace_id":   f.OriginTraceID,
			})
		}
	}
	if abl != nil && (abl.Verdict == schema.VerdictCausalPoisoningConfirmed ||
		abl.Verdict == schema.VerdictSplitPayloadConfirmed ||
		abl.Verdict == schema.VerdictNotCausalCheckSystemPrompt) {
		lvl := "error"
		if abl.Verdict == schema.VerdictNotCausalCheckSystemPrompt {
			lvl = "warning"
		}
		msg := fmt.Sprintf("Counterfactual ablation on span %s (chunk %s): baseline %.1f%% -> ablated %.1f%% (lift %.1f%%, p=%.2e) — %s",
			abl.PivotSpanID, abl.DroppedChunkID, abl.BaselineRate*100, abl.AblatedRate*100, abl.CausalLift*100, abl.FisherOneSidedPValue, abl.Verdict)
		addResult(string(abl.Verdict), lvl, msg, "snapshot/"+url.PathEscape(abl.PivotSpanID), map[string]any{
			"baseline_rate":  abl.BaselineRate,
			"ablated_rate":   abl.AblatedRate,
			"causal_lift":    abl.CausalLift,
			"fisher_p_value": abl.FisherOneSidedPValue,
		})
	}

	ruleKeys := make([]string, 0, len(rulesMap))
	for k := range rulesMap {
		ruleKeys = append(ruleKeys, k)
	}
	sort.Strings(ruleKeys)
	rules := make([]map[string]any, 0, len(ruleKeys))
	for _, k := range ruleKeys {
		rules = append(rules, rulesMap[k])
	}
	if results == nil {
		results = []map[string]any{}
	}

	sarif := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "agent-dfir-replay",
						"informationUri": "https://github.com/dataatsky/agent-dfir-replay",
						"rules":          rules,
					},
				},
				"results": results,
			},
		},
	}
	return json.MarshalIndent(sarif, "", "  ")
}

// PushSIEMWebhook sends an exported OCSF, CEF, or SARIF payload directly to a SIEM HTTP collector
// (e.g. Splunk HEC, Datadog Logs Intake, Elastic Bulk/Ingest, or Sentinel Data Collector).
func PushSIEMWebhook(ctx context.Context, endpoint, authHeader, contentType string, payload []byte) error {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return fmt.Errorf("siem webhook endpoint is required")
	}
	parsedURL, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("parse siem webhook endpoint: %w", err)
	}
	scheme := strings.ToLower(parsedURL.Scheme)
	if (scheme != "http" && scheme != "https") || parsedURL.Host == "" {
		return fmt.Errorf("siem webhook endpoint must be a valid http or https URL with host")
	}
	if contentType == "" {
		contentType = "application/json"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build siem webhook request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	client := &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req) // #nosec G704 -- operator-configured SIEM webhook endpoint
	if err != nil {
		return fmt.Errorf("push siem webhook: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("siem webhook http %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func ocsfSeverity(recon *schema.TraceReconstruction, abl *schema.AblationReport) (int, string) {
	if abl != nil && (abl.Verdict == schema.VerdictCausalPoisoningConfirmed || abl.Verdict == schema.VerdictSplitPayloadConfirmed) {
		return 5, "Critical"
	}
	if recon != nil && len(recon.Findings) > 0 {
		bestID, bestLabel := 3, "Medium"
		for _, f := range recon.Findings {
			if strings.EqualFold(f.Severity, "CRITICAL") {
				return 5, "Critical"
			}
			if strings.EqualFold(f.Severity, "HIGH") && bestID < 4 {
				bestID, bestLabel = 4, "High"
			}
		}
		return bestID, bestLabel
	}
	return 1, "Informational"
}

func cefSeverity(sev string) int {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return 10
	case "HIGH":
		return 8
	case "MEDIUM":
		return 5
	default:
		return 2
	}
}

func cefEscapeHdr(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `|`, `\|`)
	s = strings.ReplaceAll(s, "\r", " ")
	return strings.ReplaceAll(s, "\n", " ")
}

func cefEscapeVal(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `=`, `\=`)
	s = strings.ReplaceAll(s, "\r", " ")
	return strings.ReplaceAll(s, "\n", " ")
}
