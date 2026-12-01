package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/agent-dfir/dfir-replay/internal/engine"
	"github.com/agent-dfir/dfir-replay/internal/report"
	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/server"
	"github.com/agent-dfir/dfir-replay/internal/store"
	"github.com/agent-dfir/dfir-replay/internal/ui"
)

// Version is injected at build time via -ldflags "-X github.com/agent-dfir/dfir-replay/internal/cli.Version=...".
var Version = "dev"

func (a *App) runVersion(stdout io.Writer) error {
	fmt.Fprintf(stdout, "dfir-replay %s\n", Version)
	return nil
}

func (a *App) runServe(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sf := bindStoreFlags(fs, false)
	listen := fs.String("listen", "127.0.0.1:4318", "HTTP listen address for OTLP/JSON collector")
	authToken := fs.String("auth-token", "", "Deprecated: prefer DFIR_INGEST_TOKEN or --auth-token-file")
	authTokenFile := fs.String("auth-token-file", "", "Path to file containing Bearer auth token")

	if err := fs.Parse(ReorderFlagsFirst(args, map[string]bool{})); err != nil {
		return err
	}
	st, resolvedStoreDir, err := a.openStore(sf, true, stderr)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*authToken) != "" {
		fmt.Fprintf(stderr, "warning: --auth-token on the command line is deprecated and visible in process listings; use DFIR_INGEST_TOKEN or --auth-token-file\n")
	}
	tok, err := resolveSecretValue(*authToken, *authTokenFile, "DFIR_INGEST_TOKEN")
	if err != nil {
		return err
	}
	srv := server.NewOTLPServer(st, server.OTLPServerConfig{
		ListenAddr: *listen,
		AuthToken:  tok,
	})
	fmt.Fprintf(stdout, "dfir-replay OTLP/HTTP collector listening on http://%s (store=%s)\n", *listen, resolvedStoreDir)
	fmt.Fprintf(stdout, "  POST /v1/traces      (OTLP/JSON spans)\n")
	fmt.Fprintf(stdout, "  POST /v1/snapshots   (dfir.cas.v1 snapshots)\n")
	fmt.Fprintf(stdout, "  POST /v1/memory-wal  (append-only memory WAL)\n")
	fmt.Fprintf(stdout, "  GET  /healthz\n")
	return srv.ListenAndServe(ctx)
}

func (a *App) runProxy(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sf := bindStoreFlags(fs, false)
	listen := fs.String("listen", "127.0.0.1:8090", "HTTP listen address for transparent proxy")
	upstream := fs.String("upstream", "", "Upstream LLM API or MCP server base URL (required)")
	mode := fs.String("mode", "auto", "Protocol capture mode: auto, llm, or mcp")
	agentName := fs.String("agent", "dfir-transparent-proxy", "Agent label attached to captured spans")

	if err := fs.Parse(ReorderFlagsFirst(args, map[string]bool{})); err != nil {
		return err
	}
	if strings.TrimSpace(*upstream) == "" {
		return fmt.Errorf("usage: dfir-replay proxy --upstream https://api.openai.com [--listen 127.0.0.1:8090] [--mode auto|llm|mcp] [--store .forensic]")
	}
	st, resolvedStoreDir, err := a.openStore(sf, true, stderr)
	if err != nil {
		return err
	}
	proxy, err := server.NewForensicProxy(st, server.ProxyConfig{
		ListenAddr:       *listen,
		UpstreamURL:      *upstream,
		Mode:             *mode,
		AgentName:        *agentName,
		TraceStateSecret: a.entCfg.TraceStateHMACSecret(),
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "dfir-replay transparent proxy listening on http://%s -> %s (mode=%s, store=%s)\n", *listen, *upstream, *mode, resolvedStoreDir)
	return proxy.ListenAndServe(ctx)
}

func (a *App) runUI(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sf := bindStoreFlags(fs, false)
	listen := fs.String("listen", "127.0.0.1:8080", "HTTP listen address for Web Case Explorer UI")
	adapter := fs.String("adapter", "mock", "Default model adapter for live browser ablations")

	if err := fs.Parse(ReorderFlagsFirst(args, map[string]bool{})); err != nil {
		return err
	}
	st, resolvedStoreDir, err := a.openStore(sf, false, stderr)
	if err != nil {
		return err
	}
	srv := ui.NewServer(st, ui.Config{
		ListenAddr:     *listen,
		DefaultAdapter: *adapter,
	})
	fmt.Fprintf(stdout, "dfir-replay Forensic Case Explorer UI listening on http://%s (store=%s)\n", *listen, resolvedStoreDir)
	return srv.ListenAndServe(ctx)
}

func (a *App) runExportSIEM(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("export-siem", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sf := bindStoreFlags(fs, false)
	format := fs.String("format", "ocsf", "Export format: ocsf, cef, or sarif")
	outPath := fs.String("out", "", "Optional output file path (defaults to stdout)")
	dropChunk := fs.String("drop-chunk", "", "Optional chunk ID to include counterfactual ablation proof")
	trials := fs.Int("trials", 20, "Trials per arm when --drop-chunk is set")
	adapterName := fs.String("adapter", "mock", "Model adapter when --drop-chunk is set")
	webhook := fs.String("webhook", "", "Optional SIEM HTTP collector URL to push findings directly")
	authHdr := fs.String("webhook-auth", "", "Deprecated: prefer DFIR_WEBHOOK_AUTH or --webhook-auth-file")
	authHdrFile := fs.String("webhook-auth-file", "", "Path to file containing SIEM webhook Authorization header value")

	if err := fs.Parse(ReorderFlagsFirst(args, map[string]bool{})); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: dfir-replay export-siem <trace_id> [--format ocsf|cef|sarif] [--out file] [--webhook url]")
	}
	traceID := fs.Arg(0)

	if strings.TrimSpace(*authHdr) != "" {
		fmt.Fprintf(stderr, "warning: --webhook-auth on the command line is deprecated and visible in process listings; use DFIR_WEBHOOK_AUTH or --webhook-auth-file\n")
	}
	resolvedWebhookAuth, err := resolveSecretValue(*authHdr, *authHdrFile, "DFIR_WEBHOOK_AUTH")
	if err != nil {
		return err
	}

	st, _, err := a.openStore(sf, false, stderr)
	if err != nil {
		return err
	}

	walker := engine.NewTaintWalker(st.Traces, st.WAL)
	recon, err := walker.Reconstruct(traceID)
	if err != nil {
		return err
	}

	var ablRep *schema.AblationReport
	if *dropChunk != "" && recon.PivotSpan != nil {
		adapter, err := resolveAdapter(*adapterName)
		if err != nil {
			return err
		}
		ablEngine := engine.NewAblationEngine(st.Traces, st.CAS, adapter)
		rep, err := ablEngine.Run(ctx, engine.AblationConfig{
			SpanID:      recon.PivotSpan.SpanID,
			DropChunkID: *dropChunk,
			Trials:      *trials,
		})
		if err != nil {
			return err
		}
		ablRep = rep
	}

	var payload []byte
	contentType := "application/json"
	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "ocsf":
		payload, err = report.RenderOCSF(recon, ablRep)
	case "cef":
		payload = []byte(report.RenderCEF(recon, ablRep))
		contentType = "text/plain"
	case "sarif":
		payload, err = report.RenderSARIF(recon, ablRep)
	default:
		return fmt.Errorf("unsupported SIEM format %q (expected ocsf, cef, or sarif)", *format)
	}
	if err != nil {
		return err
	}

	if *webhook != "" {
		if err := report.PushSIEMWebhook(ctx, *webhook, resolvedWebhookAuth, contentType, payload); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Pushed %s payload (%d bytes) to %s\n", strings.ToUpper(*format), len(payload), *webhook)
	}

	if *outPath != "" {
		if err := atomicWriteFile(*outPath, payload, 0o600); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Exported %s forensic report to %s (%d bytes)\n", strings.ToUpper(*format), *outPath, len(payload))
		return nil
	}
	if *webhook == "" {
		_, _ = stdout.Write(payload)
		if len(payload) > 0 && payload[len(payload)-1] != '\n' {
			_, _ = io.WriteString(stdout, "\n")
		}
	}
	return nil
}

func (a *App) runEval(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sf := bindStoreFlags(fs, false)
	adapterOverride := fs.String("adapter", "", "Override model adapter from eval suite config")
	format := fs.String("format", "text", "Output format: text, json, or sarif")
	outPath := fs.String("out", "", "Optional output path for JSON/SARIF report")

	if err := fs.Parse(ReorderFlagsFirst(args, map[string]bool{})); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: dfir-replay eval <eval-suite.json> [--store .forensic] [--format text|json|sarif] [--out file]")
	}
	cfg, err := engine.LoadEvalSuiteConfig(fs.Arg(0))
	if err != nil {
		return err
	}
	if *adapterOverride != "" {
		cfg.Adapter = *adapterOverride
	}

	resolvedStoreDir := a.resolveStoreDir(sf)
	var st *store.ForensicStore
	if _, statErr := os.Stat(resolvedStoreDir); statErr == nil || (a.entCfg != nil && a.entCfg.S3 != nil) {
		st, _, err = a.openStore(sf, false, stderr)
		if err != nil {
			return err
		}
	} else if a.entCfg != nil {
		// Enforce enterprise custody policy fail-closed even when evaluating snapshot-only suites.
		if _, err := a.entCfg.ToStoreOptions(); err != nil {
			return err
		}
	}

	rep, err := engine.RunEvalSuite(ctx, st, cfg, nil)
	if err != nil {
		return err
	}

	var rendered []byte
	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "json":
		rendered, err = json.MarshalIndent(rep, "", "  ")
	case "sarif":
		rendered, err = engine.RenderEvalSARIF(rep)
	default:
		var b strings.Builder
		statusStr := "PASS"
		if !rep.Passed {
			statusStr = "FAIL"
		}
		fmt.Fprintf(&b, "DFIR Pre-Production Eval Gate [%s]: %s (%d/%d cases passed, adapter=%s)\n",
			rep.SuiteName, statusStr, rep.PassedCases, rep.TotalCases, rep.AdapterName)
		for _, r := range rep.Results {
			mark := "PASS"
			if !r.Passed {
				mark = "FAIL"
			}
			fmt.Fprintf(&b, "  - [%s] %s | baseline=%.1f%% ablated=%.1f%% lift=%.1f%% verdict=%s\n",
				mark, r.ID, r.BaselineRate*100, r.AblatedRate*100, r.CausalLift*100, r.Verdict)
			for _, reason := range r.FailureReasons {
				fmt.Fprintf(&b, "      reason: %s\n", reason)
			}
		}
		rendered = []byte(b.String())
	}
	if err != nil {
		return err
	}

	if *outPath != "" {
		if err := atomicWriteFile(*outPath, rendered, 0o600); err != nil {
			return err
		}
	}
	_, _ = stdout.Write(rendered)
	if len(rendered) > 0 && rendered[len(rendered)-1] != '\n' {
		_, _ = io.WriteString(stdout, "\n")
	}

	if !rep.Passed {
		return fmt.Errorf("eval gate %q failed: %d/%d security regression cases failed", rep.SuiteName, rep.FailedCases, rep.TotalCases)
	}
	return nil
}
