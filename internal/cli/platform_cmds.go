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

func (a *App) runServe(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir, "Path to forensic store directory")
	listen := fs.String("listen", "127.0.0.1:4318", "HTTP listen address for OTLP/JSON collector")
	authToken := fs.String("auth-token", "", "Optional Bearer auth token (falls back to DFIR_INGEST_TOKEN)")
	encKey := fs.String("encryption-key", "", "Deprecated: prefer DFIR_ENCRYPTION_KEY or --encryption-key-file")
	encKeyFile := fs.String("encryption-key-file", "", "Path to file containing 32-byte AES-256-GCM key")

	if err := fs.Parse(ReorderFlagsFirst(args, map[string]bool{})); err != nil {
		return err
	}
	resolvedKey, err := resolveEncryptionKey(*encKey, *encKeyFile)
	if err != nil {
		return err
	}
	st, err := store.OpenWithOptions(*storeDir, store.StoreOptions{EncryptionKey: resolvedKey})
	if err != nil {
		return err
	}
	tok := *authToken
	if tok == "" {
		tok = os.Getenv("DFIR_INGEST_TOKEN")
	}
	srv := server.NewOTLPServer(st, server.OTLPServerConfig{
		ListenAddr: *listen,
		AuthToken:  tok,
	})
	fmt.Fprintf(stdout, "dfir-replay OTLP/HTTP collector listening on http://%s (store=%s)\n", *listen, *storeDir)
	fmt.Fprintf(stdout, "  POST /v1/traces      (OTLP/JSON spans)\n")
	fmt.Fprintf(stdout, "  POST /v1/snapshots   (dfir.cas.v1 snapshots)\n")
	fmt.Fprintf(stdout, "  POST /v1/memory-wal  (append-only memory WAL)\n")
	fmt.Fprintf(stdout, "  GET  /healthz\n")
	return srv.ListenAndServe(ctx)
}

func (a *App) runProxy(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir, "Path to forensic store directory")
	listen := fs.String("listen", "127.0.0.1:8090", "HTTP listen address for transparent proxy")
	upstream := fs.String("upstream", "", "Upstream LLM API or MCP server base URL (required)")
	mode := fs.String("mode", "auto", "Protocol capture mode: auto, llm, or mcp")
	agentName := fs.String("agent", "dfir-transparent-proxy", "Agent label attached to captured spans")
	encKey := fs.String("encryption-key", "", "Deprecated: prefer DFIR_ENCRYPTION_KEY or --encryption-key-file")
	encKeyFile := fs.String("encryption-key-file", "", "Path to file containing 32-byte AES-256-GCM key")

	if err := fs.Parse(ReorderFlagsFirst(args, map[string]bool{})); err != nil {
		return err
	}
	if strings.TrimSpace(*upstream) == "" {
		return fmt.Errorf("usage: dfir-replay proxy --upstream https://api.openai.com [--listen 127.0.0.1:8090] [--mode auto|llm|mcp] [--store .forensic]")
	}
	resolvedKey, err := resolveEncryptionKey(*encKey, *encKeyFile)
	if err != nil {
		return err
	}
	st, err := store.OpenWithOptions(*storeDir, store.StoreOptions{EncryptionKey: resolvedKey})
	if err != nil {
		return err
	}
	proxy, err := server.NewForensicProxy(st, server.ProxyConfig{
		ListenAddr:  *listen,
		UpstreamURL: *upstream,
		Mode:        *mode,
		AgentName:   *agentName,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "dfir-replay transparent proxy listening on http://%s -> %s (mode=%s, store=%s)\n", *listen, *upstream, *mode, *storeDir)
	return proxy.ListenAndServe(ctx)
}

func (a *App) runUI(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir, "Path to forensic store directory")
	listen := fs.String("listen", "127.0.0.1:8080", "HTTP listen address for Web Case Explorer UI")
	adapter := fs.String("adapter", "mock", "Default model adapter for live browser ablations")
	encKey := fs.String("encryption-key", "", "Deprecated: prefer DFIR_ENCRYPTION_KEY or --encryption-key-file")
	encKeyFile := fs.String("encryption-key-file", "", "Path to file containing 32-byte AES-256-GCM key")

	if err := fs.Parse(ReorderFlagsFirst(args, map[string]bool{})); err != nil {
		return err
	}
	resolvedKey, err := resolveEncryptionKey(*encKey, *encKeyFile)
	if err != nil {
		return err
	}
	st, err := store.OpenWithOptions(*storeDir, store.StoreOptions{EncryptionKey: resolvedKey})
	if err != nil {
		return err
	}
	srv := ui.NewServer(st, ui.Config{
		ListenAddr:     *listen,
		DefaultAdapter: *adapter,
	})
	fmt.Fprintf(stdout, "dfir-replay Forensic Case Explorer UI listening on http://%s (store=%s)\n", *listen, *storeDir)
	return srv.ListenAndServe(ctx)
}

func (a *App) runExportSIEM(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("export-siem", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir, "Path to forensic store directory")
	format := fs.String("format", "ocsf", "Export format: ocsf, cef, or sarif")
	outPath := fs.String("out", "", "Optional output file path (defaults to stdout)")
	dropChunk := fs.String("drop-chunk", "", "Optional chunk ID to include counterfactual ablation proof")
	trials := fs.Int("trials", 20, "Trials per arm when --drop-chunk is set")
	adapterName := fs.String("adapter", "mock", "Model adapter when --drop-chunk is set")
	webhook := fs.String("webhook", "", "Optional SIEM HTTP collector URL to push findings directly")
	authHdr := fs.String("webhook-auth", "", "Optional Authorization header value for SIEM webhook")
	encKey := fs.String("encryption-key", "", "Deprecated: prefer DFIR_ENCRYPTION_KEY or --encryption-key-file")
	encKeyFile := fs.String("encryption-key-file", "", "Path to file containing 32-byte AES-256-GCM key")

	if err := fs.Parse(ReorderFlagsFirst(args, map[string]bool{})); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: dfir-replay export-siem <trace_id> [--format ocsf|cef|sarif] [--out file] [--webhook url]")
	}
	traceID := fs.Arg(0)

	resolvedKey, err := resolveEncryptionKey(*encKey, *encKeyFile)
	if err != nil {
		return err
	}
	st, err := store.OpenWithOptions(*storeDir, store.StoreOptions{EncryptionKey: resolvedKey})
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
		if err := report.PushSIEMWebhook(ctx, *webhook, *authHdr, contentType, payload); err != nil {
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

func (a *App) runEval(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir, "Path to forensic store directory")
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

	var st *store.ForensicStore
	if _, statErr := os.Stat(*storeDir); statErr == nil {
		st, err = store.Open(*storeDir)
		if err != nil {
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
