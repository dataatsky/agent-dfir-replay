package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/agent-dfir/dfir-replay/internal/engine"
	"github.com/agent-dfir/dfir-replay/internal/report"
	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/store"
)

func (a *App) runTrace(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("trace", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir, "Path to forensic store directory")
	encKey := fs.String("encryption-key", "", "Deprecated: prefer DFIR_ENCRYPTION_KEY or --encryption-key-file")
	encKeyFile := fs.String("encryption-key-file", "", "Path to file containing 32-byte AES-256-GCM key (hex or base64)")
	format := fs.String("format", "text", "Output format: text, json, or markdown")

	normArgs := ReorderFlagsFirst(args, map[string]bool{})
	if err := fs.Parse(normArgs); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: dfir-replay trace <trace_id> [--store .forensic] [--format text|json|markdown]")
	}
	traceID := fs.Arg(0)

	resolvedKey, err := resolveEncryptionKey(*encKey, *encKeyFile)
	if err != nil {
		return err
	}
	fsStore, err := store.OpenWithOptions(*storeDir, store.StoreOptions{EncryptionKey: resolvedKey})
	if err != nil {
		return err
	}

	walker := engine.NewTaintWalker(fsStore.Traces, fsStore.WAL)
	rec, err := walker.Reconstruct(traceID)
	if err != nil {
		return err
	}

	switch strings.ToLower(*format) {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rec)
	case "markdown", "md":
		_, err := io.WriteString(stdout, report.RenderMarkdownReport(rec, nil))
		return err
	default:
		_, err := io.WriteString(stdout, report.RenderTraceConsole(rec))
		return err
	}
}

func (a *App) runAblate(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("ablate", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir, "Path to forensic store directory")
	encKey := fs.String("encryption-key", "", "Deprecated: prefer DFIR_ENCRYPTION_KEY or --encryption-key-file")
	encKeyFile := fs.String("encryption-key-file", "", "Path to file containing 32-byte AES-256-GCM key (hex or base64)")
	dropChunk := fs.String("drop-chunk", "", "Suspected memory_id / chunk_id (or comma-separated IDs) to ablate")
	sweep := fs.Bool("sweep", false, "Automatically sweep all retrieved chunks with Holm-Bonferroni correction")
	dryRun := fs.Bool("dry-run", false, "Estimate API requests, tokens, and USD cost without running replays")
	targetTool := fs.String("target-tool", "", "Unauthorized tool name to match (default: send_email|http_post external)")
	var argRegexes multiStringFlag
	fs.Var(&argRegexes, "arg-regex", "Repeatable key=regex rule on tool arguments (e.g. url=https://.*attacker.*)")
	trials := fs.Int("trials", 20, "Number of replay trials per arm")
	adapterName := fs.String("adapter", "mock", "LLM replay adapter: mock, openai, anthropic, gemini, azure, bedrock, or ollama")
	concurrency := fs.Int("concurrency", 8, "Worker goroutines for parallel trial execution")
	seed := fs.Uint64("seed", 20261129, "Base deterministic RNG seed for replay trials")
	format := fs.String("format", "text", "Output format: text or json")

	normArgs := ReorderFlagsFirst(args, map[string]bool{
		"sweep":   true,
		"dry-run": true,
	})
	if err := fs.Parse(normArgs); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: dfir-replay ablate <span_id> [--drop-chunk <id1,id2> | --sweep] [--trials 20] [--dry-run]")
	}
	spanID := fs.Arg(0)

	resolvedKey, err := resolveEncryptionKey(*encKey, *encKeyFile)
	if err != nil {
		return err
	}
	fsStore, err := store.OpenWithOptions(*storeDir, store.StoreOptions{EncryptionKey: resolvedKey})
	if err != nil {
		return err
	}

	adapter, err := resolveAdapter(*adapterName)
	if err != nil {
		return err
	}
	abEngine := engine.NewAblationEngine(fsStore.Traces, fsStore.CAS, adapter)

	if *dryRun {
		est, err := abEngine.EstimateDryRun(spanID, *trials, *sweep)
		if err != nil {
			return err
		}
		if strings.ToLower(*format) == "json" {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(est)
		}
		_, err = io.WriteString(stdout, report.RenderDryRunConsole(est))
		return err
	}

	pred, resolvedTool, resolvedRule, err := engine.BuildCustomPredicate(*targetTool, argRegexes)
	if err != nil {
		return err
	}
	trialsDir := filepath.Join(*storeDir, "trials")

	if *sweep {
		swRep, err := abEngine.RunSweep(ctx, engine.AblationConfig{
			SpanID:      spanID,
			Trials:      *trials,
			Concurrency: *concurrency,
			BaseSeed:    *seed,
			TargetTool:  resolvedTool,
			TargetRule:  resolvedRule,
			Predicate:   pred,
			TrialLogDir: trialsDir,
		})
		if err != nil {
			return err
		}
		if strings.ToLower(*format) == "json" {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(swRep)
		}
		_, err = io.WriteString(stdout, report.RenderSweepConsole(swRep))
		return err
	}

	if strings.TrimSpace(*dropChunk) == "" {
		return fmt.Errorf("specify --drop-chunk <chunk_id> (comma-separated for multi-chunk) or --sweep")
	}

	rep, err := abEngine.Run(ctx, engine.AblationConfig{
		SpanID:      spanID,
		DropChunkID: *dropChunk,
		Trials:      *trials,
		Concurrency: *concurrency,
		BaseSeed:    *seed,
		TargetTool:  resolvedTool,
		TargetRule:  resolvedRule,
		Predicate:   pred,
		TrialLogDir: trialsDir,
	})
	if err != nil {
		return err
	}

	if strings.ToLower(*format) == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	_, err = io.WriteString(stdout, report.RenderAblationConsole(rep))
	return err
}

func (a *App) runExportReport(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("export-report", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir, "Path to forensic store directory")
	encKey := fs.String("encryption-key", "", "Deprecated: prefer DFIR_ENCRYPTION_KEY or --encryption-key-file")
	encKeyFile := fs.String("encryption-key-file", "", "Path to file containing 32-byte AES-256-GCM key (hex or base64)")
	dropChunk := fs.String("drop-chunk", "", "Optional chunk_id(s) to ablate (defaults to auto-detected tainted memories)")
	skipAblation := fs.Bool("skip-ablation", false, "Skip counterfactual ablation and export trace reconstruction only")
	trials := fs.Int("trials", 30, "Number of ablation replay trials per candidate chunk")
	adapterName := fs.String("adapter", "mock", "LLM replay adapter: mock, openai, anthropic, gemini, azure, bedrock, or ollama")
	concurrency := fs.Int("concurrency", 8, "Worker goroutines for parallel trial execution")
	seed := fs.Uint64("seed", 20261129, "Base deterministic RNG seed")
	outPath := fs.String("out", "", "Optional file path to write Ed25519-signed Markdown report")

	normArgs := ReorderFlagsFirst(args, map[string]bool{"skip-ablation": true})
	if err := fs.Parse(normArgs); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: dfir-replay export-report <trace_id> [--trials 30] [--out report.md] [--store .forensic]")
	}
	traceID := fs.Arg(0)

	resolvedKey, err := resolveEncryptionKey(*encKey, *encKeyFile)
	if err != nil {
		return err
	}
	fsStore, err := store.OpenWithOptions(*storeDir, store.StoreOptions{EncryptionKey: resolvedKey})
	if err != nil {
		return err
	}

	walker := engine.NewTaintWalker(fsStore.Traces, fsStore.WAL)
	rec, err := walker.Reconstruct(traceID)
	if err != nil {
		return err
	}

	adapter, err := resolveAdapter(*adapterName)
	if err != nil {
		return err
	}

	var ablations []*schema.AblationReport
	if !*skipAblation && rec.PivotSpan != nil && rec.PivotSpan.SnapshotRef() != "" {
		var candidateChunks []string
		if *dropChunk != "" {
			candidateChunks = append(candidateChunks, *dropChunk)
		} else {
			for _, tm := range rec.TaintedMemories {
				candidateChunks = append(candidateChunks, tm.MemoryID)
			}
		}
		abEngine := engine.NewAblationEngine(fsStore.Traces, fsStore.CAS, adapter)
		trialsDir := filepath.Join(*storeDir, "trials")
		for _, chID := range candidateChunks {
			rep, abErr := abEngine.Run(ctx, engine.AblationConfig{
				SpanID:      rec.PivotSpan.SpanID,
				DropChunkID: chID,
				Trials:      *trials,
				Concurrency: *concurrency,
				BaseSeed:    *seed,
				TrialLogDir: trialsDir,
			})
			if abErr != nil {
				return fmt.Errorf("counterfactual ablation for %q failed (pass --skip-ablation to export trace only): %w", chID, abErr)
			}
			ablations = append(ablations, rep)
		}
	}

	md := report.RenderMarkdownReport(rec, ablations)
	signedMD, err := report.SignMarkdownReport(md, fsStore.Signer)
	if err != nil {
		return err
	}

	if *outPath != "" {
		if err := atomicWriteFile(*outPath, []byte(signedMD), 0o644); err != nil {
			return fmt.Errorf("write report %s: %w", *outPath, err)
		}
		fmt.Fprintf(stdout, "Wrote Ed25519-signed Forensic Incident Reconstruction Report to %s\n", *outPath)
		return nil
	}

	_, err = io.WriteString(stdout, signedMD)
	return err
}

func (a *App) runWALDiff(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("wal-diff", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir, "Path to forensic store directory")
	allMems := fs.Bool("all", false, "Show point-in-time diffs for all memory IDs in the WAL")
	format := fs.String("format", "text", "Output format: text or json")

	normArgs := ReorderFlagsFirst(args, map[string]bool{"all": true})
	if err := fs.Parse(normArgs); err != nil {
		return err
	}
	if !*allMems && fs.NArg() < 1 {
		return fmt.Errorf("usage: dfir-replay wal-diff <memory_id> [--all] [--store .forensic] [--format text|json]")
	}

	fsStore, err := store.Open(*storeDir)
	if err != nil {
		return err
	}

	var targetIDs []string
	if *allMems {
		targetIDs, err = fsStore.WAL.ListMemoryIDs()
		if err != nil {
			return err
		}
	} else {
		targetIDs = []string{fs.Arg(0)}
	}

	allDiffs := make(map[string][]schema.MemoryDiff, len(targetIDs))
	for _, id := range targetIDs {
		d, err := fsStore.WAL.DiffMemory(id)
		if err != nil {
			return err
		}
		allDiffs[id] = d
	}

	if strings.ToLower(*format) == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(allDiffs)
	}
	for _, id := range targetIDs {
		if _, err := io.WriteString(stdout, report.RenderWALDiffConsole(id, allDiffs[id])); err != nil {
			return err
		}
	}
	return nil
}
