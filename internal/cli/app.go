// Package cli implements the dfir-replay command-line interface (`trace`, `ablate`,
// `export-report`, `wal-diff`, `ingest`, `keygen`, `verify`, and pluggable lab subcommands).
package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/agent-dfir/dfir-replay/internal/config"
	"github.com/agent-dfir/dfir-replay/internal/crypto"
	"github.com/agent-dfir/dfir-replay/internal/engine"
	"github.com/agent-dfir/dfir-replay/internal/report"
	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/store"
	"github.com/agent-dfir/dfir-replay/internal/telemetry"
)

const defaultStoreDir = ".forensic"

// ExtraCommandHandler allows top-level binaries to register additional subcommands (such as `scenario`).
type ExtraCommandHandler func(ctx context.Context, args []string, stdout, stderr io.Writer) error

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(val string) error {
	*m = append(*m, val)
	return nil
}

// App encapsulates CLI dispatch and optional registered subcommands.
type App struct {
	ExtraCommands map[string]ExtraCommandHandler
}

// NewApp returns a configured CLI App.
func NewApp() *App {
	return &App{
		ExtraCommands: make(map[string]ExtraCommandHandler),
	}
}

// Run parses args and executes the requested dfir-replay subcommand, returning an OS exit code.
func (a *App) Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	// Support global enterprise config via --config <file> or DFIR_CONFIG_FILE env var.
	cfgPath := os.Getenv("DFIR_CONFIG_FILE")
	if len(args) >= 2 && (args[0] == "--config" || args[0] == "-config") {
		cfgPath = args[1]
		args = args[2:]
	} else if len(args) >= 1 && strings.HasPrefix(args[0], "--config=") {
		cfgPath = strings.TrimPrefix(args[0], "--config=")
		args = args[1:]
	}
	if cfgPath != "" {
		entCfg, err := config.Load(cfgPath)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		engine.SetCorporateDomains(entCfg.Policy.InternalEmailDomains, entCfg.Policy.InternalHostSuffixes)
	}

	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage(stdout)
		return 0
	}

	subcmd := args[0]
	subArgs := args[1:]

	var err error
	switch subcmd {
	case "trace":
		err = a.runTrace(subArgs, stdout)
	case "ablate":
		err = a.runAblate(ctx, subArgs, stdout)
	case "export-report":
		err = a.runExportReport(ctx, subArgs, stdout)
	case "wal-diff":
		err = a.runWALDiff(subArgs, stdout)
	case "ingest":
		err = a.runIngest(subArgs, stdout)
	case "ingest-snapshot":
		err = a.runIngestSnapshot(subArgs, stdout)
	case "keygen":
		err = a.runKeygen(subArgs, stdout)
	case "verify":
		err = a.runVerify(subArgs, stdout)
	case "serve":
		err = a.runServe(ctx, subArgs, stdout)
	case "proxy":
		err = a.runProxy(ctx, subArgs, stdout)
	case "ui":
		err = a.runUI(ctx, subArgs, stdout)
	case "export-siem":
		err = a.runExportSIEM(ctx, subArgs, stdout)
	case "eval":
		err = a.runEval(ctx, subArgs, stdout)
	case "version", "--version":
		err = a.runVersion(stdout)
	default:
		if handler, ok := a.ExtraCommands[subcmd]; ok {
			err = handler(ctx, subArgs, stdout, stderr)
		} else {
			fmt.Fprintf(stderr, "unknown subcommand %q\n\n", subcmd)
			printUsage(stderr)
			return 2
		}
	}

	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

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
	adapterName := fs.String("adapter", "mock", "LLM replay adapter: mock, openai, or anthropic")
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
	adapterName := fs.String("adapter", "mock", "LLM replay adapter: mock, openai, or anthropic")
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

func (a *App) runIngest(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("ingest", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir, "Path to forensic store directory")
	normArgs := ReorderFlagsFirst(args, map[string]bool{})
	if err := fs.Parse(normArgs); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: dfir-replay ingest <otlp-or-spans.json> [--store .forensic]")
	}
	inPath := fs.Arg(0)

	const maxIngestBytes = 64 << 20 // 64 MiB safety cap
	f, err := os.Open(inPath)
	if err != nil {
		return fmt.Errorf("open trace file %s: %w", inPath, err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxIngestBytes+1))
	if err != nil {
		return fmt.Errorf("read trace file %s: %w", inPath, err)
	}
	if len(raw) > maxIngestBytes {
		return fmt.Errorf("trace file %s exceeds %d byte safety limit", inPath, maxIngestBytes)
	}
	spans, err := telemetry.ParseTraceExport(raw)
	if err != nil {
		return err
	}

	fsStore, err := store.Open(*storeDir)
	if err != nil {
		return err
	}
	n, err := fsStore.Traces.RecordSpans(spans)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Ingested %d OpenTelemetry span(s) from %s into %s\n", n, inPath, *storeDir)
	return nil
}

func (a *App) runIngestSnapshot(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("ingest-snapshot", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir, "Path to forensic store directory")
	encKey := fs.String("encryption-key", "", "Deprecated: prefer DFIR_ENCRYPTION_KEY or --encryption-key-file")
	encKeyFile := fs.String("encryption-key-file", "", "Path to file containing 32-byte AES-256-GCM key")
	normArgs := ReorderFlagsFirst(args, map[string]bool{})
	if err := fs.Parse(normArgs); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: dfir-replay ingest-snapshot <snapshot.json> [--store .forensic]")
	}
	inPath := fs.Arg(0)

	const maxSnapBytes = 64 << 20
	f, err := os.Open(inPath)
	if err != nil {
		return fmt.Errorf("open snapshot file %s: %w", inPath, err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxSnapBytes+1))
	if err != nil {
		return fmt.Errorf("read snapshot file %s: %w", inPath, err)
	}
	if len(raw) > maxSnapBytes {
		return fmt.Errorf("snapshot file %s exceeds %d byte safety limit", inPath, maxSnapBytes)
	}

	var snap schema.ContextSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("decode context snapshot %s: %w", inPath, err)
	}

	resolvedKey, err := resolveEncryptionKey(*encKey, *encKeyFile)
	if err != nil {
		return err
	}
	fsStore, err := store.OpenWithOptions(*storeDir, store.StoreOptions{EncryptionKey: resolvedKey})
	if err != nil {
		return err
	}
	ref, err := fsStore.CAS.PutSnapshot(snap)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Ingested & signed CAS snapshot %s into %s\n", ref, *storeDir)
	return nil
}

func (a *App) runKeygen(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	keyDir := fs.String("out-dir", filepath.Join(defaultStoreDir, "keys"), "Directory to write Ed25519 collector keypair")
	if err := fs.Parse(args); err != nil {
		return err
	}

	signer, err := crypto.LoadOrCreateSigner(*keyDir)
	if err != nil {
		return err
	}
	aesHex, err := crypto.GenerateSymmetricKeyHex()
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Generated / Loaded Forensic Chain-of-Custody Keys:\n")
	fmt.Fprintf(stdout, "  Ed25519 Signer Key ID : %s\n", signer.KeyID())
	fmt.Fprintf(stdout, "  Ed25519 Public Key    : %s\n", signer.PublicKeyHex())
	fmt.Fprintf(stdout, "  Keypair Directory     : %s\n", *keyDir)
	fmt.Fprintf(stdout, "  Fresh AES-256-GCM Key : %s\n", aesHex)
	fmt.Fprintf(stdout, "  (Export DFIR_ENCRYPTION_KEY=%s to enable encrypted CAS snapshots)\n", aesHex)
	return nil
}

func (a *App) runVerify(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	storeDir := fs.String("store", defaultStoreDir, "Path to forensic store directory")
	encKey := fs.String("encryption-key", "", "Deprecated: prefer DFIR_ENCRYPTION_KEY or --encryption-key-file")
	encKeyFile := fs.String("encryption-key-file", "", "Path to file containing 32-byte AES-256-GCM key (hex or base64)")
	pubKeySpec := fs.String("public-key", "", "Pinned Ed25519 public key (64-char hex or path to .pub file)")
	minWALSeq := fs.Int64("min-wal-seq", 0, "Optional minimum expected memory_wal head seq_id (tail-truncation check)")
	walHeadHash := fs.String("wal-head-hash", "", "Optional expected memory_wal tip wal_hash (tail-truncation check)")
	reportPath := fs.String("report", "", "Optional exported Markdown report to verify Ed25519 signature")

	normArgs := ReorderFlagsFirst(args, map[string]bool{})
	if err := fs.Parse(normArgs); err != nil {
		return err
	}

	resolvedKey, err := resolveEncryptionKey(*encKey, *encKeyFile)
	if err != nil {
		return err
	}
	resolvedPubKey, err := resolvePublicKey(*pubKeySpec)
	if err != nil {
		return err
	}

	fsStore, err := store.OpenWithOptions(*storeDir, store.StoreOptions{
		EncryptionKey: resolvedKey,
		PublicKeyHex:  resolvedPubKey,
	})
	if err != nil {
		return err
	}

	if err := fsStore.DB.IntegrityCheck(); err != nil {
		return err
	}
	casCount, err := fsStore.CAS.VerifyAll()
	if err != nil {
		return err
	}
	spanCount, err := fsStore.Traces.VerifySpans()
	if err != nil {
		return err
	}
	walCount, err := fsStore.WAL.VerifyChainWithHead(*minWALSeq, *walHeadHash)
	if err != nil {
		return err
	}
	headSeq, headHash, _ := fsStore.WAL.HeadCheckpoint()

	fmt.Fprintf(stdout, "Forensic Store Chain-of-Custody Verified (%s):\n", *storeDir)
	fmt.Fprintf(stdout, "  - SQLite DB Integrity    : PRAGMA quick_check OK\n")
	if fsStore.Signer != nil {
		fmt.Fprintf(stdout, "  - Ed25519 Signer Key ID  : %s (%s...)\n", fsStore.Signer.KeyID(), safePrefix(fsStore.Signer.PublicKeyHex(), 16))
	}
	if fsStore.Cipher != nil {
		fmt.Fprintf(stdout, "  - AES-256-GCM Cipher     : %s (Authenticated Decryption OK)\n", fsStore.Cipher.KeyID())
	}
	fmt.Fprintf(stdout, "  - CAS Snapshots Verified : %d immutable blobs (SHA-256 & Ed25519 OK)\n", casCount)
	fmt.Fprintf(stdout, "  - OTel Spans Verified    : %d append-only spans (SHA-256 & Ed25519 OK)\n", spanCount)
	fmt.Fprintf(stdout, "  - Memory WAL Chain       : %d append-only records (Hash Chain & Ed25519 OK, head seq=%d hash=%s...)\n",
		walCount, headSeq, safePrefix(headHash, 16))

	if *reportPath != "" {
		mdBytes, err := os.ReadFile(*reportPath)
		if err != nil {
			return fmt.Errorf("read report %s: %w", *reportPath, err)
		}
		trustedPub := ""
		if fsStore.Signer != nil {
			trustedPub = fsStore.Signer.PublicKeyHex()
		}
		manifest, err := report.VerifyMarkdownReport(string(mdBytes), trustedPub)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "  - Markdown Report Sig    : %s verified (signer=%s, sha256=%s...)\n",
			*reportPath, manifest.SignerKeyID, safePrefix(manifest.ArtifactHash, 16))
	}
	return nil
}

func safePrefix(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func atomicWriteFile(dest string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-dfir-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	_ = os.Chmod(tmpPath, perm)
	if err := os.Rename(tmpPath, dest); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func resolveEncryptionKey(inlineKey, keyFile string) (string, error) {
	if keyFile != "" {
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return "", fmt.Errorf("read encryption key file %s: %w", keyFile, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return strings.TrimSpace(inlineKey), nil
}

func resolvePublicKey(spec string) (string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", nil
	}
	if info, err := os.Stat(spec); err == nil && !info.IsDir() {
		b, readErr := os.ReadFile(spec)
		if readErr != nil {
			return "", fmt.Errorf("read public key file %s: %w", spec, readErr)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return spec, nil
}

func resolveAdapter(name string) (engine.ModelAdapter, error) {
	return engine.NewModelAdapter(name)
}

// ReorderFlagsFirst places flag tokens ahead of positional arguments so Go's flag.FlagSet
// accepts flags both before and after positional IDs. Automatically treats -h/--help as boolean.
func ReorderFlagsFirst(args []string, boolFlags map[string]bool) []string {
	var flags []string
	var pos []string
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(tok, "-") && len(tok) > 1 {
			flags = append(flags, tok)
			name := strings.TrimLeft(tok, "-")
			isBool := boolFlags[name] || name == "h" || name == "help"
			if !strings.Contains(name, "=") && !isBool && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, tok)
		}
	}
	return append(flags, pos...)
}

func printUsage(w io.Writer) {
	_, _ = io.WriteString(w, `dfir-replay — Non-Deterministic AI Incident Reconstruction & Counterfactual Ablation CLI

Usage:
  dfir-replay trace <trace_id> [--store .forensic] [--format text|json|markdown]
  dfir-replay ablate <span_id> [--drop-chunk <id1,id2> | --sweep] [--adapter mock|openai|anthropic|gemini|azure|bedrock|ollama] [--trials 20]
  dfir-replay export-report <trace_id> [--drop-chunk <id>] [--trials 30] [--out report.md] [--store .forensic]
  dfir-replay export-siem <trace_id> [--format ocsf|cef|sarif] [--out file] [--webhook <url>] [--store .forensic]
  dfir-replay eval <eval-suite.json> [--store .forensic] [--format text|json|sarif] [--out eval.sarif]
  dfir-replay serve [--listen 127.0.0.1:4318] [--auth-token <token>] [--store .forensic]
  dfir-replay proxy --upstream <url> [--listen 127.0.0.1:8090] [--mode auto|llm|mcp] [--store .forensic]
  dfir-replay ui [--listen 127.0.0.1:8080] [--store .forensic]
  dfir-replay wal-diff [<memory_id> | --all] [--store .forensic] [--format text|json]
  dfir-replay ingest <otlp-or-spans.json> [--store .forensic]
  dfir-replay ingest-snapshot <snapshot.json> [--store .forensic]
  dfir-replay keygen [--out-dir .forensic/keys]
  dfir-replay verify [--store .forensic] [--report report.md]
  dfir-replay scenario [--store .forensic] [--mode poisoning|laundering|indirect-injection|negative-control]
  dfir-replay tutorial [--module all|1|2|3|4|5] [--auto]
  dfir-replay version
`)
}
