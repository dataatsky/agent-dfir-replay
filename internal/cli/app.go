// Package cli implements the dfir-replay command-line interface (`trace`, `ablate`,
// `export-report`, `export-siem`, `eval`, `serve`, `proxy`, `ui`, `wal-diff`,
// `ingest`, `ingest-snapshot`, `keygen`, `verify`, `version`, and pluggable lab subcommands).
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/agent-dfir/dfir-replay/internal/config"
	"github.com/agent-dfir/dfir-replay/internal/engine"
	"github.com/agent-dfir/dfir-replay/internal/store"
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

// App encapsulates CLI dispatch, loaded enterprise configuration, and optional registered subcommands.
type App struct {
	ExtraCommands map[string]ExtraCommandHandler
	entCfg        *config.EnterpriseConfig
}

// NewApp returns a configured CLI App.
func NewApp() *App {
	return &App{
		ExtraCommands: make(map[string]ExtraCommandHandler),
	}
}

// EnterpriseConfig returns the loaded EnterpriseConfig for the current Run invocation, if any.
func (a *App) EnterpriseConfig() *config.EnterpriseConfig {
	return a.entCfg
}

// StoreFlags binds standard forensic store flags onto a FlagSet.
type StoreFlags struct {
	StoreDir   *string
	EncKey     *string
	EncKeyFile *string
	PubKey     *string
	fs         *flag.FlagSet
}

func bindStoreFlags(fs *flag.FlagSet, includePubKey bool) *StoreFlags {
	sf := &StoreFlags{
		StoreDir:   fs.String("store", defaultStoreDir, "Path to forensic store directory"),
		EncKey:     fs.String("encryption-key", "", "Deprecated: prefer DFIR_ENCRYPTION_KEY or --encryption-key-file"),
		EncKeyFile: fs.String("encryption-key-file", "", "Path to file containing 32-byte AES-256-GCM key (hex or base64)"),
		fs:         fs,
	}
	if includePubKey {
		sf.PubKey = fs.String("public-key", "", "Pinned Ed25519 public key (64-char hex or path to .pub file)")
	}
	return sf
}

func flagWasSet(fs *flag.FlagSet, name string) bool {
	if fs == nil {
		return false
	}
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// OpenStore opens a ForensicStore applying any loaded EnterpriseConfig (via ToStoreOptions)
// merged with explicit CLI overrides, and enforces require_encrypted_cas and require_signed_spans fail-closed.
func (a *App) OpenStore(storeDir string, storeDirExplicit bool, inlineEncKey, encKeyFile, pubKeySpec string, requireWrite bool, stderr io.Writer) (*store.ForensicStore, string, error) {
	resolvedDir := storeDir
	if !storeDirExplicit && a.entCfg != nil && a.entCfg.StoreDir != "" {
		resolvedDir = a.entCfg.StoreDir
	}
	if resolvedDir == "" {
		resolvedDir = defaultStoreDir
	}

	if strings.TrimSpace(inlineEncKey) != "" && stderr != nil {
		fmt.Fprintf(stderr, "warning: --encryption-key on the command line is deprecated and visible in process listings; use DFIR_ENCRYPTION_KEY or --encryption-key-file\n")
	}

	resolvedKey, err := resolveEncryptionKey(inlineEncKey, encKeyFile)
	if err != nil {
		return nil, "", err
	}
	resolvedPubKey, err := resolvePublicKey(pubKeySpec)
	if err != nil {
		return nil, "", err
	}

	var opts store.StoreOptions
	if a.entCfg != nil {
		entOpts, err := a.entCfg.ToStoreOptions()
		if err != nil {
			// Allow an explicit CLI encryption key override to satisfy require_encrypted_cas only if no other error occurred.
			if resolvedKey == "" || !a.entCfg.Custody.RequireEncryptedCAS {
				return nil, "", err
			}
			// Re-evaluate with RequireEncryptedCAS temporarily satisfied by CLI key.
			cfgCopy := *a.entCfg
			cfgCopy.Custody.RequireEncryptedCAS = false
			entOpts, err = cfgCopy.ToStoreOptions()
			if err != nil {
				return nil, "", err
			}
		}
		opts = entOpts
	}

	if resolvedKey != "" {
		opts.EncryptionKey = resolvedKey
	}
	if resolvedPubKey != "" {
		opts.PublicKeyHex = resolvedPubKey
	}
	if a.entCfg != nil && a.entCfg.Retention.RequireSignedSpans {
		opts.DisableSign = false
	}

	st, err := store.OpenWithOptions(resolvedDir, opts)
	if err != nil {
		return nil, "", err
	}

	if a.entCfg != nil && a.entCfg.Custody.RequireEncryptedCAS {
		if st.Cipher == nil && st.KMS == nil {
			return nil, "", fmt.Errorf("enterprise policy requires encrypted CAS (custody.require_encrypted_cas=true), but no encryption cipher or KMS is active")
		}
	}
	if a.entCfg != nil && a.entCfg.Retention.RequireSignedSpans {
		if st.Signer == nil {
			return nil, "", fmt.Errorf("enterprise policy requires signed spans (retention.require_signed_spans=true), but no custody signer is configured")
		}
		if requireWrite && !st.Signer.CanSign() {
			envHint := a.entCfg.Custody.SigningKeyEnvVar
			if envHint == "" {
				envHint = "DFIR_SIGNING_PRIVATE_KEY"
			}
			return nil, "", fmt.Errorf("enterprise policy requires signed spans (retention.require_signed_spans=true), but store is in verifier-only mode (set %s)", envHint)
		}
	}

	return st, resolvedDir, nil
}

func (a *App) openStore(sf *StoreFlags, requireWrite bool, stderr io.Writer) (*store.ForensicStore, string, error) {
	pubKey := ""
	if sf.PubKey != nil {
		pubKey = *sf.PubKey
	}
	return a.OpenStore(*sf.StoreDir, flagWasSet(sf.fs, "store"), *sf.EncKey, *sf.EncKeyFile, pubKey, requireWrite, stderr)
}

func (a *App) resolveStoreDir(sf *StoreFlags) string {
	if !flagWasSet(sf.fs, "store") && a.entCfg != nil && a.entCfg.StoreDir != "" {
		return a.entCfg.StoreDir
	}
	if *sf.StoreDir == "" {
		return defaultStoreDir
	}
	return *sf.StoreDir
}

func extractConfigFlag(args []string) (string, []string, error) {
	var cfgPath string
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		if tok == "--config" || tok == "-config" {
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("%s requires a file path", tok)
			}
			cfgPath = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(tok, "--config=") {
			cfgPath = strings.TrimPrefix(tok, "--config=")
			continue
		}
		if strings.HasPrefix(tok, "-config=") {
			cfgPath = strings.TrimPrefix(tok, "-config=")
			continue
		}
		rest = append(rest, tok)
	}
	return cfgPath, rest, nil
}

// Run parses args and executes the requested dfir-replay subcommand, returning an OS exit code.
func (a *App) Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	a.entCfg = nil

	// Support global enterprise config via --config/-config <file> (before or after subcommand) or DFIR_CONFIG_FILE env var.
	cfgPath, rest, err := extractConfigFlag(args)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	args = rest
	if cfgPath == "" {
		cfgPath = os.Getenv("DFIR_CONFIG_FILE")
	}
	if cfgPath != "" {
		entCfg, loadErr := config.Load(cfgPath)
		if loadErr != nil {
			fmt.Fprintf(stderr, "error: %v\n", loadErr)
			return 1
		}
		a.entCfg = entCfg
		engine.SetCorporateDomains(entCfg.Policy.InternalEmailDomains, entCfg.Policy.InternalHostSuffixes)
	}

	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage(stdout)
		return 0
	}

	subcmd := args[0]
	subArgs := args[1:]

	switch subcmd {
	case "trace":
		err = a.runTrace(subArgs, stdout, stderr)
	case "ablate":
		err = a.runAblate(ctx, subArgs, stdout, stderr)
	case "export-report":
		err = a.runExportReport(ctx, subArgs, stdout, stderr)
	case "wal-diff":
		err = a.runWALDiff(subArgs, stdout, stderr)
	case "ingest":
		err = a.runIngest(subArgs, stdout, stderr)
	case "ingest-snapshot":
		err = a.runIngestSnapshot(subArgs, stdout, stderr)
	case "keygen":
		err = a.runKeygen(subArgs, stdout, stderr)
	case "verify":
		err = a.runVerify(subArgs, stdout, stderr)
	case "serve":
		err = a.runServe(ctx, subArgs, stdout, stderr)
	case "proxy":
		err = a.runProxy(ctx, subArgs, stdout, stderr)
	case "ui":
		err = a.runUI(ctx, subArgs, stdout, stderr)
	case "export-siem":
		err = a.runExportSIEM(ctx, subArgs, stdout, stderr)
	case "eval":
		err = a.runEval(ctx, subArgs, stdout, stderr)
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
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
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
	if err := os.Chmod(tmpPath, perm); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func resolveSecretValue(inlineVal, filePath, envVar string) (string, error) {
	if filePath != "" {
		b, err := os.ReadFile(filePath)
		if err != nil {
			return "", fmt.Errorf("read secret file %s: %w", filePath, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	if strings.TrimSpace(inlineVal) != "" {
		return strings.TrimSpace(inlineVal), nil
	}
	if envVar != "" {
		return strings.TrimSpace(os.Getenv(envVar)), nil
	}
	return "", nil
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
	info, err := os.Stat(spec)
	if err == nil {
		if info.IsDir() {
			return "", fmt.Errorf("public key path %s is a directory", spec)
		}
		b, readErr := os.ReadFile(spec)
		if readErr != nil {
			return "", fmt.Errorf("read public key file %s: %w", spec, readErr)
		}
		return strings.TrimSpace(string(b)), nil
	}
	if os.IsNotExist(err) && looksLikeFilePath(spec) {
		return "", fmt.Errorf("read public key file %s: %w", spec, err)
	}
	return spec, nil
}

func looksLikeFilePath(s string) bool {
	if strings.ContainsAny(s, `/\`) {
		return true
	}
	lower := strings.ToLower(s)
	return strings.HasSuffix(lower, ".pub") || strings.HasSuffix(lower, ".key") || strings.HasSuffix(lower, ".pem") || strings.HasSuffix(lower, ".txt")
}

func resolveAdapter(name string) (engine.ModelAdapter, error) {
	return engine.NewModelAdapter(name)
}

// ReorderFlagsFirst places flag tokens ahead of positional arguments so Go's flag.FlagSet
// accepts flags both before and after positional IDs. Automatically treats -h/--help as boolean,
// allows flag values starting with '-', and preserves the '--' end-of-flags separator.
func ReorderFlagsFirst(args []string, boolFlags map[string]bool) []string {
	var flags []string
	var pos []string
	hasDoubleDash := false
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			hasDoubleDash = true
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(tok, "-") && len(tok) > 1 {
			flags = append(flags, tok)
			name := strings.TrimLeft(tok, "-")
			isBool := boolFlags[name] || name == "h" || name == "help"
			if !strings.Contains(name, "=") && !isBool && i+1 < len(args) && args[i+1] != "--" {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, tok)
		}
	}
	if hasDoubleDash {
		flags = append(flags, "--")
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
