// Package cli implements the dfir-replay command-line interface (`trace`, `ablate`,
// `export-report`, `export-siem`, `eval`, `serve`, `proxy`, `ui`, `wal-diff`,
// `ingest`, `ingest-snapshot`, `keygen`, `verify`, `version`, and pluggable lab subcommands).
package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/agent-dfir/dfir-replay/internal/config"
	"github.com/agent-dfir/dfir-replay/internal/engine"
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
