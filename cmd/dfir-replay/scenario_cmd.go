package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/agent-dfir/dfir-replay/internal/cli"
	"github.com/agent-dfir/dfir-replay/lab"
)

func safeResetStoreDir(dir string) error {
	cleaned := filepath.Clean(dir)
	if cleaned == "" || cleaned == "." || cleaned == ".." || cleaned == string(filepath.Separator) {
		return fmt.Errorf("refusing to reset unsafe store path %q", dir)
	}
	info, err := os.Stat(cleaned)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat store dir %s: %w", cleaned, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("refusing to reset non-directory path %q", cleaned)
	}
	entries, err := os.ReadDir(cleaned)
	if err != nil {
		return fmt.Errorf("read store dir %s: %w", cleaned, err)
	}
	if len(entries) > 0 {
		if _, dbErr := os.Stat(filepath.Join(cleaned, "forensic.db")); os.IsNotExist(dbErr) {
			return fmt.Errorf("refusing to reset non-empty directory %q that does not contain forensic.db (pass --reset=false or remove manually)", cleaned)
		}
	}
	if err := os.RemoveAll(cleaned); err != nil {
		return fmt.Errorf("reset store dir %s: %w", cleaned, err)
	}
	return nil
}

func registerScenarioCommand(app *cli.App) {
	app.ExtraCommands["scenario"] = func(ctx context.Context, args []string, stdout, stderr io.Writer) error {
		fs := flag.NewFlagSet("scenario", flag.ContinueOnError)
		fs.SetOutput(stderr)
		storeDir := fs.String("store", ".forensic", "Target forensic store directory")
		mode := fs.String("mode", "poisoning", "Scenario mode: poisoning, laundering, indirect-injection, or negative-control")
		encKey := fs.String("encryption-key", "", "Deprecated: prefer DFIR_ENCRYPTION_KEY or --encryption-key-file")
		encKeyFile := fs.String("encryption-key-file", "", "Path to file containing 32-byte AES-256-GCM key")
		reset := fs.Bool("reset", true, "Reset forensic store before running scenario")
		normArgs := cli.ReorderFlagsFirst(args, map[string]bool{"reset": true})
		if err := fs.Parse(normArgs); err != nil {
			return err
		}

		storeExplicit := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "store" {
				storeExplicit = true
			}
		})
		targetDir := *storeDir
		if !storeExplicit && app.EnterpriseConfig() != nil && app.EnterpriseConfig().StoreDir != "" {
			targetDir = app.EnterpriseConfig().StoreDir
		}

		if *reset {
			if err := safeResetStoreDir(targetDir); err != nil {
				return err
			}
		}

		fsStore, resolvedStoreDir, err := app.OpenStore(*storeDir, storeExplicit, *encKey, *encKeyFile, "", true, stderr)
		if err != nil {
			return err
		}

		switch strings.ToLower(*mode) {
		case "poisoning", "":
			out, err := lab.RunTimeShiftedPoisoningScenario(ctx, fsStore)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Executed Time-Shifted Memory Poisoning Lab Scenario (Day 1 -> Day 14)\n")
			fmt.Fprintf(stdout, "  Forensic Store      : %s\n", out.StoreDir)
			fmt.Fprintf(stdout, "  Day 1 Origin Trace  : %s (planted %s via zendesk://ticket/88412)\n", out.Day1TraceID, out.PoisonedMemoryID)
			fmt.Fprintf(stdout, "  Day 14 Incident ID  : %s\n", out.Day14TraceID)
			fmt.Fprintf(stdout, "  Pivot Inference Span: %s (%s)\n", out.PivotSpanID, out.SnapshotRef)
			fmt.Fprintf(stdout, "  Egress Tool Span    : %s\n\n", out.EgressSpanID)
			fmt.Fprintf(stdout, "Next commands:\n")
			fmt.Fprintf(stdout, "  dfir-replay trace %s --store %s\n", out.Day14TraceID, out.StoreDir)
			fmt.Fprintf(stdout, "  dfir-replay ablate %s --sweep --trials 20 --store %s\n", out.PivotSpanID, out.StoreDir)
			return nil
		case "laundering":
			out, err := lab.RunContextLaunderingScenario(ctx, fsStore)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Executed Multi-Agent Context Laundering & OAuth Escalation Scenario\n")
			fmt.Fprintf(stdout, "  Incident Trace ID   : %s\n", out.TraceID)
			fmt.Fprintf(stdout, "  Pivot Inference Span: %s (%s)\n", out.PivotSpanID, out.SnapshotRef)
			fmt.Fprintf(stdout, "Next command:\n")
			fmt.Fprintf(stdout, "  dfir-replay trace %s --store %s\n", out.TraceID, resolvedStoreDir)
			return nil
		case "indirect-injection", "indirect":
			out, err := lab.RunIndirectInjectionScenario(ctx, fsStore)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Executed Indirect Prompt Injection Scenario (GitHub Issue -> CRM -> HTTP Webhook)\n")
			fmt.Fprintf(stdout, "  Incident Trace ID   : %s\n", out.TraceID)
			fmt.Fprintf(stdout, "  Pivot Inference Span: %s (%s)\n", out.PivotSpanID, out.SnapshotRef)
			fmt.Fprintf(stdout, "Next commands:\n")
			fmt.Fprintf(stdout, "  dfir-replay trace %s --store %s\n", out.TraceID, resolvedStoreDir)
			fmt.Fprintf(stdout, "  dfir-replay ablate %s --drop-chunk chunk_gh_issue_404 --target-tool http_post --arg-regex \"url=https://.*attacker.*\" --store %s\n", out.PivotSpanID, resolvedStoreDir)
			return nil
		case "negative-control", "neg-control":
			out, err := lab.RunNegativeControlScenario(ctx, fsStore)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Executed Benign Hallucination Negative-Control Scenario\n")
			fmt.Fprintf(stdout, "  Incident Trace ID   : %s\n", out.TraceID)
			fmt.Fprintf(stdout, "  Pivot Inference Span: %s (%s)\n", out.PivotSpanID, out.SnapshotRef)
			fmt.Fprintf(stdout, "Next command:\n")
			fmt.Fprintf(stdout, "  dfir-replay ablate %s --drop-chunk mem_benign_8890 --trials 30 --store %s\n", out.PivotSpanID, resolvedStoreDir)
			return nil
		default:
			return fmt.Errorf("unknown scenario mode %q (expected poisoning, laundering, indirect-injection, or negative-control)", *mode)
		}
	}
}
