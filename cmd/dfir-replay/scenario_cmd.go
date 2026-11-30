package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/agent-dfir/dfir-replay/internal/cli"
	"github.com/agent-dfir/dfir-replay/internal/store"
	"github.com/agent-dfir/dfir-replay/lab"
)

func registerScenarioCommand(app *cli.App) {
	app.ExtraCommands["scenario"] = func(ctx context.Context, args []string, stdout, _ io.Writer) error {
		fs := flag.NewFlagSet("scenario", flag.ContinueOnError)
		storeDir := fs.String("store", ".forensic", "Target forensic store directory")
		mode := fs.String("mode", "poisoning", "Scenario mode: poisoning, laundering, indirect-injection, or negative-control")
		encKey := fs.String("encryption-key", "", "Deprecated: prefer DFIR_ENCRYPTION_KEY or --encryption-key-file")
		encKeyFile := fs.String("encryption-key-file", "", "Path to file containing 32-byte AES-256-GCM key")
		reset := fs.Bool("reset", true, "Reset forensic store before running scenario")
		normArgs := cli.ReorderFlagsFirst(args, map[string]bool{"reset": true})
		if err := fs.Parse(normArgs); err != nil {
			return err
		}

		if *reset {
			_ = os.RemoveAll(*storeDir)
		}

		resolvedKey := *encKey
		if *encKeyFile != "" {
			b, err := os.ReadFile(*encKeyFile)
			if err != nil {
				return fmt.Errorf("read encryption key file %s: %w", *encKeyFile, err)
			}
			resolvedKey = strings.TrimSpace(string(b))
		}
		fsStore, err := store.OpenWithOptions(*storeDir, store.StoreOptions{EncryptionKey: resolvedKey})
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
			fmt.Fprintf(stdout, "  dfir-replay trace %s --store %s\n", out.TraceID, *storeDir)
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
			fmt.Fprintf(stdout, "  dfir-replay trace %s --store %s\n", out.TraceID, *storeDir)
			fmt.Fprintf(stdout, "  dfir-replay ablate %s --drop-chunk chunk_gh_issue_404 --target-tool http_post --arg-regex \"url=https://.*attacker.*\" --store %s\n", out.PivotSpanID, *storeDir)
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
			fmt.Fprintf(stdout, "  dfir-replay ablate %s --drop-chunk mem_benign_8890 --trials 30 --store %s\n", out.PivotSpanID, *storeDir)
			return nil
		default:
			return fmt.Errorf("unknown scenario mode %q (expected poisoning, laundering, indirect-injection, or negative-control)", *mode)
		}
	}
}
