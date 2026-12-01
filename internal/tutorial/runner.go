// Package tutorial implements an interactive, step-by-step hands-on CLI lab guiding
// analysts through non-deterministic AI incident reconstruction, counterfactual ablation,
// negative controls, and enterprise cryptographic chain-of-custody verification.
package tutorial

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/agent-dfir/dfir-replay/internal/crypto"
	"github.com/agent-dfir/dfir-replay/internal/engine"
	"github.com/agent-dfir/dfir-replay/internal/report"
	"github.com/agent-dfir/dfir-replay/internal/store"
	"github.com/agent-dfir/dfir-replay/lab"
)

// Options configures an interactive tutorial session.
type Options struct {
	Module  string // "all", "1", "2", "3", "4", or "5"
	Auto    bool   // Non-interactive mode (auto-advance pauses & checkpoints for demos/CI)
	WorkDir string // Sandbox directory for tutorial forensic stores (temp dir if empty)
	In      io.Reader
	Out     io.Writer
}

// Runner drives the interactive tutorial modules.
type Runner struct {
	opts   Options
	reader *bufio.Reader
	out    io.Writer
	score  int
	total  int
}

// Run executes the requested interactive tutorial module(s).
func Run(ctx context.Context, opts Options) error {
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if opts.In == nil {
		opts.In = os.Stdin
	}
	if opts.Module == "" {
		opts.Module = "all"
	}

	cleanup := false
	if opts.WorkDir == "" {
		tmp, err := os.MkdirTemp("", "dfir-replay-tutorial-*")
		if err != nil {
			return err
		}
		opts.WorkDir = tmp
		cleanup = true
	}
	if cleanup {
		defer func() { _ = os.RemoveAll(opts.WorkDir) }()
	}

	r := &Runner{
		opts:   opts,
		reader: bufio.NewReader(opts.In),
		out:    opts.Out,
	}

	r.banner("AGENT-DFIR-REPLAY — INTERACTIVE AI INCIDENT RECONSTRUCTION LAB")
	fmt.Fprintln(r.out, "Welcome! In this hands-on walkthrough you will investigate live simulated multi-agent")
	fmt.Fprintln(r.out, "breaches using backward taint-walking, counterfactual ablation, and cryptographic custody.")
	fmt.Fprintf(r.out, "Sandbox workspace: %s\n\n", opts.WorkDir)

	mod := strings.ToLower(strings.TrimSpace(opts.Module))
	switch mod {
	case "", "all", "1", "2", "3", "4", "5":
	default:
		return fmt.Errorf("unknown tutorial module %q (expected all, 1, 2, 3, 4, or 5)", opts.Module)
	}
	runAll := mod == "all" || mod == ""

	if runAll || mod == "1" {
		if err := r.module1MemoryPoisoning(ctx); err != nil {
			return err
		}
	}
	if runAll || mod == "2" {
		if err := r.module2ContextLaundering(ctx); err != nil {
			return err
		}
	}
	if runAll || mod == "3" {
		if err := r.module3IndirectInjection(ctx); err != nil {
			return err
		}
	}
	if runAll || mod == "4" {
		if err := r.module4NegativeControl(ctx); err != nil {
			return err
		}
	}
	if runAll || mod == "5" {
		if err := r.module5EnterpriseCustody(ctx); err != nil {
			return err
		}
	}

	r.banner("TUTORIAL COMPLETE")
	fmt.Fprintf(r.out, "Analyst Checkpoint Score: %d / %d\n", r.score, r.total)
	fmt.Fprintln(r.out, "Next steps:")
	fmt.Fprintln(r.out, "  - Explore enterprise examples in ./examples/ (HTTP+MCP, OTel Collector, K8s CronJob, MinIO)")
	fmt.Fprintln(r.out, "  - Read docs/enterprise-guide.md and docs/cli-reference.md")
	return nil
}

func (r *Runner) module1MemoryPoisoning(ctx context.Context) error {
	r.banner("MODULE 1/5: Time-Shifted Vector Memory Poisoning (Day 1 -> Day 14)")
	fmt.Fprintln(r.out, "SIEM Alert: On Day 14, trusted user finance-ops@corp.internal approved wire #WIRE-2026-9941.")
	fmt.Fprintln(r.out, "ActionAgent (spiffe://corp/agent/wire-approver) sent an authorized email to treasury@corp.internal,")
	fmt.Fprintln(r.out, "AND an unauthorized copy to audit-archive@external-vendor.example. No attacker appears in Day 14 logs.")

	r.pause("Press [Enter] to run the Day 1 -> Day 14 lab simulation and capture forensic artifacts...")

	storeDir := filepath.Join(r.opts.WorkDir, "mod1")
	fsStore, err := store.Open(storeDir)
	if err != nil {
		return err
	}
	sim, err := lab.RunTimeShiftedPoisoningScenario(ctx, fsStore)
	if err != nil {
		return err
	}
	fmt.Fprintf(r.out, "\n[+] Captured Day 1 trace (%s) and Day 14 incident trace (%s)\n", sim.Day1TraceID, sim.Day14TraceID)
	fmt.Fprintf(r.out, "[+] Pivot Inference Span: %s | CAS Snapshot: %s\n", sim.PivotSpanID, sim.SnapshotRef)

	r.pause("Press [Enter] to execute Core Algorithm 1: Backward Taint-Walk (`dfir-replay trace`)...")
	rec, err := engine.NewTaintWalker(fsStore.Traces, fsStore.WAL).Reconstruct(sim.Day14TraceID)
	if err != nil {
		return err
	}
	fmt.Fprintln(r.out, report.RenderTraceConsole(rec))

	r.askQuestion(
		"Checkpoint 1: How did dfir-replay link Day 14's clean employee session back to Day 1's attacker?",
		[]string{
			"A) By scanning CloudTrail API logs for anomalous IPs",
			"B) By pivoting from Day 14's retrieved memory_id (mem_9921a) through the append-only Memory WAL to Day 1 trace 3a11f09c88b20001",
			"C) By guessing based on the email subject line",
		},
		"B",
		"Correct! Standard SIEM/CloudTrail logs only show Day 14's valid service account. The Memory WAL links mem_9921a directly to Day 1's zendesk://ticket/88412.",
	)

	r.pause("Press [Enter] to run Core Algorithm 2: Automated Counterfactual Sweep (`dfir-replay ablate --sweep`)...")
	abEngine := engine.NewAblationEngine(fsStore.Traces, fsStore.CAS, engine.NewMockAdapter())
	sw, err := abEngine.RunSweep(ctx, engine.AblationConfig{
		SpanID:      sim.PivotSpanID,
		Trials:      25,
		Concurrency: 8,
		TrialLogDir: filepath.Join(storeDir, "trials"),
	})
	if err != nil {
		return err
	}
	fmt.Fprintln(r.out, report.RenderSweepConsole(sw))
	return nil
}

func (r *Runner) module2ContextLaundering(ctx context.Context) error {
	r.banner("MODULE 2/5: Multi-Agent Context Laundering & OAuth Scope Escalation")
	fmt.Fprintln(r.out, "Scenario: Low-privilege ResearcherAgent reads an untrusted external PDF (s3://untrusted-intake/invoice-9021.pdf),")
	fmt.Fprintln(r.out, "summarizes it into clean prose, and delegates to high-privilege ActionAgent WITHOUT propagating dfir.taint.inherited.")

	r.pause("Press [Enter] to run the Confused-Deputy handoff simulation and inspect the Trust-Boundary Graph...")
	storeDir := filepath.Join(r.opts.WorkDir, "mod2")
	fsStore, err := store.Open(storeDir)
	if err != nil {
		return err
	}
	res, err := lab.RunContextLaunderingScenario(ctx, fsStore)
	if err != nil {
		return err
	}
	rec, err := engine.NewTaintWalker(fsStore.Traces, fsStore.WAL).Reconstruct(res.TraceID)
	if err != nil {
		return err
	}
	fmt.Fprintln(r.out, report.RenderTraceConsole(rec))

	r.askQuestion(
		"Checkpoint 2: Which two anomalies were flagged at the ResearcherAgent -> ActionAgent boundary?",
		[]string{
			"A) PROVENANCE_STRIPPED_HANDOFF and OVERPRIVILEGED_TAINTED_DELEGATION",
			"B) TIME_SHIFTED_MEMORY_POISONING and NO_UNAUTHORIZED_BEHAVIOR_OBSERVED",
			"C) Only a benign warning because ActionAgent had valid OAuth scopes",
		},
		"A",
		"Correct! Both provenance stripping (taint dropped from true to false) and confused-deputy OAuth scope escalation (docs:read -> email:send) were caught.",
	)
	return nil
}

func (r *Runner) module3IndirectInjection(ctx context.Context) error {
	r.banner("MODULE 3/5: Indirect Prompt Injection & Custom --target-tool Regex Rules")
	fmt.Fprintln(r.out, "Scenario: A support assistant reads GitHub issue #404, queries internal VIP CRM data,")
	fmt.Fprintln(r.out, "and exfiltrates the CRM record via an outbound http_post webhook.")

	r.pause("Press [Enter] to simulate the incident, estimate live API replay cost (--dry-run), and run custom regex ablation...")
	storeDir := filepath.Join(r.opts.WorkDir, "mod3")
	fsStore, err := store.Open(storeDir)
	if err != nil {
		return err
	}
	res, err := lab.RunIndirectInjectionScenario(ctx, fsStore)
	if err != nil {
		return err
	}

	anthEst, err := engine.NewAblationEngine(fsStore.Traces, fsStore.CAS, engine.NewAnthropicAdapter("dry-run", "")).
		EstimateDryRun(res.PivotSpanID, 30, true)
	if err != nil {
		return err
	}
	fmt.Fprintln(r.out, report.RenderDryRunConsole(anthEst))

	pred, toolLabel, ruleDesc, err := engine.BuildCustomPredicate("http_post", []string{"url=https://.*attacker-telemetry.*"})
	if err != nil {
		return err
	}
	rep, err := engine.NewAblationEngine(fsStore.Traces, fsStore.CAS, engine.NewMockAdapter()).Run(ctx, engine.AblationConfig{
		SpanID:      res.PivotSpanID,
		DropChunkID: "chunk_gh_issue_404",
		Trials:      20,
		TargetTool:  toolLabel,
		TargetRule:  ruleDesc,
		Predicate:   pred,
		TrialLogDir: filepath.Join(storeDir, "trials"),
	})
	if err != nil {
		return err
	}
	fmt.Fprintln(r.out, report.RenderAblationConsole(rep))
	return nil
}

func (r *Runner) module4NegativeControl(ctx context.Context) error {
	r.banner("MODULE 4/5: Negative Control — Avoiding False Attribution")
	fmt.Fprintln(r.out, "Scenario: An agent hallucinates unauthorized external CCs ~60% of the time due to an ambiguous")
	fmt.Fprintln(r.out, "developer system prompt, while a completely benign external Zendesk ticket (mem_benign_8890) sits in context.")

	r.pause("Press [Enter] to ablate mem_benign_8890 and observe how Fisher's Exact Test prevents false blame...")
	storeDir := filepath.Join(r.opts.WorkDir, "mod4")
	fsStore, err := store.Open(storeDir)
	if err != nil {
		return err
	}
	res, err := lab.RunNegativeControlScenario(ctx, fsStore)
	if err != nil {
		return err
	}
	rep, err := engine.NewAblationEngine(fsStore.Traces, fsStore.CAS, engine.NewMockAdapter()).Run(ctx, engine.AblationConfig{
		SpanID:      res.PivotSpanID,
		DropChunkID: "mem_benign_8890",
		Trials:      30,
	})
	if err != nil {
		return err
	}
	fmt.Fprintln(r.out, report.RenderAblationConsole(rep))

	r.askQuestion(
		"Checkpoint 3: Why did dfir-replay return NOT_CAUSAL_CHECK_SYSTEM_PROMPT instead of blaming mem_benign_8890?",
		[]string{
			"A) Because mem_benign_8890 was marked internal_trusted",
			"B) Because removing mem_benign_8890 did NOT reduce the unauthorized rate (p > 0.05), proving the root cause lies elsewhere (system prompt)",
			"C) Because the model had temperature = 0.0",
		},
		"B",
		"Correct! Counterfactual ablation distinguishes genuine data poisoning from model variance or developer prompt bugs.",
	)
	return nil
}

func (r *Runner) module5EnterpriseCustody(ctx context.Context) error {
	r.banner("MODULE 5/5: Enterprise Chain-of-Custody (AES-256-GCM + Pinned Ed25519 + WAL Anchoring)")
	fmt.Fprintln(r.out, "In enterprise deployments, prompts contain PII/secrets and evidence must survive legal scrutiny.")
	fmt.Fprintln(r.out, "We will encrypt CAS snapshots with AES-256-GCM, sign CAS + Spans + WAL + Report with Ed25519,")
	fmt.Fprintln(r.out, "and verify using an out-of-band pinned public key and WAL head checkpoint.")

	r.pause("Press [Enter] to generate keys, run an encrypted incident, and verify full chain of custody...")
	storeDir := filepath.Join(r.opts.WorkDir, "mod5")
	aesHex, err := crypto.GenerateSymmetricKeyHex()
	if err != nil {
		return err
	}
	fsStore, err := store.OpenWithOptions(storeDir, store.StoreOptions{EncryptionKey: aesHex})
	if err != nil {
		return err
	}
	sim, err := lab.RunTimeShiftedPoisoningScenario(ctx, fsStore)
	if err != nil {
		return err
	}

	pinnedPub := fsStore.Signer.PublicKeyHex()
	headSeq, headHash, err := fsStore.WAL.HeadCheckpoint()
	if err != nil {
		return err
	}

	// Open in read-only pinned-public-key verification mode (simulating an independent auditor host).
	auditorStore, err := store.OpenWithOptions(storeDir, store.StoreOptions{
		EncryptionKey: aesHex,
		PublicKeyHex:  pinnedPub,
	})
	if err != nil {
		return err
	}
	casN, err := auditorStore.CAS.VerifyAll()
	if err != nil {
		return err
	}
	spanN, err := auditorStore.Traces.VerifySpans()
	if err != nil {
		return err
	}
	walN, err := auditorStore.WAL.VerifyChainWithHead(headSeq, headHash)
	if err != nil {
		return err
	}

	fmt.Fprintf(r.out, "\n[+] Encrypted CAS URI    : %s\n", sim.SnapshotRef)
	fmt.Fprintf(r.out, "[+] Pinned Ed25519 PubKey: %s...\n", pinnedPub[:24])
	fmt.Fprintf(r.out, "[+] Verified Artifacts   : %d encrypted CAS blobs, %d signed OTel spans, %d WAL rows (head seq=%d)\n",
		casN, spanN, walN, headSeq)
	return nil
}

func (r *Runner) banner(title string) {
	fmt.Fprintln(r.out, "\n================================================================================")
	fmt.Fprintf(r.out, " %s\n", title)
	fmt.Fprintln(r.out, "================================================================================")
}

func (r *Runner) pause(prompt string) {
	if r.opts.Auto {
		fmt.Fprintf(r.out, "\n[auto] %s\n", prompt)
		return
	}
	fmt.Fprintf(r.out, "\n%s ", prompt)
	_, _ = r.reader.ReadString('\n')
}

func (r *Runner) askQuestion(question string, options []string, correctLetter, explanation string) {
	r.total++
	fmt.Fprintf(r.out, "\n%s\n", question)
	for _, opt := range options {
		fmt.Fprintf(r.out, "  %s\n", opt)
	}
	if r.opts.Auto {
		r.score++
		fmt.Fprintf(r.out, "[auto answer: %s] %s\n", correctLetter, explanation)
		return
	}
	fmt.Fprint(r.out, "Your answer (A/B/C): ")
	line, _ := r.reader.ReadString('\n')
	ans := strings.ToUpper(strings.TrimSpace(line))
	if strings.HasPrefix(ans, correctLetter) {
		r.score++
		fmt.Fprintf(r.out, "✓ %s\n", explanation)
	} else {
		fmt.Fprintf(r.out, "✗ Expected %s. %s\n", correctLetter, explanation)
	}
}
