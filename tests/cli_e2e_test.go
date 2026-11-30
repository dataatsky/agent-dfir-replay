package tests

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agent-dfir/dfir-replay/internal/cli"
	"github.com/agent-dfir/dfir-replay/internal/store"
	"github.com/agent-dfir/dfir-replay/lab"
)

func TestCLIEndToEndWorkflow(t *testing.T) {
	ctx := context.Background()
	storeDir := filepath.Join(t.TempDir(), ".forensic")
	fsStore, err := store.Open(storeDir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	sim, err := lab.RunTimeShiftedPoisoningScenario(ctx, fsStore)
	if err != nil {
		t.Fatalf("RunTimeShiftedPoisoningScenario: %v", err)
	}

	app := cli.NewApp()

	// 1. `dfir-replay trace <trace_id> --store <dir>`
	var traceOut, traceErr bytes.Buffer
	code := app.Run(ctx, []string{"trace", sim.Day14TraceID, "--store", storeDir}, &traceOut, &traceErr)
	if code != 0 {
		t.Fatalf("cli trace exited %d: %s", code, traceErr.String())
	}
	if !strings.Contains(traceOut.String(), sim.Day1TraceID) || !strings.Contains(traceOut.String(), "mem_9921a") {
		t.Fatalf("cli trace output missing Day 1 pivot details:\n%s", traceOut.String())
	}

	// 2. `dfir-replay ablate <span_id> --drop-chunk mem_9921a --trials 20 --store <dir>`
	var ablateOut, ablateErr bytes.Buffer
	code = app.Run(ctx, []string{
		"ablate", sim.PivotSpanID, "--drop-chunk", "mem_9921a", "--trials", "20", "--store", storeDir,
	}, &ablateOut, &ablateErr)
	if code != 0 {
		t.Fatalf("cli ablate exited %d: %s", code, ablateErr.String())
	}
	if !strings.Contains(ablateOut.String(), "CAUSAL_POISONING_CONFIRMED") {
		t.Fatalf("cli ablate output missing CAUSAL_POISONING_CONFIRMED:\n%s", ablateOut.String())
	}

	// 3. `dfir-replay export-report <trace_id> --trials 25 --out <file> --store <dir>`
	reportPath := filepath.Join(t.TempDir(), "incident_report.md")
	var repOut, repErr bytes.Buffer
	code = app.Run(ctx, []string{
		"export-report", sim.Day14TraceID, "--trials", "25", "--out", reportPath, "--store", storeDir,
	}, &repOut, &repErr)
	if code != 0 {
		t.Fatalf("cli export-report exited %d: %s", code, repErr.String())
	}
	mdBytes, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("read exported report: %v", err)
	}
	md := string(mdBytes)
	for _, token := range []string{"```mermaid", "CAUSAL_POISONING_CONFIRMED", "zendesk://ticket/88412", sim.Day1TraceID} {
		if !strings.Contains(md, token) {
			t.Fatalf("exported Markdown report missing %q", token)
		}
	}

	// 4. `dfir-replay verify --store <dir>`
	var verOut, verErr bytes.Buffer
	code = app.Run(ctx, []string{"verify", "--store", storeDir}, &verOut, &verErr)
	if code != 0 {
		t.Fatalf("cli verify exited %d: %s", code, verErr.String())
	}
	if !strings.Contains(verOut.String(), "Hash Chain") {
		t.Fatalf("unexpected verify output:\n%s", verOut.String())
	}
}
