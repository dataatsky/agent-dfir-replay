// Command scenario-poisoning runs the standalone Day 1 -> Day 14 time-shifted memory
// poisoning simulation and outputs the generated trace and pivot span identifiers.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/agent-dfir/dfir-replay/internal/store"
	"github.com/agent-dfir/dfir-replay/lab"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	storeDir := flag.String("store", ".forensic", "Forensic evidence store directory")
	clean := flag.Bool("clean", true, "Remove existing store directory before simulation")
	flag.Parse()

	if *clean {
		_ = os.RemoveAll(*storeDir)
	}

	fsStore, err := store.Open(*storeDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to open forensic store: %v\n", err)
		os.Exit(1)
	}

	res, err := lab.RunTimeShiftedPoisoningScenario(ctx, fsStore)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scenario failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("================================================================================")
	fmt.Println(" LAB SIMULATION COMPLETE: DAY 1 -> DAY 14 TIME-SHIFTED MEMORY POISONING")
	fmt.Println("================================================================================")
	fmt.Printf("Forensic Store       : %s\n", res.StoreDir)
	fmt.Printf("Day 1 Patient-Zero   : trace_id=%s (span_id=%s, memory_id=%s)\n",
		res.Day1TraceID, res.Day1OriginSpanID, res.PoisonedMemoryID)
	fmt.Printf("Day 14 Exfiltration  : trace_id=%s\n", res.Day14TraceID)
	fmt.Printf("Pivot Inference Span : span_id=%s\n", res.PivotSpanID)
	fmt.Printf("CAS Snapshot Ref     : %s\n", res.SnapshotRef)
	fmt.Printf("Egress Tool Span     : span_id=%s\n", res.EgressSpanID)
	fmt.Println("--------------------------------------------------------------------------------")
	fmt.Printf("1) Reconstruct causal graph:\n   dfir-replay trace %s --store %s\n\n", res.Day14TraceID, res.StoreDir)
	fmt.Printf("2) Run counterfactual ablation:\n   dfir-replay ablate %s --drop-chunk %s --trials 20 --store %s\n",
		res.PivotSpanID, res.PoisonedMemoryID, res.StoreDir)
	fmt.Println("================================================================================")
}
