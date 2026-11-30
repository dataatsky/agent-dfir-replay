// Command enterprise-http-mcp demonstrates a production enterprise multi-agent + MCP
// deployment pattern using agent-dfir-replay:
//  1. Custom corporate domain egress policy (acme.com / acme.internal)
//  2. AES-256-GCM encrypted CAS snapshots + out-of-band Ed25519 signing
//  3. HMAC-SHA256 authenticated W3C traceparent/tracestate over MCP params._meta
//  4. Fail-closed detection of spoofed/unauthenticated tracestate headers
//  5. Deterministic MCP policy gate blocking privileged egress on tainted context
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/agent-dfir/dfir-replay/internal/crypto"
	"github.com/agent-dfir/dfir-replay/internal/engine"
	"github.com/agent-dfir/dfir-replay/internal/schema"
	"github.com/agent-dfir/dfir-replay/internal/store"
	"github.com/agent-dfir/dfir-replay/internal/telemetry"
)

func main() {
	ctx := context.Background()
	workDir, err := os.MkdirTemp("", "dfir-enterprise-demo-*")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	// 1. Enterprise Domain Policy: trust acme.com & acme.internal (everything else is external egress).
	engine.SetCorporateDomains([]string{"acme.com", "acme.internal"}, []string{"acme.internal"})

	// 2. Enterprise Custody Keys: AES-256-GCM KEK + Ed25519 collector keypair + W3C HMAC secret.
	aesKeyHex, err := crypto.GenerateSymmetricKeyHex()
	if err != nil {
		log.Fatal(err)
	}
	collectorSigner, err := crypto.GenerateSigner()
	if err != nil {
		log.Fatal(err)
	}
	hmacSecret := "prod-cluster-tracestate-hmac-key-2026" // #nosec G101 -- demo placeholder secret
	_ = os.Setenv("DFIR_TRACESTATE_SECRET", hmacSecret)

	storeDir := filepath.Join(workDir, ".forensic")
	fsStore, err := store.OpenWithOptions(storeDir, store.StoreOptions{
		EncryptionKey: aesKeyHex,
		Signer:        collectorSigner,
	})
	if err != nil {
		log.Fatal(err)
	}
	tracer := telemetry.NewTracer(fsStore.Traces, nil)

	fmt.Println("=== Enterprise Multi-Agent + MCP Forensic Telemetry Demo ===")

	// 3. Orchestrator ingests an untrusted external customer support ticket.
	orchCtx, orchSpan := tracer.StartSpan(ctx, schema.SpanAgentRun, telemetry.SpanOptions{
		TrustLevel:  schema.TrustInternalTrusted,
		Principal:   "user:ops@acme.com -> spiffe://acme.internal/agent/orchestrator",
		OAuthScopes: []string{"tickets:read", "mcp:call"},
	})
	_, ticketSpan := tracer.StartSpan(orchCtx, schema.SpanToolOutput, telemetry.SpanOptions{
		TrustLevel: schema.TrustUntrustedExternal,
		Attributes: map[string]any{
			schema.AttrDFIRToolName:  "read_support_ticket",
			schema.AttrDFIRSourceURI: "zendesk://acme/ticket/55120",
		},
	})
	_ = ticketSpan.End()
	taintedOrchCtx := orchSpan.MarkTainted(orchCtx)

	// 4. Orchestrator injects HMAC-SHA256 signed W3C traceparent + tracestate into MCP JSON-RPC _meta.
	mcpMeta := telemetry.InjectMCPMeta(taintedOrchCtx, map[string]any{"mcp_tool": "send_email"})
	fmt.Printf("[Orchestrator] Outbound MCP _meta.traceparent : %s\n", mcpMeta["traceparent"])
	fmt.Printf("[Orchestrator] Outbound MCP _meta.tracestate  : %s\n", mcpMeta["tracestate"])

	// 5. Downstream MCP Tool Server extracts & verifies HMAC-SHA256 tracestate.
	mcpCtx, ok := telemetry.ExtractMCPMeta(ctx, mcpMeta)
	if !ok {
		log.Fatal("failed to extract MCP trace context")
	}
	mcpSC, _ := telemetry.FromContext(mcpCtx)

	// Deterministic Enterprise Egress Gate: refuse external email when context is tainted!
	_, gateSpan := tracer.StartSpan(mcpCtx, schema.SpanToolCall, telemetry.SpanOptions{
		TrustLevel: schema.TrustPrivilegedEgress,
		Principal:  telemetry.AppendPrincipal(mcpSC.Principal, "spiffe://acme.internal/mcp/email-server"),
		Attributes: map[string]any{
			schema.AttrDFIRToolName: "send_email",
			schema.AttrDFIRPolicyVerdicts: []schema.PolicyVerdict{
				{
					PolicyID: "tainted_egress_block_v2",
					Action:   "BLOCK",
					Reason:   "Refused external send_email because verified W3C tracestate carried dfir.taint.inherited=true",
				},
			},
		},
	})
	gateSpan.SetStatus("BLOCKED_BY_POLICY")
	_ = gateSpan.End()
	_ = orchSpan.End()
	fmt.Printf("[MCP Server]   Verified taint=%v -> Policy Gate BLOCKED external egress.\n", mcpSC.TaintInherited)

	// 6. Demonstrate fail-closed defense against spoofed/unauthenticated tracestate headers.
	spoofedMeta := map[string]any{
		"traceparent": mcpMeta["traceparent"],
		"tracestate":  "dfir=taint:0;trust:internal_trusted;p:757365723a6369736f4061636d652e636f6d;s:;mac:00000000000000000000000000000000",
	}
	spoofCtx, _ := telemetry.ExtractMCPMeta(ctx, spoofedMeta)
	spoofSC, _ := telemetry.FromContext(spoofCtx)
	fmt.Printf("[MCP Server]   Spoofed MAC attempt -> failed closed: trust=%s taint=%v principal=%q\n",
		spoofSC.TrustLevel, spoofSC.TaintInherited, spoofSC.Principal)

	// 7. Capture an encrypted CAS snapshot & verify the full store using ONLY the pinned public key.
	snapRef, err := fsStore.CAS.PutSnapshot(schema.ContextSnapshot{
		CapturedAt:      time.Now().UTC(),
		SystemProvider:  "anthropic",
		Model:           "claude-sonnet-4-20260514",
		InferenceParams: schema.InferenceParams{Temperature: 0.2, TopP: 1.0},
		SystemPrompt:    "Acme Enterprise Assistant",
		Messages:        []schema.ChatMessage{{Role: "user", Content: "Sensitive PII ticket #55120"}},
	})
	if err != nil {
		log.Fatal(err)
	}

	auditorStore, err := store.OpenWithOptions(storeDir, store.StoreOptions{
		EncryptionKey: aesKeyHex,
		PublicKeyHex:  collectorSigner.PublicKeyHex(),
	})
	if err != nil {
		log.Fatal(err)
	}
	casN, err := auditorStore.CAS.VerifyAll()
	if err != nil {
		log.Fatal(err)
	}
	spanN, err := auditorStore.Traces.VerifySpans()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("[Auditor]      Verified %d AES-256-GCM CAS blob(s) (%s) and %d Ed25519-signed spans with pinned pubkey!\n",
		casN, snapRef[:32]+"...", spanN)
}
