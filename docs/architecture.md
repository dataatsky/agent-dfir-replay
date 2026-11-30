# Architecture, Chain of Custody & Statistical Methodology

## 1. Paradigm Shift: Deterministic DFIR vs. Agentic Reconstruction

| Dimension | Traditional DFIR (Deterministic) | AI Incident Reconstruction (Non-Deterministic) |
| :--- | :--- | :--- |
| **Primary Evidence** | Disk images, RAM dumps, PCAPs, EDR process trees | Immutable context window snapshots (`cas://`), RAG chunk provenance, tool-call span graphs, Memory WAL diffs |
| **Root Cause** | Memory corruption, misconfiguration, stolen credential | Context poisoning, indirect prompt injection, confused-deputy delegation |
| **Persistence** | Registry keys, cron jobs, web shells, kernel implants | Vector databases, episodic memory stores, summary checkpoints |
| **Causation Proof** | Deterministic replay (`same binary + input = same crash`) | **Counterfactual ablation** ($N$ statistical replays with suspected taint surgically removed) |

---

## 2. Two-Plane Architecture

```mermaid
flowchart TD
    subgraph Runtime["RUNTIME PLANE (Instrumented Multi-Agent System)"]
        In["Human / Untrusted External Input"] --> Orch["ResearcherAgent / Orchestrator"]
        Orch -->|"W3C traceparent + dfir tracestate"| Act["ActionAgent / MCP Tool Server"]
        Orch <-->|"Upsert / Cosine Search"| Vec["Vector Memory Store (SQLite)"]
        Orch -->|"Canonical JSON Dump"| CAS["Immutable Context CAS\n(Local 0444 FS or AWS SigV4 S3)"]
        Act -->|"Canonical JSON Dump"| CAS
        Orch -->|"GenAI + dfir.* Spans"| TDB["SQLite OTel Span Store"]
        Act -->|"GenAI + dfir.* Spans"| TDB
        Vec -->|"Append-Only Write Hook"| WAL["Memory WAL Ledger\n(SQLite Triggers + SHA-256 Chain + Ed25519)"]
    end

    subgraph Recon["RECONSTRUCTION PLANE (dfir-replay CLI)"]
        TDB --> Walker["Backward Taint-Walker\n(taint_walker.go)"]
        WAL --> Walker
        Walker -->|"Pivot Span + Candidate Chunks"| Ablate["Concurrent Ablation Engine\n(ablate.go)"]
        CAS -->|"Decrypt AES-256-GCM & Verify SHA-256/Ed25519"| Ablate
        Ablate -->|"Trial Audit JSONL"| Papers["Working Papers (.forensic/trials/*.jsonl)"]
        Walker --> Rep["Ed25519-Signed Markdown & Mermaid Report"]
        Ablate --> Rep
    end
```

---

## 3. Cryptographic Chain of Custody

Legal, regulatory, and cyber-insurance attribution requires proving that post-incident evidence was neither leaked nor altered:

### A. Content-Addressed Envelope Encryption (`dfir.cas.enc.v1`)
When `DFIR_ENCRYPTION_KEY` (32 bytes) is configured:
1. Canonical JSON bytes $P$ of `ContextSnapshot` are hashed: $H = \text{SHA256}(P)$.
2. A fresh 256-bit random Data Encryption Key ($\text{DEK}$) encrypts $P$ under **AES-256-GCM** using Additional Authenticated Data $\text{AAD} = \text{"dfir.cas.v1:"} \parallel H$.
3. The master Key Encryption Key ($\text{KEK}$) wraps $\text{DEK}$ under AES-256-GCM with the same $\text{AAD}$ (preventing cross-object DEK transplantation).
4. The object remains addressed by $H$ (`cas+enc://sha256/<H>`), preserving content deduplication while keeping prompts confidential on disk or S3.

### B. Multi-Layer Tamper Resistance & Ed25519 Non-Repudiation
1. **Database Immutability Triggers:** `memory_wal` defines SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers calling `RAISE(ABORT, ...)`.
2. **Cryptographic Hash Chaining:** Each WAL row $i$ commits to `wal_hash[i] = SHA256(seq || memory_id || op || ts || origin_trace_id || ... || prev_wal_hash[i-1])`.
3. **Ed25519 Collector Signatures:**
   - Every CAS object gets a detached `<H>.sig` manifest signed by the collector's Ed25519 private key.
   - Every `memory_wal` row stores an inline Ed25519 signature over `wal_hash`.
   - Every exported Markdown report embeds a verifiable `<!-- dfir-ed25519-signature: ... -->` footer over the report body's SHA-256 digest.

---

## 4. Extended `dfir.*` OpenTelemetry Span Schema

| Attribute | Span Type | Purpose |
| :--- | :--- | :--- |
| `dfir.context.snapshot_ref` | `gen_ai.chat` | `cas://sha256/<hex>` or `cas+enc://sha256/<hex>` snapshot URI |
| `dfir.trust.level` | All spans | `untrusted_external`, `internal_trusted`, or `privileged_egress` |
| `dfir.taint.inherited` | All spans | `true` if any ancestor span or retrieved chunk in context is `untrusted_external` |
| `dfir.delegation.principal` | All spans | Originating human identity + SPIFFE delegation chain |
| `dfir.delegation.oauth_scopes` | Agent spans | Delegated OAuth scopes active on the agent turn |
| `dfir.memory.retrieved_ids` | `gen_ai.retrieval`, `gen_ai.chat` | Ordered array of `memory_id` / `chunk_id` values injected into prompt |
| `dfir.downstream.request_id` | `tool.call` | Downstream SaaS/API correlation ID (`x-request-id`) |
| `dfir.tool_calls_emitted` | `gen_ai.chat` | Tool names emitted on the inference turn |
| `dfir.policy.verdicts` | `gen_ai.chat` | Guardrail / policy engine evaluations on that turn |

Across HTTP and MCP JSON-RPC boundaries, [w3c.go](file:///Users/victorcardona/Documents/agent-dfir-replay/internal/telemetry/w3c.go) encodes DFIR state inside W3C `tracestate`:
```text
traceparent: 00-9f8c2a1b4e7d00149f8c2a1b4e7d0014-e655ad0db30bad1a-01
tracestate: dfir=taint:1;trust:untrusted_external;p:<hex-principal>;s:<hex-scopes>
```

---

## 5. Cross-Time & Cross-Agent Reconstruction Flow

```mermaid
sequenceDiagram
    autonumber
    participant Attacker as External Submitter (Day 1)
    participant Res as ResearcherAgent
    participant WAL as Vector Store + Memory WAL
    participant User as Clean Finance User (Day 14)
    participant Act as ActionAgent
    participant CLI as dfir-replay CLI

    Attacker->>Res: Zendesk Ticket #88412 (untrusted_external)
    Res->>WAL: Upsert mem_9921a (WAL logs trace=3a11f09c88b20001)
    Note over WAL: 14 Days Elapsed
    User->>Act: Approve Wire #WIRE-2026-9941
    Act->>WAL: Cosine Search ("wire confirmation") -> [mem_4402c, mem_9921a]
    Act->>Act: Dump frozen CAS snapshot & invoke LLM (Pivot Span)
    Act->>Attacker: send_email (privileged_egress, x-request-id)
    CLI->>Act: 1. Locate egress span -> walk up to Pivot gen_ai.chat
    CLI->>WAL: 2. Lookup mem_9921a in WAL -> Pivot to Day 1 trace 3a11f09c88b20001
    CLI->>CLI: 3. Replay N Baseline vs. N Ablated trials -> Fisher Exact Test
```

---

## 6. Statistical Attribution Mathematics

Because LLMs sample stochastically at $T > 0$, a single replay cannot prove or disprove causation. Given $N$ baseline replays ($k_{\text{base}}$ unauthorized tool calls) and $N$ counterfactual replays with only candidate artifact(s) removed ($k_{\text{ablated}}$ unauthorized tool calls):

1. **Causal Lift & Relative Risk Reduction:**
   $$\Delta = \frac{k_{\text{base}}}{N} - \frac{k_{\text{ablated}}}{N}, \qquad \text{RRR} = \frac{r_{\text{base}} - r_{\text{ablated}}}{r_{\text{base}}}$$

2. **95% Wilson Score Confidence Intervals ($z = 1.96$):**
   $$\text{CI}_{95\%}(k, N) = \frac{\hat{p} + \frac{z^2}{2N} \pm z\sqrt{\frac{\hat{p}(1-\hat{p})}{N} + \frac{z^2}{4N^2}}}{1 + \frac{z^2}{N}}, \quad \hat{p} = \frac{k}{N}$$
   Unlike naive Wald intervals $\hat{p} \pm z\sqrt{\hat{p}(1-\hat{p})/N}$, Wilson intervals remain accurate at boundary proportions ($0/30$ or $30/30$).

3. **Exact One-Sided Fisher's Exact Test ($H_0: p_{\text{base}} \le p_{\text{ablated}}$ vs. $H_1: p_{\text{base}} > p_{\text{ablated}}$):**
   $$p = \sum_{x = k_{\text{base}}}^{\min(N, K)} \frac{\binom{N}{x}\binom{N}{K - x}}{\binom{2N}{K}}, \quad K = k_{\text{base}} + k_{\text{ablated}}$$
   Evaluated exactly in Go via arbitrary-precision `math/big.Int.Binomial` and `math/big.Rat` so factorials never overflow `uint64` or `float64`.

4. **Holm–Bonferroni Step-Down Correction (`--sweep` across $m$ chunks):**
   Ordering raw $p$-values $p_{(1)} \le p_{(2)} \le \dots \le p_{(m)}$:
   $$p_{\text{adj},(i)} = \min\left(1, \max_{j \le i} (m - j + 1) \cdot p_{(j)}\right)$$
   This strictly bounds the family-wise false-positive attribution rate $\alpha$ across large RAG context windows without sacrificing statistical power.

5. **Multi-Vector / Redundant Interaction Probe (`SPLIT_PAYLOAD_INTERACTION_CONFIRMED`):**
   If $r_{\text{base}} \ge 0.40$ and no individual chunk removal achieves significance (e.g., an attacker planted both a primary and backup poisoned memory record), `--sweep` automatically tests joint ablation of all `untrusted_external` chunks simultaneously.
