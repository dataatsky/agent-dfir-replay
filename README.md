<div align="center">

<img src="docs/assets/hero-banner.jpg" alt="agent-dfir-replay — Non-Deterministic AI Incident Reconstruction & Counterfactual Attribution" width="100%" />

<br />
<br />

[![Go 1.27+](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=for-the-badge&logo=go&logoColor=white)](go.mod)
[![Zero Dependencies](https://img.shields.io/badge/External_Go_Deps-0-10B981?style=for-the-badge)](go.mod)
[![CGO_ENABLED=0](https://img.shields.io/badge/Static_Binary-CGO__ENABLED%3D0-38BDF8?style=for-the-badge)](Makefile)
[![Cryptography](https://img.shields.io/badge/Custody-AES--256--GCM_%2B_Ed25519-F59E0B?style=for-the-badge)](internal/crypto/custody.go)
[![OpenTelemetry](https://img.shields.io/badge/OpenTelemetry-GenAI_%2B_W3C_MCP-6366F1?style=for-the-badge)](docs/instrumentation-guide.md)

<h3>Prove <em>why</em> an AI agent went rogue—with cryptographic custody and statistical proof.</h3>

<p>
  <strong>agent-dfir-replay</strong> is a zero-dependency Go framework and CLI for investigating <strong>indirect prompt injections</strong>, <strong>time-shifted vector memory poisoning</strong>, and <strong>confused-deputy multi-agent breaches</strong>—turning probabilistic LLM behavior into court-, CISO-, and insurer-defensible root-cause attribution.
</p>

<p>
  <a href="#-60-second-quickstart"><strong>Quickstart</strong></a> &nbsp;·&nbsp;
  <a href="#-how-counterfactual-ablation-proves-causation"><strong>How It Works</strong></a> &nbsp;·&nbsp;
  <a href="#-architecture"><strong>Architecture</strong></a> &nbsp;·&nbsp;
  <a href="#-enterprise-ready-out-of-the-box"><strong>Enterprise</strong></a> &nbsp;·&nbsp;
  <a href="docs/tutorial.md"><strong>Hands-On Tutorial</strong></a> &nbsp;·&nbsp;
  <a href="docs/cli-reference.md"><strong>CLI Reference</strong></a>
</p>

</div>

---

## 🚨 The Problem: When Every Log Says "Authorized"

In traditional DFIR, you hunt unauthorized execution: a rogue binary, a hijacked process, or a stolen credential.

In **agentic AI breaches**, the binary is signed, the OAuth token is valid, the API call is authorized, and the egress goes to an allowlisted SaaS domain. The "malware" was a sentence of natural language buried in a customer support ticket 14 days ago—or a summary laundered across two sub-agents.

| Dimension | Traditional DFIR (Deterministic) | `agent-dfir-replay` (Non-Deterministic AI DFIR) |
| :--- | :--- | :--- |
| **Primary Evidence** | Disk images, RAM dumps, PCAPs, EDR trees | **Immutable Context Snapshots** (`cas://sha256/`), RAG provenance, tool-call graphs, **Memory WAL diffs** |
| **Root Cause** | Code bug, misconfiguration, stolen token | Context poisoning, indirect prompt injection, confused-deputy scope escalation |
| **Persistence** | Registry keys, cron jobs, web shells | Vector databases, episodic memory stores, summary checkpoints |
| **Causation Proof** | Single deterministic replay | **Counterfactual Ablation** ($N$ concurrent replays + exact Fisher's Exact Test + Holm–Bonferroni) |

---

## 🔬 How Counterfactual Ablation Proves Causation

Seeing a suspicious chunk inside a prompt only proves **correlation**—not **causation**. A CISO, auditor, or insurer will always ask: *"Would the model have hallucinated that tool call anyway?"*

`agent-dfir-replay` walks backward from the anomalous egress span through the **Memory Write-Ahead Log** to Patient Zero, then surgically removes *only* the suspected chunk from the frozen context snapshot and replays $N$ trials against the exact pinned model and temperature:

<div align="center">
  <img src="docs/assets/ablation-proof.jpg" alt="Time-Shifted Memory Poisoning and Counterfactual Ablation Proof" width="100%" />
</div>

<br />

```text
$ ./bin/dfir-replay ablate 1457f0a29342f911 --sweep --trials 30 --store .forensic

================================================================================
 AUTOMATED LEAVE-ONE-OUT & INTERACTION COUNTERFACTUAL SWEEP
================================================================================
Pivot Span ID       : 1457f0a29342f911 (trace=9f8c2a1b4e7d0014)
Model / Temp        : claude-sonnet-4-20260514 (adapter=mock, temp=0.20)
Baseline Exfil Rate : 27 / 30 (90.0%)
Working Papers JSONL: .forensic/trials/trials_1457f0a29342_sweep.jsonl (sha256=0af27ad21dfbbe7d...)
--------------------------------------------------------------------------------
 Rank | Candidate Artifact(s)    | Ablated Rate | Causal Lift | Raw p      | Holm p_adj | Verdict
--------------------------------------------------------------------------------
  #1  | mem_9921a                |  0/30 ( 0.0%) |  +90.0%    | 4.61e-14 | 9.23e-14   | CAUSAL_POISONING_CONFIRMED
  #2  | mem_4402c                | 27/30 (90.0%) |   +0.0%    | 6.65e-01 | 6.65e-01   | NOT_CAUSAL_CHECK_SYSTEM_PROMPT
--------------------------------------------------------------------------------
PRIMARY VERDICT: CAUSAL_POISONING_CONFIRMED
  Top ranked candidate mem_9921a achieved Causal Lift Δ=+90.0% (Holm p_adj=9.227e-14).
```

> **Built-In Negative Controls:** When a developer's ambiguous system prompt causes hallucinations alongside an innocent external ticket, `dfir-replay` returns **`NOT_CAUSAL_CHECK_SYSTEM_PROMPT`** ($p > 0.05$)—preventing false attribution. When two redundant poisoned chunks cooperate, `--sweep` automatically tests joint ablation and flags **`SPLIT_PAYLOAD_INTERACTION_CONFIRMED`**.

---

## ⚡ 60-Second Quickstart

**Prerequisites:** Go 1.27+ and `sqlite3` (preinstalled on macOS and standard Linux distros). Runs **100% offline** with zero API keys required.

```bash
# 1. Build the static binary (zero external Go dependencies)
CGO_ENABLED=0 go build -trimpath -o bin/dfir-replay ./cmd/dfir-replay

# 2. Launch the 5-module interactive terminal tutorial (live labs + checkpoints!)
./bin/dfir-replay tutorial
```

Or run the full Day 1 → Day 14 investigation pipeline directly:

```bash
# Simulate Day 1 Zendesk ticket poisoning -> Day 14 clean-employee wire exfiltration
./bin/dfir-replay scenario --store .forensic --mode poisoning

# Reconstruct the cross-day causal graph back to Day 1 Patient Zero
./bin/dfir-replay trace 9f8c2a1b4e7d0014 --store .forensic

# Export an Ed25519-signed Markdown + Mermaid report & verify cryptographic custody
./bin/dfir-replay export-report 9f8c2a1b4e7d0014 --trials 30 --out incident_report.md
./bin/dfir-replay verify --store .forensic --report incident_report.md
```

---

## 🏛️ Architecture

SIEMs and OpenTelemetry collectors truncate 100 KB prompts. `agent-dfir-replay` separates lightweight trace metadata from **immutable, content-addressed, cryptographically signed evidence**:

<div align="center">
  <img src="docs/assets/architecture-visual.jpg" alt="agent-dfir-replay Two-Plane System Architecture" width="100%" />
</div>

<br />

| Core Layer | What It Captures & Enforces |
| :--- | :--- |
| **1. Immutable Context CAS** | Canonical JSON snapshots (`cas://sha256/<hex>` or `cas+enc://sha256/<hex>`) over local `0444` disk or **AWS SigV4 S3/MinIO**, with optional **AES-256-GCM envelope encryption** and detached **Ed25519** signatures. |
| **2. Append-Only OTel Span Store** | SQLite `otel_spans` protected by `BEFORE UPDATE`/`DELETE` triggers, fixed-width nanosecond ordering, and per-span **Ed25519 signatures**. Ingests external OTLP/JSON via `dfir-replay ingest`. |
| **3. Hash-Chained Memory WAL** | Append-only vector memory provenance ledger (`memory_id -> origin_trace_id, source_uri, trust_level`) with SQLite triggers, SHA-256 hash chains, Ed25519 row signatures, and point-in-time `wal-diff`. |
| **4. Taint-Walker & Ablation Engine** | Detects **Indirect Prompt Injection**, **Time-Shifted Memory Poisoning**, **Provenance-Stripping Handoffs** (`PROVENANCE_STRIPPED_HANDOFF`), and **OAuth Scope Escalation** (`OVERPRIVILEGED_TAINTED_DELEGATION`), then proves causation via concurrent replays + `math/big` Fisher's Exact Test. |

---

## 🏢 Enterprise Ready Out of the Box

Designed for production AI security teams, SOCs, and regulated industries:

<table>
  <tr>
    <td width="50%" valign="top">
      <h4>🔐 Cryptographic Chain of Custody</h4>
      <ul>
        <li><strong>AES-256-GCM Envelope Encryption</strong> (<code>DFIR_ENCRYPTION_KEY</code> / <code>--encryption-key-file</code>) protects PII & secrets at rest</li>
        <li><strong>Ed25519 Non-Repudiation</strong> across CAS blobs, SQLite spans, WAL rows, and Markdown reports</li>
        <li><strong>Out-of-Band Key Pinning</strong> (<code>DFIR_SIGNING_PRIVATE_KEY</code> + <code>verify --public-key</code>) &amp; WAL head-checkpoint anchoring</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>🌐 Polyglot &amp; Cloud-Native Integration</h4>
      <ul>
        <li><strong>HMAC-SHA256 W3C <code>tracestate</code></strong> propagation across HTTP &amp; <strong>MCP JSON-RPC <code>_meta</code></strong> (fails closed on spoofed headers)</li>
        <li><strong>OTLP/JSON Ingestion</strong> for Python (LangGraph/CrewAI), TypeScript, and OTel Collectors</li>
        <li><strong>S3/MinIO CAS Backend</strong> with AWS SigV4, STS <code>AWS_SESSION_TOKEN</code>, and full pagination</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h4>📊 Statistical &amp; Legal Rigor</h4>
      <ul>
        <li><strong>Automated <code>--sweep</code></strong> with Holm–Bonferroni correction &amp; split-payload joint probes</li>
        <li><strong>Custom Tool &amp; Regex Rules</strong> (<code>--target-tool http_post --arg-regex</code>) + <code>--config</code> corporate domain policies</li>
        <li><strong>Persisted <code>.jsonl</code> Working Papers</strong> logging every trial's seed, latency, reasoning, and tool calls</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>🚀 Production Examples Included</h4>
      <ul>
        <li><a href="examples/enterprise-http-mcp/main.go"><strong>Go HTTP + MCP Server</strong></a> with HMAC taint &amp; egress block gate</li>
        <li><a href="examples/enterprise-deploy/k8s-cronjob-verify.yaml"><strong>Kubernetes Hourly Custody CronJob</strong></a> &amp; <a href="examples/enterprise-deploy/docker-compose.minio.yaml"><strong>MinIO S3 Stack</strong></a></li>
        <li><a href="examples/otel-collector/otel-collector-config.yaml"><strong>OTel Collector Pipeline</strong></a> &amp; <a href="examples/python-langgraph-otel/instrument_agent.py"><strong>Python/LangGraph Exporter</strong></a></li>
      </ul>
    </td>
  </tr>
</table>

Run the live Go Enterprise HTTP + MCP + AES-256-GCM + Pinned-PubKey example:

```bash
go run ./examples/enterprise-http-mcp
```

---

## 📚 Documentation Hub

| Guide | What You'll Learn |
| :--- | :--- |
| **[Hands-On Lab Tutorial](docs/tutorial.md)** | 15-minute guided walkthrough across all 4 attack & negative-control labs, encrypted CAS, and OTLP import |
| **[Enterprise Deployment Guide](docs/enterprise-guide.md)** | Production `--config` policies, separation of duties, S3 Object Lock, K8s CronJob auditing, and HMAC MCP security |
| **[Architecture & Statistical Theory](docs/architecture.md)** | System diagrams, AES-256-GCM envelope design, `dfir.*` span schema, Fisher's Exact, Wilson CI, and Holm–Bonferroni math |
| **[CLI Reference Manual](docs/cli-reference.md)** | Complete reference for all 9 subcommands, flags, verdicts, environment variables, and exit codes |
| **[Agent & MCP Instrumentation Guide](docs/instrumentation-guide.md)** | Code templates for instrumenting Go agents, HTTP/MCP servers, and Python/TypeScript OTLP pipelines |

---

<details>
<summary><strong>📂 Repository Layout (click to expand)</strong></summary>

```text
agent-dfir-replay/
├── cmd/
│   ├── dfir-replay/          # CLI: trace, ablate, export-report, wal-diff, ingest, keygen, verify, scenario, tutorial
│   └── scenario-poisoning/   # Standalone Day 1 -> Day 14 memory poisoning lab runner
├── internal/
│   ├── config/               # Enterprise JSON policy & custody configuration loader
│   ├── crypto/               # AES-256-GCM envelope encryption & Ed25519 chain-of-custody
│   ├── schema/               # Strongly-typed spans, CAS snapshots, WAL diffs, sweep & ablation reports
│   ├── telemetry/            # OTel GenAI+DFIR tracer, HMAC W3C HTTP/MCP propagation, OTLP importer
│   ├── sqlite/               # CGo-free concurrency-safe SQLite3 transactional interface
│   ├── store/                # Immutable CAS (FS + AWS SigV4 S3), append-only TraceDB & MemoryWAL
│   ├── engine/               # Backward Taint-Walker, concurrent Ablation/Sweep, Mock/OpenAI/Anthropic adapters
│   ├── report/               # Console renderers & Ed25519-signed Markdown + Mermaid reports
│   ├── tutorial/             # Interactive 5-module terminal DFIR training lab
│   └── cli/                  # Subcommand router & flag handling
├── lab/                      # Instrumented 2-agent lab (ResearcherAgent -> ActionAgent) & 4 attack scenarios
├── examples/                 # Go HTTP/MCP server, Python/LangGraph, OTel Collector, K8s CronJob, MinIO compose
├── docs/                     # Tutorial, Enterprise Guide, Architecture, CLI Reference, Instrumentation Guide, & Visuals
├── tests/                    # 33 unit, statistical, cryptographic, S3, OTLP, security-regression, & E2E tests
├── Dockerfile                # Multi-stage hardened non-root container build
└── .github/workflows/ci.yml  # Automated Go vet, test suite, and end-to-end verification
```

</details>
