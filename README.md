<div align="center">

<img src="docs/assets/hero-banner.jpg" alt="agent-dfir-replay — Non-Deterministic AI Incident Reconstruction & Counterfactual Attribution" width="100%" />

<br />
<br />

[![Go 1.27+](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=for-the-badge&logo=go&logoColor=white)](go.mod)
[![Zero Dependencies](https://img.shields.io/badge/External_Go_Deps-0-10B981?style=for-the-badge)](go.mod)
[![CGO_ENABLED=0](https://img.shields.io/badge/Static_Binary-CGO__ENABLED%3D0-38BDF8?style=for-the-badge)](Makefile)
[![Cryptography](https://img.shields.io/badge/Custody-AES--256--GCM_%2B_Ed25519-F59E0B?style=for-the-badge)](internal/crypto/custody.go)
[![OpenTelemetry](https://img.shields.io/badge/OpenTelemetry-GenAI_%2B_W3C_MCP-6366F1?style=for-the-badge)](docs/instrumentation-guide.md)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-D97706?style=for-the-badge)](LICENSE)
[![Live Interactive Lab](https://img.shields.io/badge/Live_Demo-Interactive_HTML_Lab-22D3EE?style=for-the-badge)](https://dataatsky.github.io/agent-dfir-replay/)

<h3>Prove <em>why</em> an AI agent went rogue—with cryptographic custody and statistical proof.</h3>

<p>
  <strong>agent-dfir-replay</strong> is a zero-dependency Go framework and CLI for investigating <strong>indirect prompt injections</strong>, <strong>time-shifted vector memory poisoning</strong>, and <strong>confused-deputy multi-agent breaches</strong>—turning probabilistic LLM behavior into court-, CISO-, and insurer-defensible root-cause attribution.
</p>

<p>
  <a href="#-60-second-quickstart"><strong>Quickstart</strong></a> &nbsp;·&nbsp;
  <a href="#-how-counterfactual-ablation-proves-causation"><strong>How It Works</strong></a> &nbsp;·&nbsp;
  <a href="#-architecture"><strong>Architecture</strong></a> &nbsp;·&nbsp;
  <a href="#-enterprise-ready-out-of-the-box"><strong>Enterprise</strong></a> &nbsp;·&nbsp;
  <a href="#-threat-model--multi-tenant-isolation"><strong>Threat Model &amp; Isolation</strong></a> &nbsp;·&nbsp;
  <a href="docs/tutorial.md"><strong>Hands-On Tutorial</strong></a> &nbsp;·&nbsp;
  <a href="https://dataatsky.github.io/agent-dfir-replay/"><strong>Live Interactive Lab</strong></a> &nbsp;·&nbsp;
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

# Or open the zero-dependency visual browser lab directly:
open docs/interactive-tutorial.html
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
      <h4>🔐 Cryptographic Chain of Custody &amp; KMS</h4>
      <ul>
        <li><strong>AES-256-GCM + External KMS Custody</strong> — local KEK or hardware-backed <strong>HashiCorp Vault Transit</strong>, <strong>AWS KMS</strong>, and <strong>GCP Cloud KMS</strong></li>
        <li><strong>Ed25519 Non-Repudiation</strong> across CAS blobs, SQLite spans, WAL rows, and Markdown reports</li>
        <li><strong>Out-of-Band Key Pinning</strong> (<code>DFIR_SIGNING_PRIVATE_KEY</code> + <code>verify --public-key</code>) &amp; WAL head-checkpoint anchoring</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>🌐 Zero-Touch Capture &amp; Polyglot SDKs</h4>
      <ul>
        <li><strong>Live OTLP Collector (<code>dfir-replay serve</code>)</strong> — streams <code>/v1/traces</code>, <code>/v1/snapshots</code>, and <code>/v1/memory-wal</code> straight into signed storage</li>
        <li><strong>Transparent LLM &amp; MCP Proxy (<code>dfir-replay proxy</code>)</strong> — captures snapshots &amp; injects HMAC W3C headers with <strong>zero agent code changes</strong></li>
        <li><strong>Installable SDKs</strong> — zero-dep <a href="sdk/python"><code>agent-dfir</code> (Python / LangGraph / OpenAI Agents)</a> &amp; <a href="sdk/typescript"><code>@agent-dfir/otel</code> (TypeScript / Node)</a></li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h4>📊 Statistical Rigor, SIEM &amp; CI Security Gate</h4>
      <ul>
        <li><strong>7 Model Replay Adapters</strong> — <code>mock</code>, <code>openai</code>, <code>anthropic</code>, <code>gemini</code>, <code>azure</code>, <code>bedrock</code> (SigV4), and local <code>ollama</code></li>
        <li><strong>SIEM &amp; SOAR Export (<code>export-siem</code>)</strong> — native <strong>OCSF v1.3</strong>, <strong>CEF:0</strong>, and <strong>SARIF 2.1.0</strong> + direct Splunk/Datadog/Elastic webhook push</li>
        <li><strong>CI Regression Gate (<code>dfir-replay eval</code>)</strong> — block PRs when untrusted context increases unauthorized tool-call rates</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>🖥️ Visual Explorer &amp; Hardened Delivery</h4>
      <ul>
        <li><strong>Embedded Web Case Explorer (<code>dfir-replay ui</code>)</strong> — air-gapped single-binary dark-mode UI with interactive SVG taint DAG, live ablation &amp; prompt diff</li>
        <li><strong>Signed Releases &amp; Supply Chain</strong> — cross-compiled static binaries, SPDX SBOMs, Homebrew formula, and Cosign-signed multi-arch GHCR containers</li>
        <li><a href="examples/enterprise-http-mcp/main.go"><strong>Go HTTP + MCP Server</strong></a>, <a href="examples/enterprise-deploy/k8s-cronjob-verify.yaml"><strong>K8s CronJob</strong></a> &amp; <a href="examples/enterprise-deploy/docker-compose.minio.yaml"><strong>MinIO S3 Stack</strong></a></li>
      </ul>
    </td>
  </tr>
</table>

Run the live Go Enterprise HTTP + MCP + AES-256-GCM + Pinned-PubKey example:

```bash
go run ./examples/enterprise-http-mcp
```

---

## 🛡️ Threat Model & Multi-Tenant Isolation

### Threat Model

| Adversary / Threat | Attack Vector | Enforced Defense in `agent-dfir-replay` |
| :--- | :--- | :--- |
| **External Attacker** *(Indirect Injection & Sleeper Poisoning)* | Malicious text in tickets/docs/PDFs persists into vector memory (Day 1) and triggers privileged tools in a clean session (Day 14). | Backward Taint-Walk (`dfir.taint.inherited` + WAL time-pivot) and statistical Counterfactual Ablation (`Fisher p < 0.05`, Holm–Bonferroni `--sweep`, split-payload joint probes). |
| **Compromised Upstream Agent** *(Provenance Laundering)* | Strips `taint` flags, forges `tracestate` / MCP `_meta` headers, or escalates OAuth scopes across agent handoffs. | HMAC-SHA256 authenticated W3C `tracestate` that **fails closed** (`untrusted_external`, `tainted=true`), plus `PROVENANCE_STRIPPED_HANDOFF` and `OVERPRIVILEGED_TAINTED_DELEGATION` detectors. |
| **Post-Breach Tampering & Anti-Forensics** | Modifies/deletes spans or WAL rows, swaps CAS blobs, or injects `</chunk>` tags to break ablation parsing. | SQLite `BEFORE UPDATE`/`DELETE` immutability triggers, SHA-256 WAL hash chains, per-artifact **Ed25519** signatures, out-of-band `--public-key` pinning, S3 Object Lock (WORM), and escaped chunk delimiters (`&lt;/chunk`). |
| **Cross-Tenant Leakage & Replay Abuse** | Probing CAS hash existence across tenants (dedup oracle), transplanting wrapped DEKs, or triggering OOM/path traversal via replay APIs. | Per-tenant storage prefixes & KMS keys (**no cross-tenant dedup**), AAD-bound DEK wrapping (`dfir.cas.v1:<sha256>`), strict filename allowlisting + `filepath.Abs` containment, and bounded worker pools. |

> **Trust Boundary & Residual Risk:** If an attacker gains root on the live collector host, they could suppress *future* ingestion; past evidence remains tamper-evident via **external KMS custody** (Vault/AWS/GCP KMS), **S3 Object Lock (WORM)**, and **offline auditor verification** (`dfir-replay verify --public-key` on a separate node).

### Multi-Tenant Isolation (CAS Snapshots & Memory WALs)

In a multi-tenant SaaS or shared enterprise AI platform, **CAS snapshots and Memory WALs must never share a hash chain, encryption key, or deduplication namespace**:

```mermaid
flowchart LR
    subgraph Ingest["Tenant-Scoped Ingress (mTLS / OIDC -> tenant_id)"]
        A["Tenant A Agents"] -->|Bearer / mTLS| C1["Collector / Proxy (Tenant A)"]
        B["Tenant B Agents"] -->|Bearer / mTLS| C2["Collector / Proxy (Tenant B)"]
    end

    subgraph Crypto["Isolated Cryptographic Custody"]
        KA["KMS KEK-A + Ed25519 Key-A"]
        KB["KMS KEK-B + Ed25519 Key-B"]
    end

    subgraph Storage["Physically Partitioned Evidence Planes"]
        direction TB
        SA["S3: tenants/tenant-a/cas/ (WORM)\nLedger: tenants/tenant-a/forensic.db\nIndependent WAL SHA-256 Chain A"]
        SB["S3: tenants/tenant-b/cas/ (WORM)\nLedger: tenants/tenant-b/forensic.db\nIndependent WAL SHA-256 Chain B"]
    end

    C1 --> KA --> SA
    C2 --> KB --> SB
```

| Isolation Layer | How CAS Snapshots Are Isolated | How Memory WALs & Spans Are Isolated |
| :--- | :--- | :--- |
| **1. Storage Partitioning** | Dedicated S3 prefix (`DFIR_S3_PREFIX=tenants/<tid>/cas/`) or bucket enforced by IAM ABAC (`s3:prefix == tenants/${aws:PrincipalTag/tenant_id}/*`). **Zero cross-tenant deduplication** prevents convergent-hash probing. | Dedicated per-tenant ledger (`--store /var/lib/dfir/tenants/<tid>/forensic.db` or per-tenant DB schema) so `memory_wal` `seq_id` and SHA-256 hash chains never interleave across tenants. |
| **2. Cryptographic Custody** | Per-tenant KMS KEK (`DFIR_KMS_KEY_ID=dfir-kek-<tid>`) wraps a fresh ephemeral 256-bit DEK per snapshot with AAD / KMS `EncryptionContext` binding — preventing ciphertext or DEK transplantation. | Dedicated per-tenant **Ed25519** signing keypair & pinned verifier public key; compromising or rotating one tenant's key never affects another tenant's chain-of-custody. |
| **3. Offboarding & Retention** | Deleting/destroying `dfir-kek-<tid>` **crypto-shreds** all Tenant `<tid>` snapshots immediately (GDPR/CCPA compliance) even under immutable S3 Object Lock. | Dropping Tenant `<tid>`'s isolated WAL database cleanly purges tenant telemetry without invalidating any other tenant's SHA-256 hash chain. |
| **4. Replay & Investigator RBAC** | `dfir-replay ablate` and `dfir-replay ui` run with tenant-scoped read-only IAM + KMS `Decrypt` permissions, ensuring an investigator cannot dereference another tenant's `cas+enc://` URI. | `trace` and `wal-diff` resolve exclusively against the tenant's isolated store root and pinned public key. |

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
│   ├── dfir-replay/          # CLI: trace, ablate, eval, serve, proxy, ui, export-report, export-siem, verify, tutorial
│   └── scenario-poisoning/   # Standalone Day 1 -> Day 14 memory poisoning lab runner
├── internal/
│   ├── config/               # Enterprise JSON policy & custody configuration loader
│   ├── crypto/               # AES-256-GCM envelope encryption, Vault/AWS/GCP KMS custody & Ed25519 signing
│   ├── schema/               # Strongly-typed spans, CAS snapshots, WAL diffs, sweep & ablation reports
│   ├── telemetry/            # OTel GenAI+DFIR tracer, HMAC W3C HTTP/MCP propagation, OTLP importer
│   ├── server/               # Live OTLP/HTTP forensic collector (`serve`) & transparent LLM/MCP proxy (`proxy`)
│   ├── ui/                   # Embedded single-binary dark-mode Forensic Case Explorer Web UI (`ui`)
│   ├── sqlite/               # CGo-free concurrency-safe SQLite3 transactional interface
│   ├── store/                # Immutable CAS (FS + AWS SigV4 S3), append-only TraceDB & MemoryWAL
│   ├── engine/               # Taint-Walker, Ablation/Sweep, CI Eval Gate & 7 LLM adapters (Mock/OpenAI/Anthropic/Gemini/Azure/Bedrock/Ollama)
│   ├── report/               # Console, signed Markdown+Mermaid, and OCSF/CEF/SARIF SIEM exporters
│   ├── tutorial/             # Interactive 5-module terminal DFIR training lab
│   └── cli/                  # Subcommand router & flag handling
├── sdk/
│   ├── python/               # Zero-dep `agent-dfir` package (LangChain/LangGraph/OpenAI Agents callbacks & W3C HMAC)
│   └── typescript/           # Zero-dep `@agent-dfir/otel` package (Vercel AI/MCP middleware & W3C HMAC)
├── packaging/homebrew/       # Homebrew formula (`dfir-replay.rb`)
├── lab/                      # Instrumented 2-agent lab (ResearcherAgent -> ActionAgent) & 4 attack scenarios
├── examples/                 # Go HTTP/MCP server, Python/LangGraph, OTel Collector, K8s CronJob, MinIO, Eval Gate
├── docs/                     # Tutorial, Enterprise Guide, Architecture, CLI Reference, Instrumentation Guide, & Visuals
├── tests/                    # Full unit, statistical, cryptographic, KMS, proxy, UI, SIEM, eval, & E2E test suites
├── Dockerfile                # Hardened alpine:3.21 non-root container with OCI labels & HEALTHCHECK
└── .github/workflows/        # CI (`ci.yml`), Security (`security.yml`), and Cosign/SBOM Release (`release.yml`)
```

</details>

---

## 📄 License

Licensed under the [Apache License, Version 2.0](LICENSE) (see also [NOTICE](NOTICE)).
