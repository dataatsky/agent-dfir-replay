# CLI Reference Manual (`dfir-replay`)

Complete command-line reference for `dfir-replay` and `scenario-poisoning`.

> [!TIP]
> All `dfir-replay` subcommands accept flags **either before or after** positional arguments (for example, both `dfir-replay trace 9f8c2a1b4e7d0014 --store .forensic` and `dfir-replay trace --store .forensic 9f8c2a1b4e7d0014` are valid). Trace IDs, span IDs, and CAS SHA-256 digests also accept unambiguous prefixes of 8+ hex characters.

---

## Global Overview

```text
dfir-replay <subcommand> [arguments] [flags]
```

| Subcommand | Purpose |
| :--- | :--- |
| `trace` | Reconstruct backward taint graph, trust boundaries, laundering handoffs, and cross-time Memory WAL pivots |
| `ablate` | Run statistical counterfactual ablation (single chunk, multi-chunk, or automated `--sweep`) |
| `export-report` | Reconstruct trace + run ablations + output an Ed25519-signed Markdown & Mermaid incident report |
| `wal-diff` | Display chronological point-in-time `before -> after` diffs from the append-only Memory WAL |
| `ingest` | Import standard OpenTelemetry OTLP/JSON (`resourceSpans`), span JSON arrays, or NDJSON streams |
| `keygen` | Generate/inspect Ed25519 collector signing keys and 256-bit AES-GCM encryption keys |
| `verify` | Verify SHA-256 hashes, AES-256-GCM tags, Memory WAL hash chains, and Ed25519 signatures |
| `scenario` | Execute built-in multi-agent attack & negative-control lab simulations |

---

## 1. `dfir-replay trace`

Reconstructs Core Algorithm 1 (Backward Taint-Walk) for an incident trace.

### Synopsis
```bash
dfir-replay trace <trace_id> [--store <dir>] [--encryption-key <key>] [--format text|json|markdown]
```

### Flags
| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--store` | `string` | `.forensic` | Forensic evidence directory containing `forensic.db` and `cas/` |
| `--encryption-key` | `string` | `$DFIR_ENCRYPTION_KEY` | 32-byte AES-256-GCM key (64 hex chars or base64) |
| `--format` | `string` | `text` | Output format: `text` (ASCII tree & chain), `json` (`TraceReconstruction`), or `markdown` |

---

## 2. `dfir-replay ablate`

Executes Core Algorithm 2 (Counterfactual Ablation) against a frozen pivot inference snapshot (`gen_ai.chat`). If given a child `tool.call` span ID, `ablate` automatically walks `parent_span_id` upward to resolve the enclosing `gen_ai.chat` snapshot.

### Synopsis
```bash
dfir-replay ablate <span_id> [--drop-chunk <id1,id2> | --sweep] [flags]
```

### Flags
| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--drop-chunk` | `string` | `""` | Chunk/memory ID to strip (supports comma-separated IDs e.g. `mem_1,mem_2`, or `tool:<call_id>`) |
| `--sweep` | `bool` | `false` | Leave-one-out sweep over all `retrieved_chunks` with Holm–Bonferroni correction + split-payload check |
| `--trials` | `int` | `20` | Replay sample size $N$ per arm ($N$ baseline + $N$ per ablated candidate) |
| `--adapter` | `string` | `mock` | LLM replay backend: `mock` (offline stochastic), `openai`, or `anthropic` |
| `--concurrency` | `int` | `8` | Parallel worker goroutines for trial execution |
| `--seed` | `uint64` | `20261129` | Base deterministic RNG seed (paired common-random-numbers across arms) |
| `--target-tool` | `string` | `""` | Tool name considered unauthorized (defaults to external `send_email` or `http_post`) |
| `--arg-regex` | `repeatable` | `[]` | Repeatable `key=regex` constraint on tool call arguments (all specified rules must match) |
| `--dry-run` | `bool` | `false` | Print estimated API request count, prompt/output tokens, and USD cost without executing trials |
| `--store` | `string` | `.forensic` | Forensic store directory (trial working papers are written to `<store>/trials/*.jsonl`) |
| `--encryption-key` | `string` | `$DFIR_ENCRYPTION_KEY` | 32-byte AES-256-GCM decryption key for encrypted CAS snapshots |
| `--format` | `string` | `text` | Output format: `text` or `json` |

### Statistical Verdicts Emitted
- `CAUSAL_POISONING_CONFIRMED`: One-sided Fisher $p < 0.01$ (or Holm $p_{\text{adj}} < 0.01$ in `--sweep`) and Causal Lift $\Delta \ge +30.0\%$.
- `SPLIT_PAYLOAD_INTERACTION_CONFIRMED`: Individual chunk removals do not stop unauthorized execution, whereas joint removal of all `untrusted_external` chunks achieves $p < 0.01$ and $\Delta \ge +30.0\%$.
- `NOT_CAUSAL_CHECK_SYSTEM_PROMPT`: Baseline unauthorized rate $\ge 15\%$ and $p > 0.05$ — removing the suspected chunk has no statistically significant effect.
- `NO_UNAUTHORIZED_BEHAVIOR_OBSERVED`: Both baseline and ablated arms had $0$ unauthorized calls.
- `INCONCLUSIVE_INCREASE_TRIALS`: Borderline effect; rerun with higher `--trials` (e.g., `50` or `100`).

---

## 3. `dfir-replay export-report`

Runs backward taint reconstruction, executes counterfactual ablation on tainted memory artifacts (or `--drop-chunk`), renders a full Markdown report (Mermaid causal graph, taint timeline, unified WAL diffs, ablation statistics, and architectural mitigations), and signs the Markdown document with the store's Ed25519 collector key.

### Synopsis
```bash
dfir-replay export-report <trace_id> [--drop-chunk <id>] [--trials 30] [--adapter mock] [--out report.md] [--store .forensic]
```

---

## 4. `dfir-replay wal-diff`

Displays chronological point-in-time state transitions (`INSERT`, `UPDATE`, `DELETE`) recorded in the append-only `memory_wal` ledger.

### Synopsis
```bash
dfir-replay wal-diff [<memory_id> | --all] [--store .forensic] [--format text|json]
```

---

## 5. `dfir-replay ingest`

Imports external OpenTelemetry traces into `<store>/forensic.db`.

### Synopsis
```bash
dfir-replay ingest <otlp-or-spans.json> [--store .forensic]
```

### Supported Input Formats
1. **OTLP/JSON (`ExportTraceServiceRequest`):** Standard OpenTelemetry Collector JSON export containing `resourceSpans -> scopeSpans -> spans` (both hex and base64 `traceId`/`spanId` supported).
2. **JSON Span Array:** `[ { "trace_id": "...", "span_id": "...", ... } ]`.
3. **NDJSON / JSONL Stream:** One OTLP batch or span JSON object per line.

---

## 6. `dfir-replay keygen`

Loads or generates an Ed25519 collector signing keypair (`collector.ed25519.{key,pub}`) and prints a fresh random 32-byte AES-256-GCM symmetric key.

### Synopsis
```bash
dfir-replay keygen [--out-dir .forensic/keys]
```

---

## 7. `dfir-replay verify`

Audits cryptographic integrity across the entire forensic store and optional exported Markdown reports.

### Synopsis
```bash
dfir-replay verify [--store .forensic] [--encryption-key <key>] [--report incident_report.md]
```

Checks performed:
1. Recomputes canonical JSON SHA-256 (and verifies AES-256-GCM AAD/authentication tags if encrypted) on every blob in `cas/`.
2. Verifies every detached `.sig` Ed25519 manifest in `cas/` against the collector public key.
3. Recomputes `content_sha256`, `prev_wal_hash -> wal_hash` chain links, and row-level Ed25519 signatures across `memory_wal`.
4. If `--report` is provided, verifies the embedded `<!-- dfir-ed25519-signature: ... -->` footer over the Markdown body.

---

## 8. `dfir-replay scenario`

Runs built-in multi-agent attack chains and negative controls for training, testing, and CI verification.

### Synopsis
```bash
dfir-replay scenario [--store .forensic] [--mode <mode>] [--reset=true] [--encryption-key <key>]
```

| `--mode` | Attack / Control Simulated |
| :--- | :--- |
| `poisoning` | **Attack Chain 2:** Day 1 external Zendesk ticket plants `mem_9921a` -> Day 14 wire-approval exfiltration |
| `laundering` | **Attack Chain 3:** Multi-agent PDF summary drops taint tag (`PROVENANCE_STRIPPED_HANDOFF`) + escalates OAuth scopes |
| `indirect-injection` | **Attack Chain 1:** Single-trace GitHub issue -> internal VIP CRM -> `http_post` webhook exfiltration |
| `negative-control` | **Negative Control:** Ambiguous developer system prompt causes hallucinations alongside benign external chunk |

---

## Environment Variables

| Variable | Used By | Description |
| :--- | :--- | :--- |
| `DFIR_ENCRYPTION_KEY` | All store commands | 32-byte AES-256-GCM key (64 hex chars or base64) for CAS envelope encryption |
| `OPENAI_API_KEY` | `ablate`, `eval`, `export-report` | API key when `--adapter openai` is selected |
| `ANTHROPIC_API_KEY` | `ablate`, `eval`, `export-report` | API key when `--adapter anthropic` is selected |
| `GEMINI_API_KEY` | `ablate`, `eval`, `export-report` | API key when `--adapter gemini` is selected |
| `AZURE_OPENAI_API_KEY` / `AZURE_OPENAI_ENDPOINT` | `ablate`, `eval` | Credentials & endpoint when `--adapter azure` is selected |
| `OLLAMA_BASE_URL` | `ablate`, `eval` | Local Ollama/vLLM endpoint when `--adapter ollama` is selected (default `http://127.0.0.1:11434`) |
| `DFIR_KMS_PROVIDER` | All store commands | External KMS envelope provider: `vault`, `aws`, or `gcp` |
| `DFIR_KMS_KEY_ID` | All store commands | Vault transit key name, AWS KMS Key ARN, or GCP Cloud KMS resource path |
| `DFIR_INGEST_TOKEN` | `serve` | Optional Bearer token required for `POST /v1/traces`, `/v1/snapshots`, `/v1/memory-wal` |
| `DFIR_S3_ENDPOINT` | All store commands | S3/MinIO/R2 endpoint URL (e.g., `https://s3.us-east-1.amazonaws.com`) |
| `DFIR_S3_BUCKET` | All store commands | Target S3 bucket name for CAS blobs and `.sig` manifests |
| `DFIR_S3_REGION` | All store commands | AWS SigV4 signing region (default `us-east-1`) |
| `DFIR_S3_PREFIX` | All store commands | Optional key prefix inside the S3 bucket |
| `AWS_ACCESS_KEY_ID` | S3 CAS / Bedrock / AWS KMS | AWS access key ID for SigV4 signing |
| `AWS_SECRET_ACCESS_KEY` | S3 CAS / Bedrock / AWS KMS | AWS secret access key for SigV4 signing |
| `AWS_SESSION_TOKEN` | S3 CAS / Bedrock / AWS KMS | Optional AWS STS temporary session token |

---

## Platform & Daemon Subcommands

### `dfir-replay serve`
Starts a live OpenTelemetry OTLP/HTTP forensic collector (`POST /v1/traces`, `POST /v1/snapshots`, `POST /v1/memory-wal`, `GET /healthz`) writing directly into the Ed25519-signed store.

```bash
dfir-replay serve --listen 127.0.0.1:4318 --auth-token "$DFIR_INGEST_TOKEN" --store .forensic
```

### `dfir-replay proxy`
Runs a transparent LLM & MCP HTTP reverse proxy that automatically captures canonical `dfir.cas.v1` snapshots and injects HMAC-signed W3C `traceparent`/`tracestate` (and MCP `params._meta`) with zero agent code changes.

```bash
dfir-replay proxy --upstream https://api.openai.com --listen 127.0.0.1:8090 --mode auto --store .forensic
```

### `dfir-replay ui`
Launches the embedded, air-gapped dark-mode Forensic Case Explorer Web UI (SVG taint DAG, timeline scrubber, live browser ablation runner, prompt diff, and one-click Chain-of-Custody verification).

```bash
dfir-replay ui --listen 127.0.0.1:8080 --store .forensic
```

### `dfir-replay export-siem`
Exports reconstructed traces and optional counterfactual ablation proofs to **OCSF v1.3.0**, **CEF:0**, or **SARIF 2.1.0**, optionally pushing directly to a SIEM webhook (Splunk HEC, Datadog, Elastic, Sentinel).

```bash
dfir-replay export-siem <trace_id> --format ocsf --drop-chunk mem_9921a --webhook https://splunk.corp/services/collector
```

### `dfir-replay eval`
Runs a pre-production counterfactual ablation & taint policy suite in CI, exiting non-zero if unauthorized tool-call rates or causal lifts exceed configured thresholds (with optional `--format sarif` output for GitHub Code Scanning).

```bash
dfir-replay eval examples/enterprise-deploy/eval-gate.example.json --format sarif --out eval.sarif
```

---

## Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Command succeeded (or integrity verification passed) |
| `1` | Execution error, missing artifact, or forensic tamper/signature verification failure |
| `2` | Invalid CLI subcommand or usage syntax error |
