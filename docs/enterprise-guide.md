# Enterprise Deployment & Operations Guide

This guide covers deploying **`agent-dfir-replay`** in production enterprise environments with strict chain-of-custody, PII encryption, multi-service MCP taint propagation, S3 immutable object storage, and automated Kubernetes integrity auditing.

---

## 1. Enterprise Configuration File (`--config` / `DFIR_CONFIG_FILE`)

Create a JSON policy & storage config (see [dfir-config.example.json](../examples/enterprise-deploy/dfir-config.example.json)):

```bash
./bin/dfir-replay --config examples/enterprise-deploy/dfir-config.example.json verify --store /var/lib/dfir/evidence
```

Or set `DFIR_CONFIG_FILE=/etc/dfir/config.json` globally in your container/CI environment. This automatically configures:
- **Custom Corporate Domains:** `policy.internal_email_domains` and `policy.internal_host_suffixes` override the default `@corp.internal` allowlist used by `IsExternalEmailEgress` and `IsExternalHTTPEgress`.
- **S3 CAS Object Storage:** `s3.{endpoint, region, bucket, prefix}` with automatic AWS IAM / STS `AWS_SESSION_TOKEN` support and full `ListObjectsV2` pagination.
- **Zero-CLI-Arg Secrets:** Reads the AES-256-GCM key from `custody.encryption_key_file` (never exposed in `ps aux`) and out-of-band Ed25519 keys from `DFIR_SIGNING_PRIVATE_KEY` / `custody.pinned_public_key_file`.

---

## 2. Separation of Duties for Cryptographic Chain of Custody

For legal, regulatory, and cyber-insurance admissibility:

1. **Inject the Ed25519 Signing Key Out-of-Band:** Mount `DFIR_SIGNING_PRIVATE_KEY` from AWS Secrets Manager, HashiCorp Vault, or GCP Secret Manager—do **not** leave `collector.ed25519.key` on the same writable disk as `forensic.db`.
2. **Pin the Collector Public Key on Auditor Hosts:** Run `dfir-replay verify --public-key /etc/dfir/collector.ed25519.pub` from an independent read-only auditor job ([k8s-cronjob-verify.yaml](../examples/enterprise-deploy/k8s-cronjob-verify.yaml)).
3. **Anchor WAL Head Checkpoints:** Ship the `(seq_id, wal_hash)` tip printed by `dfir-replay verify` to an append-only SIEM or WORM bucket every hour, and pass `--min-wal-seq <N> --wal-head-hash <hex>` during incident audits to detect SQLite tail truncation.
4. **Enable S3 Object Lock (WORM):** Configure your S3 CAS bucket (`acme-ai-dfir-cas-immutable`) with **Compliance Mode Object Lock** so neither compromised agent pods nor rogue admins can delete or overwrite `cas+enc://sha256/` snapshots.

---

## 3. Authenticated Cross-Service & MCP Taint Propagation

In microservices and Model Context Protocol (MCP) architectures, set a shared cluster secret:

```bash
export DFIR_TRACESTATE_SECRET="$(openssl rand -hex 32)"
```

- Outbound calls via `telemetry.InjectHTTPHeaders` and `telemetry.InjectMCPMeta` automatically append an HMAC-SHA256 `mac:<hex>` over `(traceparent, taint, trust, principal, scopes)`.
- Inbound handlers via `telemetry.ExtractHTTPHeaders` and `telemetry.ExtractMCPMeta` **fail closed**: any missing or forged MAC forces `TrustLevel = untrusted_external`, `TaintInherited = true`, and clears unverified principal/scope claims.
- See the runnable reference implementation in [examples/enterprise-http-mcp/main.go](../examples/enterprise-http-mcp/main.go):

```bash
go run ./examples/enterprise-http-mcp
```

---

## 4. Enterprise Examples Directory

| Example | Path | What It Demonstrates |
| :--- | :--- | :--- |
| **Go Enterprise HTTP + MCP Server** | [examples/enterprise-http-mcp/main.go](../examples/enterprise-http-mcp/main.go) | Custom corporate domains, AES-256-GCM CAS, HMAC-signed W3C MCP `_meta`, spoof detection, deterministic egress blocking, and pinned-pubkey auditing |
| **OpenTelemetry Collector Pipeline** | [examples/otel-collector/otel-collector-config.yaml](../examples/otel-collector/otel-collector-config.yaml) | Receiving OTLP spans from any language, stripping raw prompt attributes from SIEMs, and exporting JSONL batches for `dfir-replay ingest` |
| **Kubernetes Hourly Verification CronJob** | [examples/enterprise-deploy/k8s-cronjob-verify.yaml](../examples/enterprise-deploy/k8s-cronjob-verify.yaml) | Hardened non-root, read-only-rootfs K8s job verifying S3 CAS + SQLite spans + Memory WAL with IRSA and secret-mounted keys |
| **Local Enterprise S3 Stack (MinIO)** | [examples/enterprise-deploy/docker-compose.minio.yaml](../examples/enterprise-deploy/docker-compose.minio.yaml) | Running `dfir-replay` against an S3-compatible MinIO object store with AES-256-GCM encryption enabled |
| **Polyglot Python / LangGraph Agent** | [examples/python-langgraph-otel/instrument_agent.py](../examples/python-langgraph-otel/instrument_agent.py) | Writing canonical `dfir.cas.v1` snapshots and OTLP/JSON traces from Python for `dfir-replay ingest` and `ablate` |

---

## Zero-Dependency Infrastructure Trust Boundaries & Operational Limits

`agent-dfir-replay` intentionally ships with **zero external Go dependencies** (`CGO_ENABLED=0`) for minimal supply-chain surface and straightforward SOC auditing. Operators deploying at scale should account for the following explicit boundaries:

| Subsystem | Supported Today | Explicit Boundary / Mitigation |
| :--- | :--- | :--- |
| **SQLite3 Ledger (`internal/sqlite`)** | Hex-encoded `CAST(X'...' AS TEXT)` SQL literals (immune to escaping/injection bugs), WAL mode, `.timeout 10000`, and exponential-backoff `SQLITE_BUSY` retries. | Single-writer per SQLite file. Partition **one store per tenant** (`tenants/<tid>/forensic.db`) and funnel writes through a single `dfir-replay serve` collector per tenant. |
| **AWS SigV4 (`S3`, `Bedrock`, `AWS KMS`)** | Static IAM keys (`AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`) and temporary STS credentials (`AWS_SESSION_TOKEN`), canonical header sorting, pagination, and retry/backoff. Verified against real MinIO in CI. | Native EC2 IMDSv2 / IRSA token auto-refresh is not embedded. Inject short-lived STS credentials via Kubernetes IRSA credential sidecars or CronJob env projections. |
| **GCP Cloud KMS (`internal/crypto/kms.go`)** | Direct Cloud KMS v1 `:encrypt`/`:decrypt` with `additionalAuthenticatedData` bound to `dfir.cas.v1:<sha256>`. | Expects a valid OAuth2 access token (`DFIR_GCP_ACCESS_TOKEN`); refresh out-of-band via Workload Identity Federation / sidecar. |
| **HashiCorp Vault Transit (`internal/crypto/kms.go`)** | Transit `/encrypt` and `/decrypt` with AAD `context` binding and optional Enterprise `VAULT_NAMESPACE`. | Inject short-lived Vault Agent tokens (`VAULT_TOKEN`) and restrict policy solely to `transit/encrypt/<tenant-key>` on collectors and `transit/decrypt/<tenant-key>` on auditors. |
