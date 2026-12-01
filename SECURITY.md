# Security Policy

## Supported Versions

Security patches are provided for the latest minor release on `main`:

| Version | Supported |
| :--- | :--- |
| `0.2.x` / `main` | Yes |
| `< 0.2.0` | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities via public GitHub issues.**

Instead, report vulnerabilities privately via **GitHub Security Advisories** ("Report a vulnerability" under the **Security** tab of `dataatsky/agent-dfir-replay`).

Include:
- Affected component or CLI subcommand (`cas`, `memory_wal`, `w3c`, `proxy`, `serve`, `ui`, `ablate`, `kms`, or SDKs)
- Reproduction steps, proof-of-concept payload, or failing test case
- Impact assessment (e.g. evidence forgery, taint stripping, cross-tenant leakage, path traversal, or DoS)

We aim to acknowledge reports within **48 hours** and provide a remediation timeline within **7 days**.

## Forensic Evidence Threat Model & Trust Boundaries

`agent-dfir-replay` is designed for post-incident attribution and legal/SOC chain-of-custody. See the [Threat Model & Multi-Tenant Isolation](README.md#-threat-model--multi-tenant-isolation) section of the README for the full adversary matrix.

Key security invariants we treat as **High/Critical** vulnerabilities if bypassed:
1. **Chain-of-Custody Forgery:** Modifying CAS snapshots, `otel_spans`, `memory_wal` rows, or signed Markdown reports without causing `dfir-replay verify --public-key <pinned_pub>` to fail.
2. **Taint Laundering / Header Spoofing:** Forging or stripping `dfir.taint.inherited` across HMAC-authenticated W3C `tracestate` or MCP `_meta` headers without triggering fail-closed (`untrusted_external`, `tainted=true`).
3. **Anti-Forensic Ablation Evasion:** Crafting retrieved chunk content (e.g. embedded `</chunk>` XML tags) that survives `AblateSnapshot` removal.
4. **Input Parser Memory/Path Safety:** Path traversal, unbounded allocation, or panics when ingesting untrusted OTLP traces, snapshots, or HTTP/MCP proxy traffic.

### Operational Trust Boundaries (Zero-Dependency Infrastructure)
- **Local Collector Compromise:** A root-level compromise of a running collector can suppress *new* writes; mitigate with **external KMS custody** (Vault/AWS/GCP KMS), **S3 Object Lock (WORM)**, and **offline verification** on a separate auditor host.
- **Cloud Credential Refresh:** Built-in stdlib AWS SigV4 (`S3`, `Bedrock`, `AWS KMS`) and GCP Cloud KMS support static keys, STS `AWS_SESSION_TOKEN`, and OAuth2 access tokens injected via environment/secrets. Native EC2 IMDSv2 / IRSA / GCP Metadata Server token auto-refresh is not yet embedded; use an external credential refresher sidecar or short-lived job tokens in Kubernetes.
- **SQLite Concurrency Boundary:** `internal/sqlite` uses hex-encoded SQL literals (`CAST(X'...' AS TEXT)`), WAL mode, and exponential-backoff `SQLITE_BUSY` retries, designed for **one SQLite ledger per tenant**. High-fanout multi-writer deployments should partition one store per tenant or ship spans via `dfir-replay serve` to a single writer per tenant.
