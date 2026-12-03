# Changelog

All notable changes to `agent-dfir-replay` are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-03

### Added
- **GitHub Pages Live Interactive Lab** (`.github/workflows/pages.yml`): automatically publishes `docs/interactive-tutorial.html` at `https://dataatsky.github.io/agent-dfir-replay/`.
- **Automated PyPI & npm SDK Packaging/Publishing** (`.github/workflows/publish-sdks.yml`): tests, builds, validates (`twine check` + `npm pack`), uploads release artifacts, and publishes `agent-dfir` (`sdk/python`) to PyPI and `@agent-dfir/otel` (`sdk/typescript`) to npm with provenance on `v*` release tags when registry tokens are configured.
- Complete PyPI (`classifiers`, `project.urls`) and npm (`files`, `repository`, `publishConfig`) metadata bumped to `1.1.0`.

## [1.0.0] - 2026-12-02

### Added
- Standalone zero-dependency interactive browser lab (`docs/interactive-tutorial.html`) with SVG pipeline/taint-walk diagrams, live Fisher's Exact ablation playground, and cryptographic tamper simulator.
- Shared zero-dependency RFC 3986 AWS SigV4 signer (`internal/awsauth/sigv4.go`) and comprehensive regression test suites (`tests/audit_*_test.go`).
- `.dockerignore` excluding `.git/`, `bin/`, `.forensic/` local keys/DBs, and Python bytecode from Docker build contexts.
- `SECURITY.md` vulnerability disclosure policy and zero-dependency infrastructure trust boundaries.
- Co-located white-box unit tests and native Go fuzz tests (`FuzzParseTraceContext`, `FuzzParseTraceExport`, `FuzzAblateSnapshot`, `FuzzParseLLMAndMCP`).
- Live S3 SigV4 contract test (`tests/minio_contract_test.go`) running against `versity/versitygw` in CI.
- PEP 561 `py.typed` marker and expanded async/malformed-header/backpressure tests for `sdk/python`.
- `tsconfig.json` and `.mjs` ↔ `.d.ts` export parity checks for `sdk/typescript`.

### Security & Fixes
- Remediated all 66 verified security, cryptographic custody, proxy/UI (strict CSP + CSRF + Stored XSS elimination), taint-walker, ablation statistics, and CI/release pipeline findings.

### Changed
- Modularized `internal/engine/ablate.go` into `ablate.go`, `ablate_runner.go`, and `ablate_stats.go`.
- Modularized `internal/cli/app.go` into `app.go`, `forensic_cmds.go`, `ingest_custody_cmds.go`, and `platform_cmds.go`.

## [0.2.0] - 2026-11-30

### Added
- **Live OTLP/HTTP Collector (`dfir-replay serve`)** supporting `/v1/traces` (with gzip), `/v1/snapshots`, `/v1/memory-wal`, `/healthz`, and constant-time Bearer auth.
- **Transparent LLM & MCP Proxy (`dfir-replay proxy`)** capturing `dfir.cas.v1` snapshots and injecting HMAC-signed W3C `traceparent`/`tracestate` & MCP `_meta` with zero agent code changes.
- **4 Additional LLM Replay Adapters:** Google Gemini, Azure OpenAI, AWS Bedrock Converse (SigV4), and local Ollama/vLLM.
- **External KMS Custody:** HashiCorp Vault Transit, AWS KMS (SigV4), and GCP Cloud KMS envelope encryption (`dfir.cas.kms.v1`).
- **SIEM/SOAR Exporters (`dfir-replay export-siem`):** Native OCSF v1.3.0, CEF:0, SARIF 2.1.0, and direct HTTP webhook push.
- **Pre-Production CI Eval Gate (`dfir-replay eval`)** enforcing unauthorized tool-call rate, causal lift, and anomaly thresholds with SARIF output.
- **Embedded Web Case Explorer (`dfir-replay ui`)** air-gapped single-binary dark-mode UI with SVG taint DAG, timeline scrubber, live ablation runner, and prompt diff.
- **Zero-Dep Polyglot SDKs:** `sdk/python` (`agent-dfir`) and `sdk/typescript` (`@agent-dfir/otel`).
- **Supply-Chain & Release Pipeline:** `release.yml` (cross-compiled binaries, SHA-256 checksums, SPDX SBOM, Cosign-signed GHCR multi-arch images), Homebrew formula, Apache-2.0 `LICENSE`/`NOTICE`, and Threat Model + Multi-Tenant Isolation docs.

## [0.1.0] - 2026-11-30

### Added
- Core zero-dependency Go 1.27 forensic reconstruction & counterfactual ablation engine (`trace`, `ablate`, `--sweep`, `export-report`, `wal-diff`, `ingest`, `ingest-snapshot`, `keygen`, `verify`, `scenario`, `tutorial`).
- Two-plane architecture: Immutable Content-Addressed Store (local FS + AWS SigV4 S3, AES-256-GCM envelope encryption, Ed25519 signatures), append-only SQLite `otel_spans` & hash-chained `memory_wal`.
- Backward Taint-Walker (`PROVENANCE_STRIPPED_HANDOFF`, `OVERPRIVILEGED_TAINTED_DELEGATION`, `TIME_SHIFTED_MEMORY_POISONING`, `INDIRECT_PROMPT_INJECTION_PIVOT`) and concurrent Counterfactual Ablation with arbitrary-precision `math/big` Fisher's Exact Test, Wilson 95% CI, and Holm–Bonferroni correction.
- Full CI (`golangci-lint`, Ubuntu/macOS `-race` test matrix, E2E, Docker) and Security (`CodeQL`, `gosec`, `Trivy`, `govulncheck`, `Gitleaks`) workflows.
