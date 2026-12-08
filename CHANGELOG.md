# Changelog

All notable changes to the GoRoute AI Gateway project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- **Automated Verified Baseline Cutover (`ai-gateway migrate --adopt-baseline`)**: Added `AdoptBaselineDirOrFS` (`internal/storage/postgres_adopt_baseline.go`) and `ai-gateway migrate --adopt-baseline [--dry-run]` to cut over pre-consolidation `v0.4.0` (`0057`) PostgreSQL databases in one advisory-locked transaction, including an atomic 16-shard `outbox_capacity_gauges` / `gauge_shard` bridge (preserving `pending_count` on `shard_id = 0`), savepoint-isolated `reference_schema_diff` verification against `0001_initial_schema.up.sql` (with SQLSTATE `42501` `static_manifest` fallback when the role lacks `CREATE SCHEMA`), non-mutating `--dry-run`, and live PostgreSQL conformance tests (`internal/storage/postgres_adopt_baseline_live_test.go`).
- **Zero-Suppression Goroutine-Leak Enforcement**: Added bare `goleak.VerifyTestMain(m)` guards in `internal/router/goleak_test.go` and `internal/server/goleak_test.go` enforcing zero goroutine leaks with zero GoRoute suppressions on every `-race` test run.
- **Lock-Free Router Test Clock**: Added `ReliabilityManager.SetNowFunc` (`atomic.Pointer`, strictly never invoked while holding `rm.mu`) so circuit-breaker cooldown and map-eviction tests run deterministically without `time.Sleep`.

### Fixed
- **CLI PostgreSQL TLS Parity**: Enforced `storage.ValidatePostgresDSN` in `ai-gateway migrate` (including `--dry-run` and `--adopt-baseline`) so non-development CLI migrations require verified PostgreSQL TLS (`sslmode=verify-full` or `verify-ca`) unless `storage.allow_insecure_postgres_tls: true` is set, matching server startup.
- **Data-Plane Panic Isolation & Deadlock Prevention**: Added `recover()` and `redaction.ScrubString` logging across hedged workers (single-send `defer` preventing race/drain deadlocks) and per-item late-loser drains (`internal/router/hedged.go`, incrementing `ReliabilityManager.HedgePanicCount()`), as well as `relayCompletionStream` (`internal/router/nonchat_execution.go`) and OpenAI, Groq, and Ollama `StreamTextCompletion` goroutines (delivering terminal error chunks non-blockingly so streams never deadlock).
- **Bounded Detached Spend Enqueue Contexts**: Wrapped synchronous post-response detached spend enqueues in semantic-cache embedding (`internal/server/server.go`) and realtime turn (`internal/server/handlers_realtime.go`) handlers with `5s` `detachedSpendContext` (`context.WithTimeout(context.WithoutCancel(ctx), ...)`) so caller cancellation neither drops billing nor hangs background persistence.
- **Deterministic Router & Server Lifecycle Shutdown**: Added idempotent `LoadBalancer.Close()` (stopping the async shared-signal worker via a stop channel without closing the send queue), wired `ReliabilityManager.Close()` to stop map eviction and drain `LoadBalancer.Close()`, and enforced deterministic idempotent `GatewayServer.Shutdown(ctx)` drain ordering (`WaitHedgeDrains` → `reliability.Close` → `healthMon.Stop`/`discovery.Stop` → `StopQuotaRecovery` → `waitWorkers` → `spendWorker.Stop` → `softBudgetNotifier.Wait` → `auditSIEMSink.Close` → `telemetry.Shutdown` → `ownedCacheRedis.Close`).
- **Fail-Closed Organization Policy Errors & Tri-State Allowlist Isolation**: Returned `503 organization_policy_unavailable` on transient organization storage errors during virtual-key identity resolution (instead of masking outages as `403`) and cloned allowlists consistently via `slices.Clone` to preserve `nil` (Inherit) vs `[]` (Deny All) semantics (`internal/auth/service.go`, `internal/auth/resolve_vk_identity_test.go`).

### Changed
- **Virtual-Key Identity Decomposition & Complexity Ratchet**: Decomposed `auth.Service.resolveVirtualKeyIdentity` into focused helpers (`gocyclo 36 → 5`) and promoted it to `refactoredComplexityHotspots` in `tests/guardrails/complexity_budget_test.go`.
- Retired automated Dependabot PRs (removed `.github/dependabot.yml`, cleaned `.github/workflows/ci.yml` path classifier, disabled GitHub automated security-update PRs while keeping passive Dependabot vulnerability alerts enabled, and added regression assertions in `tests/release/release_gate_test.sh`); dependency security remains enforced by PR `govulncheck`/`npm audit` and weekly `.github/workflows/dependency-security.yml` (including Trivy container scans).

---

## [0.5.0] - 2026-12-08

> **Upgrade & Migration Notes (from `v0.4.0`)**:
> - **Consolidated Reversible PostgreSQL Baseline (`migrations/0001_initial_schema.{up,down}.sql`)**: All `113` historical SQL files (`0001`–`0058`) were collapsed into one schema- and seed-equivalent baseline pair (`51` tables). Fresh installs migrate cleanly; existing `v0.4.0` databases fail fast with `storage.ErrLegacyPreConsolidationSchema` until cut over using the 5-step atomic `schema_migrations` procedure in [`docs/nodes/operations/upgrading.md`](docs/nodes/operations/upgrading.md).
> - **Production-Clean Embedded Go SDK (`pkg/gateway`)**: Removed `WithDemoMocksIfEnvMissing()`, `ModelEntry.SimulateStatus`, `pkg/gateway/mock_embeddings.go`, and the `"net/http/httptest"` production import (eliminating Go `testing` package / `-test.*` flag leakage from consumer binaries). Tests and local demos should supply explicit `APIBase` endpoints (e.g., an `httptest.NewServer` inside `*_test.go`) or real provider credentials.
> - **Clean Default Config & Kubernetes Manifests**: `configs/config.yaml` now ships with `model_list: []` (configure models via YAML, env discovery, Admin API, or Operator Web UI), and `deployments/k8s/` uses the `goroute` namespace, `ghcr.io/goroute-ai/ai-gateway-go:0.5.0`, and Secret-backed `POSTGRES_PASSWORD` (`secretKeyRef`).
> - **100% Pure-Go & Shell Repository**: All Python scripts (`query_graph.py`, `materialize-trivyignore.py`, `tests/agents/`) were replaced by native Go (`cmd/specgen nav` / `make nav` / `make test-agent-tools`) and POSIX shell (`scripts/materialize-trivyignore.sh`).

### Security
- **Semgrep OSS PR SAST Gate & Unified Pre-PR Security Runner (`make security-pr`)**:
  - Replaced GitHub CodeQL (`.github/workflows/codeql.yml`, `.github/codeql/`, and Dependabot `codeql-action` group) with an always-on digest-pinned Semgrep OSS PR SAST step (`p/golang`, `p/typescript`, and custom GoRoute `.semgrep.yml` SSRF/FinOps/UI rules) in `.github/workflows/ci.yml` (`security-scan`), blocking on `ERROR` and reporting custom `WARNING` rules.
  - Added single-source version and OCI digest pinning in `scripts/security-tools.env` (refreshed quarterly by `scripts/refresh-ci-service-images.sh`), extracted the audited narrow `file:rule` `gosec` baseline into line-delimited `.gosec-baseline` (enforcing zero package-wide wildcards in `tests/release/release_gate_test.sh`), added `.semgrepignore`, and added `make security-pr` / `make security-pr-full` / `make security-secrets` / opt-in `make install-hooks` (`.githooks/pre-commit`) backed by `scripts/security-scan.sh`.
  - Aligned `.github/workflows/dependency-security.yml` (`govulncheck` version and Go `^1.26.0` setup) and `tests/verification/run_verification.sh` (`baseline` Semgrep + digest-pinned Trivy Docker fallback) with `scripts/security-tools.env`, and extended CI path classification (`changes`) to cover all security configs and scripts.

### Fixed
- **Anthropic Native `/v1/messages` Parity, Adaptive Thinking, Sampling Normalization & Exact Cache Billing**:
  - Preserved disjoint `CacheCreationTokens` in `domain.SanitizeTokenUsage` (`internal/domain/usage.go`) so Anthropic `cache_creation_input_tokens` are billed accurately alongside `cache_read_input_tokens` without misclassifying cache writes as regular prompt tokens.
  - Restricted `isAdaptiveThinkingModel` in `internal/adapter/anthropic/adapter.go` to adaptive-thinking Claude 4.6–5.5 families (preserving explicit `budget_tokens` on `claude-haiku-4-5-20251001`), set `display: "summarized"` for adaptive thinking blocks, surfaced `output_tokens_details.thinking_tokens`, sanitized cross-provider `tool_choice` via `maps.Clone` in `buildAnthropicToolChoice`, and added `normalizeAnthropicSampling` to drop redundant `top_p` when both `temperature` and `top_p` are supplied (matching Claude 4.5+ sampling exclusivity while preserving `temperature`-only and `top_p`-only payloads).
  - Updated `docs/openapi/anthropic.openapi.yaml` and `internal/server/handlers_messages.go` to forward `thinking` / `output_config`, canonicalize raw Anthropic `tool_choice` across cross-provider bridges (e.g. OpenAI), emit `thinking` content blocks and `thinking_delta` SSE events, surface cache token usage fields, and settle exact streaming usage micro-dollars.
- **FinOps `$0` Cache-Hit Summary Parity & Operator Web UI Accessibility**:
  - Excluded `cache_hit = true` spend events from `unpriced_requests`, `unpriced_tokens`, and `unpriced_by_reason` in both `MemoryRepository` and `PostgresRepository` (`GetSpendSummary` and `GetTeamSpendSummary`), verified by shared conformance tests (`internal/storage/conformance_test.go`), eliminating false `unverified_pricing` banners on `$0` cache hits in `FinOpsView`.
  - Omitted unmodified default `top_p >= 1.0` from `PlaygroundView` chat payloads and swept all `230` form controls across `26` TSX files in `web/src/` for explicit `id`, `name`, `<label htmlFor>` / `aria-label`, multi-control `<Field>` label hygiene (`Modal.tsx`), and accessible hidden `autoComplete="username"` companions on password forms, locked by permanent Vitest (`web/src/a11y/formControls.test.ts`) and Playwright DOM guards (`tests/ui-e2e/operator_ui.spec.mjs`).
- **Disaster Recovery & Live Verification Harness Hardening**:
  - Configured `--cluster-node-timeout 2000` in `deployments/docker-compose.redis-cluster.test.yml` and added a Phase 2 6-node convergence + 3/3 replica PSYNC (`master_link_status:up`) readiness barrier in `tests/verification/dr/redis_cluster.sh` for deterministic live master failover verification (`5s` recovery).
  - Raised live verification deployment `timeout_ms` to `30000` (`45s` HTTP client timeout) and added single-retry `doLiveProviderReq` strictly on transient upstream `502`/`503`/`504` responses in `tests/prod-docker/verification_live_providers_test.go`.
- **Runtime Safety, Lifecycle Cleanup & Persistence Leaks**:
  - Eliminated the `GatewayServer` memory leak in the package-global `serverPipelines` map by moving guardrail pipeline initialization to an instance-scoped `sync.Once` field verified by GC reclamation tests.
  - Added LIFO partial-initialization cleanup in `server.New`, explicit rejection of `nil` config/repository inputs, fail-closed dedicated cache Redis TLS validation (removing silent fallback to primary Redis), and fail-closed bootstrap credential validation (removing the silent `"none"` placeholder credential fallback for non-Ollama providers).
  - Bounded and observed failed A2A streaming task-state persistence with `context.WithoutCancel` timeouts, scrubbed logging, and atomic error counters; resolved `SA4006` dead assignment in `internal/mcp/hub.go`; fixed a WebSocket handshake response body leak in `pkg/gateway/sdk.go`.
  - Removed the unbounded shadow `MemoryRepository` mirror (`316` calls) from `PostgresRepository`, rejected `nil` pools, replaced 235 sequential startup catalogue upserts with transactional `pgx.Batch` `SeedGlobalCatalogue`, and locked backend parity via compile-time assertions (`57/57`), shared conformance tests, and a 10k-key live heap-stability test.
  - Threaded caller `context.Context` through `RBACEngine.AuthorizeRequestedModel*`, `hasDeclaredProjectModelQuota`, and `auth.Service.identityFromAuthBundle` (failing closed on cancellation), and propagated `GatewayServer.SetNowFunc` across all 11 clock-aware components.

### Changed
- **Consolidated Reversible PostgreSQL Schema Baseline (`migrations/0001_initial_schema.{up,down}.sql`)**:
  - Consolidated all `113` historical SQL files (`0001_init_schema`–`0058_outbox_capacity_gauge_shards`) into a single schema- and seed-equivalent reversible baseline pair (`51` application tables, `757` columns, `154` indexes, `141` constraints, `16`-shard `outbox_capacity_gauges`, `mcp_runtime_settings`, and `10` verified baseline `global_models` rows) with zero explicit `BEGIN;`/`COMMIT;` statements.
  - Added fail-fast `storage.ErrLegacyPreConsolidationSchema` detection before applying `0001_initial_schema.up.sql` on databases with pre-consolidation `schema_migrations` records, removed all legacy exceptions from `TestMigrationPairParity`, and modernized live PostgreSQL migration lifecycle tests.
- **Production-Clean SDK, Configs, Kubernetes Manifests & Operator Web UI**:
  - Replaced `httptest.NewServer` in `pkg/gateway/sdk.go` with a stdlib loopback `net.Listen` + `*http.Server`, removed `WithDemoMocksIfEnvMissing()`, `ModelEntry.SimulateStatus`, and `pkg/gateway/mock_embeddings.go`, and locked zero `testing`/`httptest` production imports via `TestProductionFilesDoNotImportTestingPackages`.
  - Cleared default sample `model_list` entries from `configs/config.yaml` (`model_list: []`), productionized `deployments/k8s/*.yaml` (`namespace: goroute`, `ghcr.io/goroute-ai/ai-gateway-go:0.5.0`, `aigateway` DB, and `POSTGRES_PASSWORD` via `secretKeyRef`), removed quick-fill sample prompt presets from `PolicySimulatorCard.tsx`, and removed hardcoded `'org_default'` fallback state from `AuthContext.tsx`, `CLILoginView.tsx`, and `GuardrailsView.tsx`.
- **Modular Application Services, Boundaries & Dependency Injection**:
  - Extracted application services out of `internal/server` into dedicated packages (`internal/files`, `internal/batches`, `internal/admission`, `internal/scim`, `internal/bootstrap`, `internal/audit`, `internal/controlplane`) and domain admin/SSO services (`internal/mcp`, `internal/a2a`, `internal/guardrails`, `internal/auth`), shrunk `GatewayServer` to 8 cohesive top-level fields, replaced imperative runtime config sanitization with recursive `redact:"secret|url|omit"` struct tags, converted 4 core engines to immutable `Deps`/`Options` constructors, and banned direct `s.repo.*` handler calls via AST guardrails.
  - Severed inward import-boundary inversions (`internal/domain` and `internal/requestctx` are pure stdlib; HTTP error/header writers live in `internal/httpx`; `OutboundSSRFConfig` lives in `internal/security/network`; `internal/config` is modularized across domain files with `pgxpool` TLS validation in `internal/storage/dsn.go`) and enforced boundaries via `tests/guardrails/arch_boundaries_test.go` and `depguard`.
  - Extracted isolated leaf subpackages `internal/auth/vault`, `internal/auth/session`, and `internal/auth/rotation`, narrowed all domain service constructors off the monolithic `storage.Repository` interface, and resolved `storage.Capabilities` once at startup.
  - Burned down top-10 cyclomatic complexity hotspots to `<= 13`, generalized duplicated auth/cache helpers, accelerated `internal/router` `-race` tests from `~74s` to `< 10s`, and decomposed the 4 `> 1,000`-LOC Operator Web UI views (`AgenticView`, `PlaygroundView`, `ModelsView`, `GuardrailsView`) into `< 500`-LOC subcomponents.

### Added
- **Lightweight Remote Go SDK (`pkg/gateway/client`)**: Added a zero-server/zero-DB/zero-Redis/zero-OTel-SDK remote HTTP/SSE/WebSocket client subpackage (Go stdlib + `coder/websocket` only) delegated from `pkg/gateway.New(WithRemote(...))` with 100% backwards-compatible DTO aliases and dependency-closure tests.
- **Developer CLI (`goroute`) Release Assets & Version Command**: Added `goroute version` (`-version`/`--version`) with build ldflags and extended `make release-assets` to package multi-platform `goroute` CLI archives alongside `ai-gateway`, Kubernetes manifests, Helm chart, and `checksums.txt`.
- **OpenAPI Contracts, Web UI Typegen, ADRs & Quality Ratchets**:
  - Re-scoped `gateway.codegen.yaml` to `models: true` (`-17,326` dead generated LOC), added `docs/openapi/scim.openapi.yaml`, live `chi.Walk` 11-group route parity (`route_parity_test.go`), expanded `kin-openapi` data-plane/control-plane schema tests, and A2A protobuf SHA-256 verification.
  - Added pinned `openapi-typescript` Web UI DTO generation (`web/src/types/openapi.gen.ts`), compile-time contract drift checks, and CI freshness + Vitest gates.
  - Enforced full-repo Tier-A `golangci-lint` zero baseline (`.golangci.tier-a.yml` / `make lint-tier-a`), AST cyclomatic complexity budgets (`complexity_budget_test.go`), a `70.0%` handwritten statement coverage floor, `docs/adr/0001`–`0005`, and a `cmd/specgen`-verified Architecture Status Matrix in `docs/nodes/platform/architecture-status.md`.
- **Atomic Knowledge Graph, Cross-Tool Agent Contract v2 & Pure-Go Tooling**:
  - Replaced monolithic root documentation with a token-budgeted Atomic Knowledge Graph (`docs/README.md`, 6 domain hubs in `docs/hubs/*.md`, and 42 atomic leaf nodes in `docs/nodes/<domain>/*.md` with strict YAML frontmatter), consolidated always-on invariants into `AGENTS.md`, kept 6 scoped domain rules in `.agents/rules/` + 8 skills in `.agents/skills/`, and generated committed `.claude/{rules,skills}/` mirrors via `make specgen`.
  - Built pure-Go Knowledge Graph navigation (`cmd/specgen nav` / `make nav` / `make test-agent-tools`) and pure-shell Trivy exception materialization (`scripts/materialize-trivyignore.sh`), removing all Python scripts and inline `python3` invocations from the repository.
  - Replaced `cmd/specgen/arch_docs.go` with `cmd/specgen/docs_graph.go` to enforce all 9 Knowledge Graph invariants (frontmatter schemas, byte/line budgets, acyclic `depends_on` DAG, 1:1 hub/leaf parity, `code_paths`/`tests`/`rules`/`skills` disk existence, zero broken relative markdown links, ADR references, and 55/55 live Go package DAG coverage), deterministically generating `docs/graph.json` and `docs/graph.md` with CI drift verification.

---

## [0.4.0] - 2026-12-05

> **Upgrade & Migration Notes (from `v0.3.4`)**:
> - **9 New Database Migrations (`0049`–`0057`)**: Total ordered forward migrations increase from `47` (`0001`–`0048`) to `56` (`0001`–`0057`, `0009` unused; `0002` up-only legacy). Back up PostgreSQL, run `ai-gateway migrate --dry-run -config <path>` to verify checksums, then run `ai-gateway migrate -config <path>` before rolling new replicas. See [the `v0.3.4` → `v0.4.0` upgrade guide](docs/nodes/operations/upgrading.md) for full details.
> - **Fail-Closed Production Security Defaults**: Hardcoded default `master_admin_key`, `master_encryption_key`, and `postgres_dsn` values are removed from `config.Default()`, retired legacy default keys are rejected across **all** environments, `security.vault.allow_legacy_aad_fallback` and `discovery.auto_approve` default to `false`, and non-development deployments require verified PostgreSQL TLS plus TLS for both `storage` and dedicated `cache` Redis (temporary opt-outs documented in `docs/nodes/operations/upgrading.md`).
> - **Pure OTLP/HTTP 3-Signal Telemetry (Default-On Logs)**: `otel.logs.enabled` now defaults to `true` when `otel.enabled: true` (gated by `otel.logs.min_level: info`); set `otel.logs.enabled: false` or `OTEL_LOGS_EXPORTER=none` if your collector does not ingest `/v1/logs`. Vault metrics are renamed to dot-separated `gateway.vault.*`.
> - **Behavioral & Contract Hardening**: `prompt_injection_action: "redact"` is removed (legacy stored policies fail closed with `400 unsupported_prompt_injection_action`), `auth_type: "static"` MCP servers require a decrypted secret or auth header, `generic_http` guardrails fail closed on ambiguous `200` responses, `batch.durable_workers` defaults to `true` (requiring shared RWX `server.file_storage_dir` in multi-replica Postgres), `GET /admin/v1/spend/summary` defaults to the trailing 30 days (`finops.max_summary_window_days`), `storage_path` is omitted from `/v1/files`, and chat cache keys now bind `ProjectID`/`UserID`/`VirtualKeyID` (expect a one-time cold cache warmup).

### Security
- **Production Defaults, Encryption, Vault AAD & Manifest Hardening**:
  - Removed hardcoded default `master_admin_key`, `master_encryption_key`, and `postgres_dsn` values from `config.Default()`, rejected retired publicly known default keys across all environments via SHA-256 digest checks, and enforced placeholder/low-entropy rejection on `master_admin_key`, `master_encryption_key`, `session_secret`, and `default_virtual_key` outside development/test.
  - Defaulted `security.vault.allow_legacy_aad_fallback` and `discovery.auto_approve` to `false`, derived MCP cache HMAC keys via HKDF-SHA256 (`goroute/mcp-cache-hmac/v1`) instead of reusing raw `master_encryption_key`, hardened atomic Vault KEK rotation across all encrypted tables, added KEK heartbeat clock-skew guards, and validated AES-GCM nonce lengths.
  - Encrypted `MCPServer.StaticHeaders` values at rest using AAD-bound Vault AES-256-GCM envelopes (`vault:<cipherHex>:<dekHex>`), decrypted across `AuthResolver` (including AWS SigV4 region/service), `StdioTransport`, and admin MCP sync, with atomic Postgres/Memory KEK rotation re-wrapping and transparent legacy plaintext upgrade.
  - Enforced verified PostgreSQL TLS (`storage.allow_insecure_postgres_tls` temporary opt-out) and Redis TLS for both `storage.redis_addr*` and dedicated `cache.redis_addr*` (`cache.redis_tls_*` custom CA/mTLS, shared `storage.BuildRedisUniversalOptions`, `cache.allow_insecure_redis_tls` opt-out) in non-development environments, and required `storage.allow_unsafe_memory_in_production: true` for non-dev memory mode.
  - Omitted `storage_path` from `/v1/files` JSON responses and the OpenAPI `FileObject` schema; scrubbed pre-logger startup errors, Redis URI credentials in config errors, and raw HTTP 500 error responses across file, batch, audio, MCP, A2A, governance, guardrails, and SCIM handlers via `internal/redaction`.
  - Mounted global `HostAllowlistMiddleware` whenever `server.allowed_hosts` is configured (exempting `/healthz` and `/readyz`), failed closed on CLI login base URL derivation when neither `server.public_base_url` nor `server.allowed_hosts` is set in non-dev, and updated the embedded SDK (`WithEnvironment`, `WithMasterEncryptionKey`, `WithSessionSecret`) to default `WithPostgres` to fail-closed `"production"` validation while generating ephemeral 256-bit admin and encryption keys in memory-only dev mode.
  - Aligned `deployments/docker-compose.prod.yml`, `deployments/helm/goroute/` (`Deployment` + `migration-job`), and `deployments/k8s/` with verified Redis TLS (`--sni redis`), hardened container security contexts (`read_only: true`, `cap_drop: ["ALL"]`, `RuntimeDefault` seccomp, `automountServiceAccountToken: false`, non-root `65532:65532`, destination-scoped `NetworkPolicy`, tmpfs `auth.conf` instead of `--requirepass` argv), required Helm secrets + durable-batch template guard, `gateway migrate` Job command, `-validate-config` CLI flag, and dynamically extracted rendered-YAML smoke tests (`tests/deployment/envextract`).
  - Replaced all package-wide `gosec` wildcards in `.github/workflows/ci.yml` with narrow audited `file:rule` entries, scoped `.gitleaks.toml` allowlists strictly by path/commit (`condition = "AND"`), and enabled full git-history `gitleaks git` scanning in CI.
- **Authorization, Delegation, CLI Login, SCIM & Identity Hardening (Migrations `0049`, `0051`)**:
  - Enforced virtual-key `key_type` preset ceilings before authorization checks, enforced `AdminEndpointPolicy` across Admin, Self-Service, and SCIM v2 prior to impersonation, enforced full delegated narrowing (clearing dynamic MCP/A2A grants and honoring authoritative `[]` deny-all across Key/Project/Team), and blocked non-`platform_admin` SCIM mutations on `platform_admin` users (`403`).
  - Hardened external authorizer cache keys by stripping `Operator.SessionID`/`CSRFToken` and SHA-256 hashing the complete canonical sanitized outbound payload + mode.
  - Required deliberate user-code confirmation in CLI device approval (`/ui/cli`) and added self-revocation for `goroute logout --revoke`.
  - Added transactional `auth_invalidation_events` and per-replica `auth_invalidation_cursors` (migration `0049`) with Cluster-safe `gw:auth:key:v3:<cache_epoch>:<key_hash>` cache keys, cold-replica cache epoch bumps, and bounded pre-auth limits.
  - Enforced tenant-scoped user email and JWT key mapping uniqueness plus per-server MCP client header allowlists (migration `0051`), hardened `server.trusted_real_ip_header` and right-to-left XFF handling, bootstrapped least-privilege default virtual keys, and redacted trusted A2A card JWKS from `/admin/v1/config`.
- **Egress SSRF, gRPC, MCP/A2A & Guardrail Hardening**:
  - Enforced destination IP pinning in proxy mode, strict proxy configuration, safe media transports, and redirect hardening; blocked deprecated IPv4-compatible/translated, RFC 6052/8215 NAT64, 6to4, Teredo, and RFC 6666 discard IPv6 prefixes with embedded IPv4 cloud-metadata extraction (`security.network.outbound_ssrf.nat64_prefixes`).
  - Unified A2A gRPC admission with HTTP, enforced gRPC TLS in non-dev (`grpc_tls_*`), inbound CIDR, and `a2a.enabled` gating; bound signed A2A agent cards and stream URLs to canonical `server.public_base_url`; bound structured MCP tool grants, gated MCP meta-tools, failed closed on empty `auth_type: "static"` MCP servers, and enforced A2A agent and push credentials while closing push URL userinfo gaps.
  - Extended streaming guardrails to inspect all choices, reasoning tokens, tool-call arguments, A2A frames, and cross-chunk boundary windows; removed `prompt_injection_action: "redact"` (failing closed on legacy persisted policies); bounded `blocked_keywords` (`64` keywords / `256 B` each / `8192 B` total) and stream holdback (`2048 B`); and failed closed on ambiguous `generic_http` `200` bodies (`allow_empty_200_allow: true` opt-in) and `openai_moderation` result-count mismatches.
- **Supply-Chain, Release Gates & Sanitized `/readyz`**:
  - Hardened `install.sh` to fail closed without a hardcoded version fallback, require `sha256sum`/`shasum` with exact `checksums.txt` digest matching, and support optional `VERIFY_ATTESTATION=1`; added `checksums.txt` to SLSA `actions/attest-build-provenance` subjects; pinned `deployments/Dockerfile` base images to multi-arch OCI digests with `GOTOOLCHAIN=local` and a root `.dockerignore`; and gated `release.yml` and `docker-publish.yml` through reusable `ci.yml` on the exact ref with `publish: false` dry-run defaults.
  - Sanitized unauthenticated `/readyz` failure bodies to static `storage_unavailable` / `redis_unavailable` codes instead of raw PostgreSQL/Redis driver errors, logging scrubbed diagnostics server-side via `redaction.ScrubString`.

### Added
- **Standardized OpenTelemetry OTLP/HTTP & Logging Pipeline**:
  - Unified all secret and PII redaction across structured logs, GenAI spans, and audit/SIEM records into `internal/redaction` (adding superset query-parameter redaction, userinfo-only URL redaction, Groq `gsk_` keys, `x-api-key` headers, scheme-less URL protection, and preserved scrubbed `*url.Error` inner causes).
  - Upgraded OTLP resource construction (`internal/observability/resource.go`) to emit `telemetry.sdk.*`, `OTEL_RESOURCE_ATTRIBUTES`, `host.name`, container/OS/runtime metadata, and `service.instance.id` safely in distroless containers.
  - Added recursion-safe OTLP export health tracking (`internal/observability/export_health.go`) with rate-limited stdout-only error logging (`WithSkipOTLPLog`) and per-signal counters surfaced on `GET /admin/v1/observability/metrics`, OpenAPI, and the Operator Web UI (`OverviewView`).
  - Completed standard `OTEL_*` environment variable support (`OTEL_SDK_DISABLED`, `OTEL_EXPORTER_OTLP_{PROTOCOL,TIMEOUT,COMPRESSION}`, per-signal `*_HEADERS`/`*_TIMEOUT`/`*_COMPRESSION`, `OTEL_*_EXPORTER`, and RFC 3986 percent-decoded headers) with direct timeout enforcement on the SSRF-protected OTLP HTTP client.
  - Made post-scrub OTLP logs default-on when `otel.enabled: true` (legacy `tracing:` alias emits a deprecation warning and preserves `logs.enabled: false`), gated by `otel.logs.min_level` (default `info`) and optional deterministic sub-`WARN` `otel.logs.sample_ratio`.
  - Added `user_id` log enrichment (`IdentityContext.UserID` / `OperatorContext.ActorID`), mounted `observabilityIdentityMiddleware` on `/auth/*`, `/v1/self/*`, `/mcp-rest/*`, and `/v1/goroute/mcp/*`, wrapped embedded SDK `WithLogger` handlers in `logger.NewWithHandler`, stopped `WithRemote` from mutating the global logger, preserved `WithGroup` nesting on OTLP records, stripped ephemeral ports from `remote_ip`, and added fail-closed Helm `NetworkPolicy` OTLP egress (`egressPorts.otel: 0` default).
- **HA Durability, Outboxes, Leased Batch Workers & Stream Accounting (Migrations `0050`, `0052`, `0054`–`0057`)**:
  - Added durable `stream_accounting_sessions` (`0050`) for crash-recoverable SSE accounting alongside separated stream timeouts (`providers.stream_first_token_timeout`, `stream_idle_timeout`, `stream_total_timeout`, `require_stream_done`).
  - Added durable `quota_recovery_operations` (`0052`) for interrupted quota compensation recovery and budget reset-epoch isolation, authoritative PostgreSQL HA reads, persisted A2A outbox backoff, and unified versioned A2A live stream envelopes.
  - Added single-row `outbox_capacity_gauges` (`0054`) with poison-row quarantine and durable deployment/provider budget settlement, durable transactional `audit_siem_outbox` (`0055`) with capped exponential backoff and dead-letter tracking, and durable `FOR UPDATE SKIP LOCKED` leased batch workers (`0056`) with streaming JSONL output (`batch.max_output_bytes`) and panic isolation.
  - Added row-locked `UpdateModelPricing`/`UpdateCatalogueModel` with `uq_model_pricing_history_model_version` (`0057`), batched advisory-locked spend/audit retention (`finops.spend_log_retention_days`, `audit.retention_days`), and bounded `GET /admin/v1/spend/summary` (`start`/`end`, `finops.max_summary_window_days`).
- **Enforced Agentic Tool-Loop Spend Caps & Data-Plane Bounds**:
  - Enforced `orchestrator.max_spend_micros` (`429 orchestrator_spend_budget_exceeded`; fail-closed `503 orchestrator_pricing_unavailable` when winning model pricing is unverified).
  - Added `realtime.{max_session_duration,idle_timeout,write_timeout,ping_interval}`, `server.{max_response_stream_bytes,max_response_tool_items}`, bounded alias/hedge/priority/tag/retry amplification, `MaxConnsPerHost` upstream caps with pool wait telemetry, streaming SDK file transfers with bounded shutdown, and `gateway migrate --dry-run` with SHA-256 migration checksum drift detection.
- **Prometheus SLO Alert Rules, Verification Suite & CI Quality Gates**:
  - Added [`deployments/monitoring/prometheus-alerts.yaml`](deployments/monitoring/prometheus-alerts.yaml) with 99.9% availability multi-window burn-rate alerts (`14.4x` critical fast burn, `6x` warning slow burn) and operational alerts for error rate, p99 latency, FinOps outbox dead-letter quarantine, quota recovery failures, Redis signal degradation, and vault decryption failures, validated with `promtool` unit tests.
  - Added [`tests/verification/`](tests/verification/README.md) (`make test-verify-*`) covering live multi-provider modality contracts (`response_format`, reasoning/thinking tokens, inline vision, embeddings, native `/v1/responses` and `/v1/messages` endpoints), FinOps micro-dollar reconciliation, cache isolation and invalidation, k6 load/soak profiles, mid-stream replica `SIGKILL` and spend outbox backpressure/dead-letter chaos, Redis Cluster and Sentinel failover, PostgreSQL `pg_dump`/`pg_restore` and standby promotion, zero-downtime rolling binary upgrades, `kubeconform` + `kind` Helm rollouts, and Dockerized live Ollama observability.
  - Added Operator Web UI Vitest test suite, streaming tool-call assembly, SSE reader cancellation, modal focus traps, and `axe-core` WCAG AA Playwright checks; pinned `golangci-lint` v2.15.0, 55.6% Go coverage floor, CodeQL v4, and scheduled Trivy + `npm audit` + `govulncheck` scanning (`.github/workflows/dependency-security.yml`).

### Fixed
- **Hot-Path Performance, Bucketed Rolling-24h Budgets & Cache Safety**:
  - Introduced revisioned routing snapshots, ref-counted coalesced lookups, pipelined circuit probes, off-lock health DB writes/telemetry snapshots, and bounded router maps with eviction hooks and periodic sweeps.
  - Replaced rolling-24h ZSET scans with 288×5-minute Redis Hash buckets (`gw:dq:{org:<id>}:roll24h:v2:<scope>:buckets`) and per-priority-class ZSETs; moved response cache publication strictly after durable spend persistence with singleflight coalescing; excluded tool-bearing requests from semantic caching; and bound `ProjectID`, `UserID`, and `VirtualKeyID` into chat cache scopes.
- **FinOps Accounting, Stream Settlement & Router Correctness (Migration `0053`)**:
  - Sanitized provider token usage, hardened Redis integer settlement, widened spend ledger IDs to `TEXT` with exactly-once stream settlement (`0053`), decoupled monetary budgets from `rate_limit.enabled`, enforced budget window widths, rejected budget-only soft throttle, added A2A reserve floors and STT actual-cost settlement, canonicalized model quotas, and bounded end-user caches/auto-provisioning/sessions.
  - Fixed single-attempt SSE streaming usage double-counting via `streamAccumulator.ResolveUsage` while preserving additive usage across mid-stream continuation attempts; isolated hedged attempt results with losing-attempt accounting; and prevented ambiguous retry/fallback dispatch on non-idempotent modalities.
  - Populated `Modality: domain.ModalityEmbedding` on `/v1/embeddings` spend persistence (`internal/server/handlers_inference.go`) and validated `response_format.type` (`""`, `"text"`, `"json_object"`, `"json_schema"`, requiring non-empty `json_schema`) in `internal/validation/validator.go` (`400 invalid_response_format`).
- **Contract Parity, Error Handling, RedisFabric & Batch Leases**:
  - Enforced single-value JSON decoding, proper `413` status mapping, transactional provisioning & fail-fast bootstrap, and stopped masking storage errors as `404`; fixed tri-state allowlist wire drift and bounded admin pagination (`limit`/`offset`).
  - Enabled `ContextTimeoutEnabled` and fallback transport deadlines on `RedisFabric` and hydrated `VirtualKeyID` identity when remote replicas claim durable batch leases.
- **Self-Provisioning Live E2E Infrastructure, Strict-Mode Parity & Async Batch Flake**:
  - Added [`scripts/with-live-deps.sh`](scripts/with-live-deps.sh) and wired `make test-postgres`, `make test-e2e-strict`, and `make test-ui-e2e` (plus GitHub Actions `e2e-live` and `ui-e2e` jobs) to reuse explicit `GATEWAY_POSTGRES_DSN`/`GATEWAY_REDIS_ADDR` or an active `make test-live-up` stack, and otherwise auto-start and cleanly tear down `deployments/docker-compose.test.yml` (preserving isolated `aigateway_ui_e2e` DB creation for Playwright UI E2E).
  - Consolidated `tests/e2e/` connection defaults and migration preflight into `tests/e2e/main_test.go`, closed silent skips under `GATEWAY_REQUIRE_LIVE_DEPS=1` in `tests/e2e/cluster_sync_test.go` and `tests/e2e/fault_tolerance_test.go`, aligned `internal/storage/postgres_pricing_live_test.go` with `livePostgresDSN()`, and replaced fixed sleeps in batch authorization and fixed-minute rate-limit tests with deterministic clocks and `require.Eventually` polling.
- **OTLP `DEBUG`/Health-Probe Log Flood, Vault Metric Naming & UI Accessibility**:
  - Wrapped `otelslog` in a level/sampling filter (`otel.logs.min_level`, default `info`) so `sdk/log.BatchProcessor.Enabled() == true` no longer leaks `DEBUG` logs and Kubernetes `/healthz`/`/readyz` probes to OTLP; renamed `vault_decrypt_failures_total` → `gateway.vault.decrypt_failures` and `vault_legacy_aad_fallback_total` → `gateway.vault.legacy_aad_fallback`; and removed the duplicate fail-open `tracing:` header merge in `internal/server/server.go`.
  - Changed `transition` to `transition-colors` on Playground action buttons (`web/src/views/PlaygroundView.tsx`) so toggling `disabled:opacity-40` passes `axe-core` WCAG AA `color-contrast` checks in `make test-ui-e2e`; rebuilt embedded UI assets in `internal/ui/dist/`.
- **Documentation, Agent Skills & Verification Script Parity**:
  - Reconciled all repository `.md` documentation, `AGENTS.md`, `CLAUDE.md`, and `.agents/` rules/skills/subsystem maps for `v0.4.0` (`124` OpenAPI paths, `235` embedded callable models, migrations `0001`–`0057`, `roll24h:v2` buckets, `gw:auth:key:v3` invalidation epoch keys, `internal/redaction`, OTLP 3-signal defaults, and `scripts/with-live-deps.sh`).
  - Upgraded `verify_tier0.sh` to enforce `go mod tidy -diff`, `cmd/catalog-sync -check`, `make release-gate-test`, `make ui-check-dist`, web typecheck/Vitest, OpenAPI/MCP specgen parity, incremental `golangci-lint`, and unstaged/staged `gitleaks protect` scanning.

### Documentation
- Noted the historical synthetic gitleaks fixture in commit `2d596687` without rewriting git history.

---

## [0.3.4] - 2026-11-30

> **Upgrade Notes**:
> - **No New Database Migrations**: Schema migrations remain at `47` ordered `*.up.sql` files numbered `0001`–`0048` (`0009` unused).
> - **Fail-Closed MCP Numeric DLP**: Unquoted JSON numeric PII (such as Luhn-valid payment card numbers) in MCP tool calls and results is now scanned across `block`, `audit`, and `redact` modes (coerced to valid redacted JSON strings when redacted), while unmatched 64-bit integers (`> 2^53`) preserve exact `json.Number` precision end-to-end.

### Security
- **Canonical Guardrail Action Severity Precedence (`block > redact > audit`)**:
  - Added `domain.GuardrailAction.Severity()` and `domain.PromoteGuardrailAction` and enforced them across `Engine`, toxicity checks, `StreamRedactor`, `Pipeline`, MCP outcome merging, and HTTP response headers (`setGuardrailActionHeader`), preventing lower-severity `audit` matches from downgrading earlier `redact` actions or clearing `ChatResult.GuardrailRedacted`.
- **Precision-Preserving MCP Scalar Leaf DLP & Guardrail Telemetry Parity**:
  - Updated `cloneJSONValueForLeafEditStrict` (`internal/guardrails/mcp.go`) and JSON-RPC decoding across MCP Hub and all transport drivers (`transport_stateful_streamable.go`, `adapter_2024_sse.go`, `transport_stdio.go`, `transport_openapi.go`) to use `dec.UseNumber()`, eliminating silent `float64` rounding of 64-bit integer IDs (`> 2^53`).
  - Extended built-in `Engine` and external driver `Pipeline` MCP scalar leaf traversal to scan `json.Number` leaves alongside `string` leaves so unquoted numeric PII and custom numeric `blocked_patterns` are caught in `block`, `audit`, and `redact` modes (replacing matched numeric leaves with valid JSON redacted strings while keeping unmatched numbers exact).
  - Wired `guardrail.triggered` audit logging and `X-Gateway-Guardrail-Action` / `X-Gateway-Output-Redacted` response header propagation (for single and batch JSON-RPC calls) across virtual (`/mcp`), scoped (`/mcp/{slug}`), and toolset (`/mcp/toolsets/{slug}`) MCP Hub routes.

### Fixed
- **OpenRouter `reasoning.enabled: false` Contract & Adapter**:
  - Added `enabled: boolean` to `OpenRouterReasoningConfig` in `docs/openapi/openrouter.openapi.yaml`, regenerated `internal/openapi/providers/openrouter_types.gen.go` via `make specgen`, and emitted `reasoning: {"enabled": false}` instead of `{"exclude": true}` when `reasoning_effort` is disabled so reasoning models actually stop generating and billing reasoning tokens.
- **OpenAI Model-Aware Disabled `reasoning_effort` Mapping**:
  - Excluded non-reasoning `-chat` variants (such as `gpt-5-chat-latest`) from `isReasoningModel` and mapped disabled `reasoning_effort` accurately by model family: `"none"` on `gpt-5.1`+ / `gpt-6`, `"minimal"` on base `gpt-5` / `gpt-5-mini` / `gpt-5-nano`, `"low"` on `o1`/`o3*`/`o4*` and `gpt-5.*-codex`, and omitted on non-reasoning models, `o1-mini`/`o1-preview`, and fixed-high `gpt-5*-pro`.
- **Google Gemini Non-Thinking Guard & `gemini-2.5-pro` Budget Floor**:
  - Added `supportsGeminiThinkingConfig` so non-thinking Gemini models (`gemini-2.0-*`, `gemini-1.5-*`) omit `thinkingConfig` cleanly on disabled `reasoning_effort` or `thinking_budget` overrides instead of failing with HTTP 400.
  - Clamped explicit `thinking_budget` values below `128` on mandatory-thinking `gemini-2.5-pro` to `128` while preserving `includeThoughts: false` when `thinking_budget == 0`, matching `reasoning_effort: "none"`.

### Documentation
- Added Gemini 2.5 small-`max_tokens` dynamic-thinking guidance (`WithThinkingBudget(0)` / `WithReasoningEffort("none")`) and MCP scalar leaf DLP / telemetry documentation across `docs/CONFIGURATION_GUIDE.md`, `docs/API_REFERENCE.md`, `docs/INTERNALS.md`, `docs/ARCHITECTURE.md`, `SECURITY.md`, and `CLAUDE.md`.
- Clarified the `47`-file migration count (`0001`–`0048`, excluding unused `0009`) across `docs/nodes/operations/upgrading.md`, `docs/TESTING.md`, `docs/CODEBASE_MAP.md`, and `docs/README.md`.

---

## [0.3.3] - 2026-11-30

> **Upgrade & SDK Migration Notes**:
> - **No New Database Migrations**: Schema migrations remain at `0001`–`0048`. All `migrations/*.up.sql` files are now embedded via `migrations.UpFS` so embedded `gateway.WithPostgres(dsn)` and `ai-gateway` auto-migrate reliably from any working directory.
> - **Multi-Tenant Cache Isolation**: Exact-match cache keys now unconditionally include `TeamID` and effective model allowlists (`allowedModelScope`), and custom non-`router/` Stage 1 Pre-Router aliases are recognized as virtual aliases in both exact and semantic cache scopes.
> - **Breaking Pre-1.0 Go SDK (`pkg/gateway`) Consolidation**: Every `internal/` type leak has been removed from `pkg/gateway`'s exported surface and replaced with pure public SDK types (enforced by an AST guard). See [the `v0.3.2` → `v0.3.3` upgrade guide](docs/nodes/operations/upgrading.md) for the exact before/after migration table.

### Security
- **Multi-Tenant Exact & Semantic Cache Isolation**:
  - Included `TeamID` unconditionally in `ResponseCache.ComputeKeyWithScope` so two teams inside the same organization never share cached responses on direct model aliases or identical prompts.
  - Bound caller `allowedModelScope` in both `ComputeKeyWithScope` and `computeSemanticScopeHash` across `/v1/chat/completions`, `/v1/messages`, and `/v1/responses`.
  - Added `GatewayServer.chatCacheModelScope` backed by `PreRouterRegistry.IsVirtualAlias` so custom virtual aliases registered via `WithPreRouterAlias` (without a `"router/"` prefix) receive allowlist-scoped cache keys.
- **Structure-Preserving Layer 0 MCP JSON Leaf Redaction & Guardrail Header Precedence**:
  - Refactored `guardrails.Engine.EvaluateMCPToolCall` and `EvaluateMCPToolResult` to evaluate and redact JSON string leaves via `extractEditableJSONStringLeavesStrict` / `applyLeafUpdates` instead of running raw-JSON substring replacement, preventing PEM multiline keys, escaped quotes, and unquoted JSON numeric fields (such as Luhn-matching credit-card numbers) from corrupting JSON syntax.
  - Added severity-ordered `X-Gateway-Guardrail-Action` header resolution (`block` > `redact` > `audit`) so downstream Layer 0/Layer 1 stages cannot overwrite a stricter earlier action, and added `X-Gateway-Output-Redacted` to `Access-Control-Expose-Headers`.

### Fixed
- **Google Gemini `thinking_budget: 0`, `json.Number`, & Thinking-Level Guards**:
  - Fixed `buildGeminiGenerationConfig` to set `includeThoughts: false` when `thinking_budget == 0`, skip conflicting `thinking_budget` overrides on Gemini 3.x/4.x models using `thinkingLevel`, and handle `json.Number` values in `asInt32` and `asFloat64` when `extra_body` is decoded via `UseNumber()`.
- **Cross-Provider `reasoning_effort: "none"` Parity**:
  - Added `domain.IsReasoningEffortDisabled` / `domain.HasActiveReasoningEffort` so `reasoning_effort: "none"` does not force reasoning-only deployment filtering in Stage 1/2 routers or reject non-reasoning models in validation.
  - Standardized `reasoning_effort: "none"` translation across Gemini (`thinkingBudget: 0` on 2.5 Flash, `128` on 2.5 Pro, `MINIMAL` on 3.x/4.x, `includeThoughts: false`), OpenAI (`"none"` on GPT-5/GPT-6, omitted on non-reasoning models), Anthropic (suppresses extended thinking), OpenRouter (`reasoning.exclude: true`), Groq (`"none"` on Qwen/DeepSeek/QwQ, minimum supported `"low"` on `openai/gpt-oss-*` which still emits a small number of reasoning tokens, omitted on non-reasoning models), and Ollama (`"none"`).
- **Embedded PostgreSQL Migrations (`migrations.UpFS`)**:
  - Added `migrations/embed.go` (`//go:embed *.up.sql`) and `storage.RunMigrationsFS` / `storage.RunMigrationsDirOrFS`, wired into both `gateway.WithPostgres(dsn)` (failing fast on error) and `cmd/gateway/main.go`.
- **Batch-Aware Deterministic Demo Embedding Mocks**:
  - Updated `WithDemoMocksIfEnvMissing()` OpenAI-compatible (`/embeddings`) and Gemini (`:embedContent` and `:batchEmbedContents`) demo mocks to decode single and batch inputs, respect requested `dimensions`/`outputDimensionality`, and return reproducible SHA-256-derived L2-normalized unit vectors.

### Added
- **Opt-In Local Quota Outage Fallback Configuration**:
  - Added `GATEWAY_RATE_LIMIT_FALLBACK_TO_LOCAL_ON_OUTAGE` (with `GATEWAY_RATELIMIT_FALLBACK_TO_LOCAL_ON_OUTAGE` alias) env parsing and embedded SDK `gateway.WithLocalQuotaFallback(bool)` (rejected in `WithRemote` mode) while keeping fail-closed `503` as the default.
- **SDK Provider Extra Params, Thinking Budget & Response Telemetry**:
  - Added `ChatRequest.ExtraParams`, `gateway.WithExtraParams(map[string]any)`, and `gateway.WithThinkingBudget(int)` request options.
  - Exposed `CacheType`, `CacheSimilarity`, `GuardrailAction`, `GuardrailRedacted`, and `PricingStatus` on `gateway.ChatResult` populated from `X-Gateway-*` response headers.
- **Typed SDK Admin CRUD Control-Plane Coverage**:
  - Added 16 pure public control-plane methods on `*gateway.Client`: `CreateOrganization`, `ListOrganizations`, `UpdateOrganization`, `CreateTeam`, `ListTeams`, `CreateUser`, `ListUsers`, `UpsertQuotaPolicy`, `ListQuotaPolicies`, `DeleteQuotaPolicy`, `SetOrgGuardrailPolicy`, `GetOrgGuardrailPolicy`, `UpsertEndUser`, `ListEndUsers`, `GetEndUser`, and `DeleteEndUser`.

### Changed (Breaking — Pre-1.0 Go SDK `pkg/gateway`)
- Eliminated all `internal/` package references from `pkg/gateway`'s exported Go API, replacing them with pure public types (`Identity`, `AuthError`, `NewAuthError`, `KeyRotatedSecretEvent`, `KeySecretSink`, `AuthzAction`, `OperatorIdentity`, `AuthzRequest`, `AuthzDecision`, `CustomAuthorizer`, `RequestOption func(*ChatRequest)`, `ChatResponse`, `ChatChoice`, `Tool`, `ToolFunction`, `ResponseFormat`, `CompletionRequest`, `CompletionResponse`, `MCPResponse`, `MCPRPCError`, `A2APart`, `A2AMessage`, `A2ATaskStatus`, `A2AArtifact`, `A2ATask`, `A2AMessageRequest`, `A2AMessageResponse`), removing legacy `internal/`-typed duplicate methods and the unused `SystemIdentity` struct. Added an AST-based zero-`internal/`-leak guard test in `pkg/gateway/public_api_surface_test.go`.

---

## [0.3.2] - 2026-11-30

> **Upgrade & Security Hardening Notes**:
> - **Upgrading from `v0.3.0`?** Because `v0.3.1` was superseded before tagging, upgrading directly from `v0.3.0` to `v0.3.2` also includes all `v0.3.1` changes below—run `ai-gateway -migrate-only` (or allow startup auto-migration) to apply migrations `0046`–`0048` (`0046_seed_openai_moderation_models`, `0047_kek_state`, `0048_model_pricing_history_modality`). Upgrading from `v0.3.1` requires **no new database migrations**.
> - **Scoped SDK Client Privilege Isolation**: `Client.WithKey(virtualKey)` clears any inherited `masterKey` so derived clients operate with least privilege (`403` on Admin APIs). Use `Client.WithAdminKey(adminKey)` when intentionally creating an admin-scoped borrowed client, and `Client.AdminKey()` to inspect the root client's admin credential.
> - **Ephemeral Embedded `MasterAdminKey`**: Embedded `gateway.New()` generates a 256-bit `crypto/rand` ephemeral admin key (`sk-gw-admin-<hex>`) by default instead of activating the well-known development default key. Pass `WithMasterAdminKey(...)`, `GATEWAY_MASTER_ADMIN_KEY`, or `WithConfigFile(...)` to pin a fixed admin key.
> - **Scoped Loopback SSRF Targets**: Localhost `ModelEntry` targets, fault simulators, and `WithDemoMocksIfEnvMissing()` now allowlist only their exact loopback `scheme://host:port` origins via `security.network.outbound_ssrf.allowed_loopback_targets` instead of enabling global private-network or plaintext HTTP egress. Explicit opt-in remains available via `WithAllowPrivateNetworks()`.
> - **Fail-Closed `WithRemote` Validation**: Combining `WithRemote` with `WithCustomAuthorizer`, `WithKeyRotationSecretSink`, `WithMasterAdminKey`, `WithRedis`, or `WithPostgres` now returns an initialization error instead of silently ignoring options.

### Security, Guardrail Pipeline, Routing & SDK Hardening

#### Security
- **SDK Privilege Isolation & Ephemeral Admin Key**:
  - Cleared `masterKey` inside `Client.WithKey(virtualKey)` and removed `masterKey` fallback on borrowed clients in `CallMCP`; added explicit `Client.WithAdminKey(adminKey)` and `Client.AdminKey()`.
  - Auto-generated a 256-bit `crypto/rand` ephemeral `MasterAdminKey` in embedded `gateway.New()` when no admin key is explicitly configured, and added `WithMasterAdminKey(key)`.
  - Escaped dynamic URL path parameters with `url.PathEscape` across `RevokeVirtualKey`, `SendA2AMessage`, `GetA2ATask`, `CancelA2ATask`, `SetA2AAgentKillSwitch`, and `SyncMCPTools`.
- **Stage 1 Pre-Router RBAC, CustomAuthorizer & A2A Authorization/Rate-Limit Parity**:
  - Re-authorized resolved Stage 1 Pre-Router and smart-alias target `ModelGroup` aliases at hop depth `0` in both synchronous (`executeChatGroupHop`) and streaming (`executeStreamGroupHop`) paths, failing closed immediately without traversing fallbacks of an unauthorized group.
  - Enforced `CustomAuthorizer` (`AuthzActionInference`) inside `checkFallbackModelQuota` across Stage 1 Pre-Router and cross-provider fallback hops so external OPA/Webhook policies denying a resolved target model cannot be bypassed.
  - Enforced `authorizeA2AEndpoint` (`RBAC.AuthorizeA2AAgent` + `CustomAuthorizer` `AuthzActionA2AInvoke`) inside `dispatchA2ACompatChat` (`model: "a2a/{slug}"`) and enforced Virtual Key RPM/TPM/concurrency admission across both the OpenAI-to-A2A bridge and direct A2A invocation handlers while preserving compatibility with budgeted keys.
- **Unified Guardrail Pipeline Coverage (Streaming, Multi-Tenant & MCP)**:
  - Executed Layer 1 `GuardrailPipeline` `post_call` drivers across all SSE streaming endpoints via bounded sliding-window and final-flush evaluation inside `streamGuardrailSession` (emitting structured `guardrail_output_blocked` SSE error frames on mid-stream block, applying `Modify` redactions prior to wire emission, and flushing buffered short-stream tails strictly before `finish_reason` chunks so blocked responses never emit `finish_reason: "stop"`).
  - Updated `Client.StreamChat` to parse and return mid-stream SSE `error` frames together with partial results instead of silently swallowing them.
  - Added `Pipeline.RegisterGlobalDefinition` so SDK `WithGuardrailScanner` applies globally across all organizations by default without PostgreSQL foreign-key conflicts, plus `WithGuardrailOrgID(orgID)` for single-tenant scoping.
  - Wired `GuardrailPipeline` into `mcp.Hub` (`EvaluateMCPToolCall` / `EvaluateMCPToolResult`) with batched string-leaf evaluation so Layer 1 scanners enforce `Block` and structure-preserving `Modify` redactions on MCP tool arguments and results.
  - Eliminated unchecked `len(texts)+len(images)` slice-capacity pre-allocation in `OpenAIModerationDriver.Evaluate`.
- **Scoped Loopback SSRF & Remote Option Validation**:
  - Added `security.network.outbound_ssrf.allowed_loopback_targets` (`scheme://loopback-host:port`) enforced in `network.Policy.ValidateURL`, `SafeResolver.LookupAndValidateAddress`, `DialContext`, and `dialer.Control`, scoping embedded localhost providers and demo mocks strictly to their configured origins and ports.
  - Rejected embedded-only options (`WithCustomAuthorizer`, `WithKeyRotationSecretSink`, `WithMasterAdminKey`, `WithRedis`, `WithPostgres`) when combined with `WithRemote`.

#### Fixed
- **Pre-Router Budget Estimation & Pre-Stream Routing Headers**:
  - Taught `resolveAliasBudgetModel` and `tokenBudgetUpperBound` to recognize registered Stage 1 Pre-Router virtual aliases (`router/<name>`) via `IntelligentRouter.PreRouters().IsVirtualAlias`, seeding bounds from active organization `ModelGroup`s while keeping unknown models fail-closed.
  - Added `router.WithRouteMetaObserver` invoked alongside deployment selection prior to first SSE chunk flush so `X-Gateway-Route-Reason`, `X-Gateway-Routing-Micros`, `X-Gateway-Deployment-Id`, and pre-stream retry/fallback/debug headers are emitted on streaming responses.
- **SDK Reliability, Demo Mocks & Dependency Maintenance**:
  - Added `WithRedis(addr)` and `WithPostgres(dsn)` SDK options, supported `GATEWAY_STORAGE_POSTGRES_DSN` / `GATEWAY_STORAGE_REDIS_*` environment variable aliases, and initialized configured storage in embedded `gateway.New()` without requiring `WithConfigFile`.
  - Replaced `http.DefaultClient` defaults in `gateway.New()` and `NewClient()` with a dedicated `*http.Client` configured with bounded dial, TLS handshake, response-header, and idle-connection timeouts while preserving streaming body reads (`Timeout: 0`).
  - Added spec-compliant Anthropic SSE streaming support to the embedded demo `mockClaude` server.
  - Encoded `A2AAgentConfig.Description` into canonical `agent_card_json` in `AddA2AAgent`, checked HTTP `2xx` status codes before decoding in `CallMCP` and `GetWellKnownAgentCard`, and canonicalized custom headers in `CallMCP`.
  - Migrated deprecated `nhooyr.io/websocket` to `github.com/coder/websocket`.

---

## [0.3.1] - 2026-11-29

> **Upgrade & Migration Notes (from `v0.3.0`)**:
> - **Database Migrations `0046`–`0048`**: Run `ai-gateway -migrate-only` (or allow startup auto-migration) before rolling new replicas. `0046_seed_openai_moderation_models` idempotently seeds `openai/omni-moderation-latest` and `openai/text-moderation-latest` at attested `0 µ$` pricing; `0047_kek_state` adds the authoritative `kek_state` singleton table for multi-replica KEK rotation coordination; `0048_model_pricing_history_modality` adds modality cost columns (`image_cost_micros_base`, `image_cost_micros_hd`, `audio_stt_cost_micros_per_second`, `audio_tts_cost_micros_per_1k_chars`) to `model_pricing_history`.
> - **Fail-Closed Multi-Replica KEK Rotation (`stage → dry-run → rotate → retire`)**: `POST /admin/v1/security/rotate-kek` performs a live staging pre-flight across all active replicas, returning `503 kek_staging_unverifiable` when Redis heartbeats cannot be verified and `409 kek_not_staged` when peers have not staged the new KEK (unless `force_unstaged: true` is explicitly passed and recorded under `security.kek.rotate.forced`), and supports `?dry_run=true`.
> - **Strict Admin JSON Decoding**: Safety-critical admin endpoints (`POST /admin/v1/a2a/agents/{id}/kill-switch`, `POST /admin/v1/quotas/temp-budget`, `PUT /admin/v1/mcp/spec`, `POST/PUT /admin/v1/catalogue/models*`, `POST /admin/v1/keys/{id}/rotate`, `POST /admin/v1/keys/{id}/block`) reject unknown JSON fields with `400 unknown_field` and typo suggestions (`server.admin_strict_json`: `"enforce"` | `"warn"` | `"off"`), with recursive nested unknown-field detection in `"warn"` mode.

### Production Reliability, HA Hardening & Protocol Parity (Migrations `0046`–`0048`)

#### Fixed
- **Attested Zero-Cost Pricing & Non-Destructive Catalogue Merge**:
  - `finops.EstimateTokenCostUpperBound` now allows attested `$0` rates (`pricing_provenance_source != ""`) while rejecting negative rates and guarding divide-by-zero; unknown/unrecorded models remain fail-closed.
  - Added shared `modelcatalog.MergeForUpsert` and defense-in-depth `UpsertGlobalModel` SQL/memory guards so `POST /admin/v1/catalogue/import` and `DiscoveryWorker.SyncNow` never overwrite operator-verified/custom pricing, capabilities, or `supported_operations` (and Ollama discovery defaults to verified `$0` with `[chat, completion]` operations).
  - Embedded curated `verified_overrides.json` with `https://` provenance URLs and effective dates, added `cmd/catalog-sync -check`, and exposed read-only `GET /admin/v1/catalogue/stale?days=N`.
- **Alias-Scoped Budget Bounds, Postgres Pricing Parity & Moderation/Audio Budgets**:
  - `resolveAliasBudgetModel` traverses a model group's active deployments and transitive fallbacks (cycle-safe, depth 3, 2 s TTL cache invalidated on routing changes) instead of falling back to global `catalogMax`, unblocking `$0` local fallback aliases under tight budgets.
  - Implemented real SQL queries for `PostgresRepository.GetGlobalModelPricingSummary` (2 s cached) and `ListModelPricingHistory`, and made `UpdateModelPricing` an atomic `pgx` transaction returning all DB errors before updating the memory cache.
  - Added `finops.EstimateModerationCostUpperBound` and `EstimateAudioSTTCostUpperBound`, removed blanket `rejectBudgetedUnsupported` from moderation and audio STT, and seeded OpenAI moderation models in migration `0046`.
- **Multi-Replica KEK Coordination, Control-Plane OIDC JIT & Admin API Safety**:
  - Added `auth.KEKProvider`, `KEKCoordinator` (fingerprint-only Redis heartbeats, pub/sub promotion, 5 s Postgres `kek_state` fallback poll, `/readyz` `503 kek_not_staged` when degraded), `?dry_run=true`, and `409 kek_not_staged` pre-flight on `POST /admin/v1/security/rotate-kek`.
  - Fixed first-time control-plane OIDC JWT authentication (`AuthenticateOperator`) to JIT-provision eligible operators when `auto_register: true` without requiring a prior data-plane warmup request.
  - Added strict JSON decoding with typo suggestions, ergonomic field aliases (`killed`/`is_killed`, `ttl_seconds`/`duration_seconds`, `protocol_version`/`active_protocol_version`), polymorphic `FallbackTarget` unmarshaling (string or object), and non-nil `[]` + `X-Gateway-MCP-Scope-Hint` on `/mcp-rest/tools/list`.
- **Agentic Protocol Parity**:
  - Added `X-Gateway-Tool-Execution: client|server`, `X-Gateway-MCP-Auto-Execute`, `goroute_extensions.tool_execution`, `mcp.tool_execution_default`, and `X-Gateway-MCP-Tools-Executed` / `X-Gateway-MCP-Rounds` headers so callers can opt out of server-side MCP execution and receive raw `tool_calls`.
  - Added canonical A2A v1.0 HTTP routes `POST /a2a/v1/agents/{agentSlug}/message:send` and `POST .../message:stream` (SSE), JSON-RPC aliases (`message/send`, `SendMessage`, `tasks/send`, `message/stream`, `SendStreamingMessage`), and gRPC `SendStreamingMessage`.
- **Custom Catalogue CRUD & Unpriced Spend Telemetry**:
  - Added `POST /admin/v1/catalogue/models`, `PUT /admin/v1/catalogue/models/{id}`, and `DELETE /admin/v1/catalogue/models/{id}` (soft-deprecate) with transactional `model_pricing_history` recording for all token and modality rates (`0048_model_pricing_history_modality`), and rejected non-empty bodies on `POST /admin/v1/catalogue/import` with `400 import_body_not_supported`.
  - Standardized PostgreSQL `23505` unique-constraint mapping (`internal/storage/pg_errors.go`, `internal/server/http_conflict.go`) with Memory-repo parity so duplicate slugs/tuples on organizations, MCP servers, A2A agents, and catalogue models always return clean `409 Conflict` without leaking raw `SQLSTATE` errors.
  - Fixed missing `PricingStatus` and `PricingProvenanceSource` propagation on `/v1/responses` (sync & stream), streaming `/v1/messages`, `/v1/batches`, and MCP tool spend events, and added `unpriced_by_reason` to `SpendSummary`.
- **Security, Streaming & Operator UI Parity**:
  - **Fail-Closed KEK Staging Verification**: `KEKCoordinator.CheckStaging` now sets `verified: false` / `all_staged: false` (`check_error: "replica_heartbeats_unavailable"`) when Redis `HGetAll` fails, returning `503 kek_staging_unverifiable` unless `force_unstaged: true` (audited as `security.kek.rotate.forced`).
  - **Attested Zero-Cost Admission**: Added `finops.attested_zero_cost_admission` (`"allow"` default | `"deny"`) so attested `$0` local/free models remain reachable via budget fallbacks or direct calls even when a caller's monetary budget is exhausted, while continuing to enforce RPM/TPM/concurrency quotas.
  - **Strict Optional Admin Decoders & Recursive Unknown-Field Warnings**: Added `decodeAdminJSONStrictOptional` on key rotation/block and cache invalidation routes (preserving empty-body ergonomics while rejecting typos with `400 unknown_field`), and replaced flat unknown-field detection with recursive `collectUnknownJSONPaths` (supporting nested structs, slices, and maps).
  - **Pre-Stream MCP Wire Headers & Multimodal Moderations**: Wired `onToolsExecuted` in `ToolLoopOrchestrator.ExecuteStreamLoop` to emit `X-Gateway-MCP-Tools-Executed` and `X-Gateway-MCP-Rounds` before flushing SSE status/body; added OpenAI multimodal moderation `input` (`text` + `image_url` with `https://` / `data:image/*` validation and accurate modality settlement).
  - **True Upstream A2A v1.0 SSE Streaming**: Added `RouterService.SendStreamingMessage` (`internal/a2a/streaming.go`) for incremental SSRF-guarded upstream SSE forwarding with `a2a.stream_idle_timeout`, `a2a.stream_max_duration`, `a2a.stream_outbound_guardrails` (`incremental|buffered`), `X-A2A-Stream-Mode: upstream|emulated`, 15 s heartbeats, and automatic emulated fallback across HTTP SSE, JSON-RPC, and gRPC.
  - **Operator Web UI `v0.3.1` Parity**: Wired `web/package.json` (`0.3.1`) into `Sidebar.tsx` via Vite `__APP_VERSION__` (and default binary version `v0.3.1`), added KEK dry-run staging pre-flight UI (`ConfigView`), lazy `Custom & Stale` catalogue tab (`ModelsView`), `unpriced_by_reason` breakdown (`FinOpsView`), and `X-Gateway-Tool-Execution` selector + MCP header inspector (`PlaygroundView`).
- **HA Operations, Accounting & Shared Storage**:
  - Extended attested `$0` admission (`finops.attested_zero_cost_admission`) to `POST /v1/batches` and per-item `acquireBatchItemQuota` so `$0` local/free batches admit cleanly under tight/exhausted monetary budgets while preserving RPM/TPM/concurrency and `batch_enqueued_token_limit`.
  - Fixed empty `SpendEvent.ResolvedModel` (`spend_by_model[""]`) on `/v1/audio/transcriptions`, `/v1/audio/speech`, and `/v1/moderations` by resolving from the winning deployment's `GlobalModel.ModelName` before falling back to the requested alias.
  - Updated `KEKCoordinator.Stop` to stop the heartbeat loop cleanly and deregister the replica's Redis heartbeat field on graceful shutdown so post-restart KEK dry-runs immediately report accurate live replica counts.
  - Added configurable `server.drain_delay` (`GATEWAY_SERVER_DRAIN_DELAY`, `0s`–`60s`, default `5s` in Helm chart) and `SetDraining(true)` → `/readyz` `503 server_draining` pre-shutdown drain window in `cmd/gateway/main.go`.
  - Added `created_at` to PostgreSQL `virtualKeySelectCols` / `virtualKeySelectColsAliased` and row scanners (`internal/storage/postgres_keys_access.go`) so `/v1/key/info` and `/admin/v1/keys` return accurate non-zero timestamps.
  - Added first-class `server.file_storage_dir` (`GATEWAY_FILE_STORAGE_DIR`, backwards-compatible with `GOROUTE_FILES_DIR`) and optional Helm `filesStorage` RWX PVC mount for cross-replica `/v1/files` and `/v1/batches` availability.

---

## [0.3.0] - 2026-11-29

> **Upgrade & Breaking Changes (from `v0.2.0`)**:
> - **Database Migrations `0043`–`0045`**: Run `ai-gateway -migrate-only` (or allow startup auto-migration) before rolling new replicas. `0043_seed_gemini_models` seeds baseline Google Gemini models with verified micro-dollar pricing; `0044_simplify_guardrails` consolidates guardrails (`guardrail_policies.blocked_patterns`, `guardrail_definitions.enabled`) and drops 5 deprecated guardrail tables; `0045_a2a_agent_is_public` adds `a2a_agents.is_public BOOLEAN NOT NULL DEFAULT FALSE`.
> - **Guardrails Core Surface Simplification (`0044`)**: 13 legacy/third-party guardrail drivers (`code_execution`, `content_filter`, `custom_code`, `decision_model`, `guardrails_ai`, `lakera_v2`, `llm_judge`, `mcp_security`, `pangea`, `presidio`, `tool_permission`, `tool_policy`, `router_lb`, `scanner`) and legacy binding/tool-policy/usage tables have been **removed** (reversible down migration included). Standardize external hooks on `generic_http` webhooks or `openai_moderation`.
> - **Fail-Closed A2A Discovery & Task Isolation (`0045`)**: Unauthenticated `GET /.well-known/agent-card.json` now serves only the generic hub card unless an agent explicitly opts in (`is_public: true`), and task routes enforce strict `task.AgentID == agent.ID` isolation (`404` on cross-agent access).
> - **OIDC SSO, Outbound Egress & Semantic Cache Hardening**: Browser OIDC login binds state to an `HttpOnly; Secure; SameSite=Lax` `goroute_sso_state` cookie, non-interactive outbound webhooks disable HTTP redirects (`http.ErrUseLastResponse`), runtime `os.environ/` expansion in `generic_http` guardrail configs is removed, and semantic cache keys bind `TeamID` while clamping `X-Gateway-Cache-Similarity` to the configured floor.

### Comprehensive Security Hardening & Operator Web UI Role-Aware Wiring (Migration `0045`)

#### Security
- **A2A Discovery Opt-In & Cross-Agent Task Isolation (`migrations/0045_a2a_agent_is_public.{up,down}.sql`, `internal/a2a/`, `internal/server/handlers_a2a.go`)**:
  - Added `a2a_agents.is_public BOOLEAN NOT NULL DEFAULT FALSE` (PostgreSQL + Memory parity) so unauthenticated `GET /.well-known/agent-card.json` serves only the generic gateway hub card unless a requested agent explicitly opts in (`is_public: true`), and protected `GatewayCardSigner` lazy key generation with a mutex to prevent concurrent data races.
  - Enforced strict `task.AgentID == agent.ID` ownership checks across `RouterService`, `StreamSubscriber` (failing closed with `404` on unknown agent slugs or empty `expectedAgentID`), `GRPCServer`, and `OpenAIBridge`.
- **OIDC SSO State Binding & Outbound Egress Hardening (`internal/server/handlers_sso.go`, `internal/security/network/`, `internal/auth/`, `internal/guardrails/drivers/`)**:
  - Bound browser OIDC login state to an `HttpOnly; Secure; SameSite=Lax` cookie (`goroute_sso_state`, cleared only after constant-time binding verification) and added a startup warning if `server.public_base_url` is unset when SSO is enabled.
  - Added `Policy.ValidateResolvedIP` to block non-loopback hostnames from DNS-resolving to loopback addresses when `allow_loopback_http` is enabled.
  - Added `network.NewNoRedirectHTTPClient` (`http.ErrUseLastResponse`) across all non-interactive outbound HTTP clients (Audit SIEM webhook, key rotation/expiry/lifecycle webhooks, external authorizer, OAuth2 token introspection, OIDC back-channel token exchange, guardrail webhook drivers, OAuth2/RFC8693 token exchange, soft budget notifier, Vault JWT JWKS, and A2A outbox), expanded cross-origin redirect stripping in `WrapCheckRedirect` to 11 sensitive headers, and propagated operator `BlockedIPs` + tight media timeouts (`15s`/`10s`) into Gemini's remote `mediaPolicy`/`mediaClient` (with `SetMediaPolicy` refreshing `mediaClient`).
- **Guardrails, MCP, Semantic Cache & Realtime Hardening (`internal/guardrails/`, `internal/mcp/`, `internal/cache/`, `internal/server/`)**:
  - Removed runtime `os.environ/` (`ResolveEnvValue`) expansion from `generic_http.go` (preserving startup YAML seeding), enforced server-generated `gr_*` IDs (with Memory duplicate-ID rejection), recursively rejected cleartext secrets (`api_key`, `bearer_token`, `cookie`, `x-auth-token`, `x-vault-token`, `proxy-authorization`, etc.) and validated outbound URLs (`url`, `endpoint`, `base_url`, `api_base`) across arbitrarily nested `config` and `secrets` objects/slices (with matching recursive `GET` response redaction), and bounded custom regex patterns (`64` count, `512` chars, `4096` NFA instructions, `1024`-entry bounded cache) with uncached dry-run simulation (`WithUncachedPatternCompilation`).
  - Made `mcp.AuthResolver.ResolveStrategy` strictly fail-closed via `&failingStrategy` on all `vault == nil`, BYOK/server `DecryptString` failures, missing `OAuth2Endpoint`, and malformed configs; validated and redacted `MCPServer.StaticHeaders` across API responses and audit logs; closed the two-step `stdio` → `streamable_http` MCP SSRF bypass (and rejected `stdio://` on non-`stdio` transports); enforced same-origin `event: endpoint` on MCP 2024 SSE; normalized `..` traversal and rejected userinfo in `MCPJWTSigner.validateAudience`; executed canonical resolved paths in `StdioTransport`; fixed RS256 `crypto.SHA256` card verification; and added in-memory anti-replay fallback for `MRTRManager`.
  - Clamped `X-Gateway-Cache-Similarity` to the configured `cache.semantic.similarity_threshold` floor and bound `TeamID` into semantic cache scope keys.
  - Bounded `/v1/realtime` session history to `256` messages / `4 MiB` (with evicted slot zeroing) and capped `GoRouteExtensions.Tags` at `64`; added `Cache-Control: no-store` on `/v1/self/*` & `/v1/key/info`, `Permissions-Policy` header, and `/admin/v1/config` Redis URL credential redaction.

#### Fixed
- **Operator Web UI Role-Aware RBAC, Break-Glass Login & Cache-Key Wiring (`web/src/`, `internal/ui/dist/`)**:
  - Migrated all React Query `queryKey` and `invalidateQueries` tuples across all views from raw `adminKey` to `sessionVersion`, eliminating raw credentials from query keys and fixing stale deployment, key-boost, and audit-log refreshes; added `http:`/`https:` validation on RP-Initiated Logout `end_session_url`.
  - Added fail-closed `usePermissions()` gating across all 15 Operator UI views (`org_viewer` strictly read-only while keeping Guardrails dry-run Simulator and Playground active; `team_admin` scoped to team-level key/member/project operations with no privileged role/Temp Budget/Org-wide 403 triggers).
  - Fixed Break-Glass login to authenticate via `GET /auth/me` first, fixed `AuthContext` `applyOrgs` so switching organizations never re-triggers mount bootstrap `/auth/me`, fixed `Allowlist3State` to emit JSON `null` for `inherit` on both create and edit, fixed `ModelsView` per-group deployment fetching and `reasoning_cost_micros_per_1m` display/history/invalidation, added A2A `is_public` toggle (with clean modal reset) and `Public`/`Private` discovery badge in `AgenticView`, and removed ignored `headers` from `rotateCredential`.

### Guardrails Core Surface Simplification (Migration `0044`)

#### Changed
- **Consolidated Guardrails Core Engine, Drivers & UI (`internal/guardrails/`, `migrations/0044_simplify_guardrails.{up,down}.sql`, `web/src/views/GuardrailsView.tsx`)**:
  - Standardized Guardrails around the built-in organization policy (`guardrail_policies`, adding `blocked_patterns TEXT[]` for regex/keyword blocking) and Vault-encrypted external guardrail definitions (`guardrail_definitions`, migrating `status` to `enabled BOOLEAN`) supporting `generic_http` webhooks and `openai_moderation` across `pre_call`, `post_call`, and `logging_only` hooks.
  - Preserved rolling-overlap SSE `StreamRedactor`, MCP tool-discovery poisoning caps & SHA-256 anti-rug-pull pinning, LLM tool-call argument scanning, A2A inbound/outbound filtering, and stateless `/admin/v1/organizations/{orgID}/guardrails/simulate` parity.
  - Consolidated the Operator Web UI into a single streamlined `GuardrailsView` (`511.91 KB` / `150.68 KB` gz total UI bundle), updated the Gateway OpenAPI contract (`docs/openapi/gateway.openapi.yaml` + `internal/openapi/gateway.gen.go`), and added production Docker `Suite12_GuardrailsAndSecurityPillars` (`tests/prod-docker/prod_e2e_guardrails_test.go`).

#### Removed
- **Pruned Legacy Guardrail Drivers, Tables & Sub-Tabs (`0044_simplify_guardrails`)**:
  - Dropped deprecated PostgreSQL tables (`guardrail_bindings`, `tool_policies`, `daily_guardrail_metrics`, `daily_guardrail_usage_units`, `spend_log_guardrails`) and `sensitive_route_target` columns, with a full reversible down migration (`0044_simplify_guardrails.down.sql`).
  - Removed 13 legacy/third-party guardrail drivers (`code_execution`, `content_filter`, `custom_code`, `decision_model`, `guardrails_ai`, `lakera_v2`, `llm_judge`, `mcp_security`, `pangea`, `presidio`, `tool_permission`, `tool_policy`, `router_lb`, `scanner`), legacy `internal/server/guardrails_http.go`, `internal/storage/{guardrail_metrics_store,tool_policy_store}.go`, and UI sub-tabs (`RegistryTab`, `SimulatorUsageTab`, `ToolPoliciesTab`).

### First-Class OpenAPI-First Google Gemini Provider (`gemini`, Migration `0043`)

#### Added
- **Google Gemini Provider (`internal/adapter/gemini/`, `docs/openapi/gemini.openapi.yaml`, `migrations/0043_seed_gemini_models.{up,down}.sql`)**:
  - Added official Discovery-derived OpenAPI 3.0.3 contract (`docs/openapi/gemini.openapi.yaml`) and `oapi-codegen` v2.8.0 generated wire DTOs (`internal/openapi/providers/gemini_types.gen.go`) covering `:generateContent`, `:streamGenerateContent?alt=sse`, `:embedContent`, `:batchEmbedContents`, `:countTokens`, and `/v1beta/models`.
  - Implemented native `internal/adapter/gemini` adapter supporting synchronous chat, SSE streaming (`?alt=sse`), thinking/reasoning parts (`thinkingConfig`, `thought: true` -> `reasoning_content`, exact `candidatesTokenCount + thoughtsTokenCount` micro-dollar accounting), function calling + `functionResponse` round-trips, structured outputs (`json_object` / `json_schema` via `responseJsonSchema`), multimodal `image_url` / `document` inputs with strict SSRF-guarded remote media fetches, single & batch embeddings, bounded paginated `ListModels`, header-only `x-goog-api-key` authentication, and W3C `traceparent` propagation.
  - Registered `domain.ProviderGemini` (`gemini`, `google`, `google_ai`, `google-ai`, `generativelanguage` aliases and bare `gemini-*` model parsing), `GEMINI_API_KEY` / `GOOGLE_API_KEY` zero-boilerplate bootstrap, non-OpenAI extra-parameter sanitization (`isOpenAIWireProvider`), `gemini_sentencepiece` tokenizer profile, Gemini `2.5`/`3.x`/`2.0` catalog generalizations, baseline verified micro-dollar seeds (`gemini-2.5-flash`, `gemini-2.5-pro`, `gemini-2.5-flash-lite`, `gemini-embedding-001`), SDK demo mock, and Operator Web UI support (`CredentialsView`, `ModelsView`, `Badge`).

#### Security
- **Cross-Origin Redirect, FinOps, Multi-Tenant & DoS Hardening (`internal/security/network/`, `internal/adapter/`, `internal/router/`, `internal/server/`, `internal/logger/`)**:
  - Stripped `x-goog-api-key` and `proxy-authorization` on cross-origin HTTP redirects in `network.WrapCheckRedirect`.
  - Added estimated-token (`estTokens`) billing fallback in `POST /v1/embeddings` when upstream omits `usageMetadata` (such as Gemini `:embedContent`/`:batchEmbedContents`), closing zero-cost budget/TPM bypasses.
  - Prevented untrusted data-plane model names for built-in catalog providers from polluting the shared cross-tenant `global_models` table or hijacking `<provider>/*` wildcard routing (`resolveDynamicProviderModel` / `pickWildcardProviderModel`).
  - Added `http.MaxBytesReader` body limits (`413 request_body_too_large`) across `/v1/embeddings` (10 MiB + 2,048-item global / 100-item Gemini batch caps), `/v1/messages`, `/v1/completions`, `/v1/tokenize`, `/v1/messages/count_tokens`, `/v1/moderations`, `/v1/batches`, `/v1/audio/speech`, `/v1/images/generations`, and key lifecycle mutations, plus strict string element validation for embedding/moderation input arrays.
  - Extended `authorizeCustomBaseURL` to require `platform_admin` whenever `allow_loopback_http` or `allow_insecure_http` is enabled.
  - Default-disabled Gemini `ExtraParams["cached_content"]` and `ExtraParams["safety_settings"]` passthrough (fail-closed opt-in with `^cachedContents/[A-Za-z0-9_-]{1,128}$` validation), bounded `thinking_budget` (`0..24576`), isolated remote media fetches behind a dedicated 15s strict-public-HTTPS client with per-request fan-out (`<= 8` parts, `<= 25 MiB` aggregate) and O(1)-memory base64 validation, enforced strict `[A-Za-z0-9._-]` model allowlist (rejecting AIP-136 `:`), bounds-checked `int32` casts & non-negative usage clamping, scrubbed upstream errors, and capped consecutive malformed SSE frames.
  - Unified reserved/hop-by-hop/auth/CRLF custom header filtering (`adapter.ApplySafeCustomHeaders`) across all 6 adapters (`openai`, `anthropic`, `groq`, `openrouter`, `ollama`, `gemini`) applied *before* vault auth headers, redacted `ProviderCredential.Headers` values to `"[REDACTED]"` in admin API responses and audit diffs, capped multi-line SSE event accumulation at 4 MiB (`sse.ErrEventTooLarge`), and added `?key=` / `x-goog-api-key` redaction patterns to `logger.ScrubSecrets`.

---

## [0.2.0] - 2026-11-25

> **Upgrade & Breaking Changes (from `v0.1.0`)**:
> - **Database Migration `0042_seed_ollama_models`**: Run `ai-gateway -migrate-only` (or allow startup auto-migration) to seed baseline local Ollama chat and embedding models (`0 µ$` default local cost).
> - **Pure OpenTelemetry (`OTLP/HTTP`) Only**: Prometheus `GET /metrics`, `deployments/prometheus/prometheus.yml`, and legacy `gw_*` / `gateway_*_total` metric names have been **removed**. Configure `otel:` (`OTEL_*` / `GATEWAY_OTEL_*`) to export Traces, Metrics (`gen_ai.*`, `gateway.*`), and opt-in Logs over OTLP/HTTP.
> - **Single-Backend Response Caching & Redis 8+**: Dual-tier L1+L2 Redis Lua epoch caching, raw SSE chunk-array stream caching, and `router.cache_aware_routing` have been **removed**. Configure `cache.type` as `"local"`, `"redis"`, or `"redis-semantic"` (requires Redis 8+ with RediSearch).
> - **Loopback Custom `BaseURL` RBAC Hardening**: `authorizeCustomBaseURL` now enforces `platform_admin` whenever `security.network.outbound_ssrf.allow_loopback_http` is enabled.

### First-Class OpenAPI-First Ollama Provider, Security Hardening & Production Verification

#### Added
- **Native OpenAPI-First Ollama Provider (`docs/openapi/ollama.openapi.yaml`, `internal/openapi/providers/ollama_types.gen.go`, `internal/adapter/ollama/`)**:
  - Added pinned OpenAPI 3.0.3 contract (`5` paths: `POST /v1/chat/completions`, `POST /v1/completions`, `POST /v1/embeddings`, `GET /api/tags`, `GET /v1/models`) and generated `Ollama*` wire DTOs via `make specgen` (`oapi-codegen@v2.8.0`).
  - Implemented `internal/adapter/ollama/` supporting sync & SSE streaming chat completions (`stream_options.include_usage`, tool calling, `json_schema` structured outputs, `reasoning_effort`, assistant prefill, prompt cache token metrics), sync & SSE streaming legacy text completions, batch vector embeddings, and primary `/api/tags` model discovery with automatic `/v1/models` fallback.
  - Added keyless local Ollama support (optional `api_key` strictly scoped to `provider == "ollama"` across adapter, `bootstrap.go`, `POST /admin/v1/credentials/validate`, and Operator Web UI `CredentialsView`), root & `/v1` base URL normalization, W3C `traceparent` propagation, and `OLLAMA_HOST`/`OLLAMA_BASE_URL`/`OLLAMA_API_KEY`/`OLLAMA_DEFAULT_MODEL` opt-in environment resolution.
  - Added paired idempotent PostgreSQL migration `0042_seed_ollama_models.{up,down}.sql` seeding `ollama/qwen2.5:0.5b` and `ollama/all-minilm:latest` at `0 µ$` default local cost (with matching memory repository seeds and `ProfileLlamaBPE` tokenization).
  - Wired Ollama across the Operator Web UI (`CredentialsView`, `ModelsView`, `Badge`, `types/index.ts`), embedded Go SDK demo mode (`pkg/gateway`), dual-node cluster E2E (`tests/e2e/ollama_provider_test.go`), Playwright UI E2E, and Tier 3c `make test-obs-prod-docker` (upgraded to 5-adapter W3C `traceparent` verification plus opt-in `SuiteO6_LiveRealOllamaOverTLS`).
  - Added reusable coding-agent runbook `.agents/skills/goroute-add-provider/` documenting GoRoute's OpenAPI-first provider onboarding architecture.

#### Security
- **Loopback Custom BaseURL RBAC Hardening (`internal/server/handlers_admin.go`)**: Extended `authorizeCustomBaseURL` to enforce `platform_admin` role whenever `security.network.outbound_ssrf.allow_loopback_http` is enabled (matching `allow_private_networks` and `allowed_private_cidrs`), preventing tenant `org_admin` actors from probing arbitrary loopback ports in multi-tenant deployments.
- **Ollama VRAM Eviction Protection (`internal/adapter/ollama/adapter.go`)**: Stripped caller-supplied `keep_alive` from `ExtraParams` in `marshalOllamaChatPayload` so untrusted callers cannot pass `keep_alive: 0` to force-evict shared models from GPU VRAM.
- **19-Capability Authorization Hardening & 9-Check CI Pipeline**: Enforced deterministic org-policy `403`s (`provider_not_subscribed`, `model_disabled_by_org_policy`), tri-state key issuance allowlists, `X-Gateway-Client-App` filtering, least-privilege `viewer` RBAC separation, uniform A2A authz & `CustomAuthorizer` checks, MCP/A2A admin audit diffs, expanded 2-replica Docker E2E matrix, and a 9-check CI pipeline (strict live E2E, Playwright UI E2E, Gitleaks, Docker build).

### OpenTelemetry (OTLP/HTTP) 3-Signal Observability Standardization

#### Added
- **Unified 3-Signal OpenTelemetry OTLP/HTTP Runtime (`internal/observability/otel.go`, `instruments.go`, `genai_spans.go`)**:
  - Standardized GoRoute telemetry export exclusively on pure-Go official OpenTelemetry OTLP/HTTP SDKs across **Traces** (`otlptracehttp`), **Metrics** (`otlpmetrichttp`), and opt-in post-scrub **Logs** (`otelslog` + `otlploghttp`), with every signal endpoint validated against `internal/security/network` outbound SSRF policies.
  - Adopted OpenTelemetry **GenAI Semantic Conventions** (`gen_ai.operation.name`, `gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.response.model`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.first_token` streaming event, `execute_tool` MCP spans, `invoke_agent` A2A spans, `cache.lookup` spans, and privacy-first `capture_content: false` default).
  - Standardized all OTLP metric names to pure OpenTelemetry dot-separated naming under `gen_ai.*` (`gen_ai.client.operation.duration`, `gen_ai.client.token.usage`, `gen_ai.server.time_to_first_token`) and `gateway.*` (`gateway.requests`, `gateway.cache.*`, `gateway.guardrail.*`, `gateway.mcp.requests`, `gateway.a2a.requests`, `gateway.finops.outbox.*`, `gateway.audit.siem.*`, `gateway.redis.circuit_breaker.state`, `gateway.deployment.healthy`, and non-STW `runtime/metrics` Go runtime gauges).
  - Added W3C `traceparent` propagation across all 5 OpenAPI-first provider adapters (`openai`, `anthropic`, `groq`, `openrouter`, `ollama`), fixed real `spanContext.TraceFlags()` formatting, and low-cardinality `chi` route-template span naming (`HTTP POST /v1/chat/completions`).
  - Added top-level `otel:` and `health:` configuration sections with full standard `OTEL_*` and `GATEWAY_OTEL_*` / `GATEWAY_AUDIT_SIEM_*` / `GATEWAY_HEALTH_PROBE_*` environment overrides, fail-closed `os.environ/` validation on `otel.headers` & `audit.siem_webhook.*`, and silent deprecated `tracing:` YAML alias compatibility.
  - Fixed tenant identity attribution (`org_id`, `team_id`, `virtual_key_id`, `key_prefix`) on HTTP access logs & spans, replaced lifetime Algorithm-R latency reservoir with a bounded 1,024-sample sliding window, replaced STW `runtime.ReadMemStats()` with lock-free `runtime/metrics`, wired `pkg/gateway.WithLogger` to global `logger.SetGlobal`, and surfaced live OTLP 3-signal status, FinOps outbox depth, SIEM webhook delivery stats, and Redis circuit-breaker state in `GET /admin/v1/observability/metrics` and Operator Web UI (`OverviewView` + `ConfigView`).
  - Added Tier 3c `make test-obs-prod-docker` 2-replica HA production Docker OTLP verification suite (`Suites O0–O5`) using a real `otel/opentelemetry-collector-contrib` instance writing traces, metrics, and logs JSONL alongside 4-adapter `traceparent` capture, HMAC-SHA256 SIEM webhook verification, and Redis circuit-breaker chaos testing.

#### Removed
- **Removed Prometheus Exposition & Non-OTLP Telemetry Dependencies**: Deleted `GET /metrics`, `metricsAuthMiddleware`, `Collector.PrometheusHandler()`, `deployments/prometheus/prometheus.yml`, legacy `gw_*` metric names (`gw_redis_cb_state`, `gw_routing_signal_degraded_total`), and the custom protobuf OTLP encoder (`internal/observability/metrics_otlp.go`). GoRoute `v0.1` LTS exports telemetry exclusively over standard OpenTelemetry OTLP/HTTP; external observability platforms integrate on top of OTLP/HTTP directly or via an OpenTelemetry Collector.

### Single-Backend Response Caching (`local` | `redis` | `redis-semantic`), Hardening & Operator Web UI Wiring

#### Added
- **Single-Backend Response Caching (`internal/cache/`)**:
  - Clean `Backend` / `SemanticBackend` abstraction selected via `cache.type`: `local` (bounded in-memory LRU with multi-replica Redis Pub/Sub admin invalidation broadcast), `redis` (direct Redis KV with mutex-safe Redis Cluster `SCAN`, batched `MGET`/pipeline model invalidation, and `UNLINK`), and `redis-semantic` (Redis 8+ RediSearch `FLOAT32` `COSINE` `HNSW`/`FLAT` vector similarity search with atomic `TxPipeline` `HSET`+`EXPIRE`, `FT.INFO` vector dimension validation, single-embed-per-miss vector reuse, and automatic self-healing index recreation after ephemeral Redis restarts).
  - Strict tenant, multi-turn, and parameter isolation: hex-hashed RediSearch `TAG` filters (`scope`, `org_id`, `model` including both resolved upstream model and requested `ModelGroup` alias), multimodal (`image_url`/`document`) and tool-call semantic bypass, prior-turn + `user` + `extra_params` semantic scope binding, `seed` cache eligibility (`temperature > 0`), `cache.semantic.max_messages: -1` unlimited mode, and rune-safe UTF-8 prompt truncation.
  - Optional dedicated cache Redis (`cache.redis_addr`/`redis_addrs`/`redis_master_name`/`redis_pass`/`redis_db`/`redis_tls` with TLS 1.2+ and `500ms` fail-open timeouts), fail-open `/readyz` `"cache_status": "ok" | "degraded"` reporting, default `cache.excluded_call_types: ["embedding"]`, and `max_l1_entries` preserved as a silent deprecated YAML alias for `max_entries`.
  - Unified `$0` (`cache_hit: true`) FinOps `spend_logs` audit records across all 5 cached endpoints (`/v1/chat/completions`, `/v1/messages`, `/v1/responses`, `/v1/completions`, `/v1/embeddings`) plus async internal semantic-cache embedding spend logging under `endpoint: "_internal/semantic_cache"`.
  - Backend-agnostic OTLP cache metrics (`gateway.cache.hits`, `gateway.cache.misses`, `gateway.cache.errors`, `gateway.cache.semantic_hits`, `gateway.cache.entries`, `gateway.cache.evictions`) and authoritative `Collector.SetCacheTelemetryProvider` parity on `GET /admin/v1/observability/metrics`.
  - Documented `X-Gateway-Cache`, `X-Gateway-Cache-Type`, and `X-Gateway-Cache-Similarity` headers in OpenAPI 3.1 (`docs/openapi/gateway.openapi.yaml`) and CORS `Access-Control-Expose-Headers`.
- **Operator Web UI Caching Wiring (`web/src/`, `internal/ui/dist/`)**:
  - `PlaygroundView`: `Stream SSE | JSON (Cacheable)` response mode toggle, collapsible **Cache Controls** (`Cache Mode`, `Seed`, `Semantic Similarity` override), token usage & cache telemetry display, and updated `curl`/Python/TypeScript/Go code exports.
  - `OverviewView`: Rich Response Cache KPI card showing active backend badge, semantic hits, local entry count, and degraded/error warnings; safe **Purge Cache** modal defaulting to `Current Organization` with `platform_admin`-gated Global scope and updated `"Invalidation revision"` copy.
  - `FinOpsView`: `All` / `Cache Hits` / `Semantic Cache` filter pills, `CACHE HIT` (`$0`) and `semantic cache` (`_internal/semantic_cache`) badges, endpoint search, and Inspector modal metadata.
- **Redis 8 & Production Docker Caching Verification (`deployments/cache-prod-test/`, `tests/cache-prod-docker/`)**:
  - Upgraded Docker Compose, Kubernetes, and CI Redis images to `redis:8-alpine`.
  - Added Tier 3b `make test-cache-prod-docker` 2-replica HA production Docker caching suite (`Suites C0–C6 + FLAT` + chaos fail-open & auto-recovery) and live Redis 8 integration tests (`tests/e2e/cache_semantic_test.go`).

#### Removed
- Removed dual-tier L1+L2 Redis Lua epoch response caching (`internal/cache/cache_epochs.go`, `internal/cache/response_cache_redis_test.go`).
- Removed raw SSE chunk-array streaming response caching (`internal/server/stream_cache_test.go` and per-handler chunk buffering; deferred to `v0.2` via canonical assembled-response replay).
- Removed `router.cache_aware_routing` (`QualityPreRouter` ↔ `ResponseCache` coupling; independent `router.prompt_cache_affinity` preserved) and the dead MCP `tools/call` cache hook.

---

## [0.1.0] - 2026-11-23

### Initial Baseline — OpenAPI-First AI Gateway, OIDC Federation, Multi-Release MCP Hub & A2A v1.0 Router

#### Added
- **Unified OpenAPI-First Data Plane & 4-Provider Inference Engine (`docs/openapi/gateway.openapi.yaml`, `internal/adapter/`, `cmd/specgen`)**:
  - OpenAI-compatible unified data plane (`/v1/chat/completions`, `/v1/responses`, `/v1/messages`, `/v1/completions`, `/v1/embeddings`, `/v1/moderations`, `/v1/images/*`, `/v1/audio/*`, `/v1/files`, `/v1/batches`, `/v1/realtime` WebSocket) across `127` OpenAPI 3.1.0 endpoints (`27` `/v1`, `88` `/admin/v1`, `8` `/auth`, `4` provider aliases).
  - Spec-generated provider adapters for **OpenAI**, **Anthropic Claude**, **Groq**, and **OpenRouter** with zero-buffer Server-Sent Events (SSE) streaming, reasoning token normalization, and provider parameter sanitization (`X-Gateway-Dropped-Params`).
- **6-Stage Intelligent Routing & Resilience Engine (`internal/router/`)**:
  - PreRouter model alias resolution, deployment candidate filter chain (health, region, tag, context window, modality, priority rank, deployment allowlist), priority-tier step-down, sliding-window health scoring, 3-state circuit breakers, UCB1 adaptive bandit routing, hedged request racing, session affinity pinning, distributed Redis slot leases, saturation fallbacks, and mid-stream SSE continuation.
- **Vendor-Neutral OIDC-Only Federation & 19-Feature Authorization Parity (`internal/auth/`, `migrations/0001`–`0041`)**:
  - Multi-issuer OIDC discovery and JWKS verification, Authorization Code + PKCE (`S256`) browser & CLI SSO, RP-Initiated Logout with encrypted `id_token_hint`, RFC 7662 token introspection / UserInfo, SCIM 2.0 user/group provisioning (`/scim/v2/*`), and emergency break-glass master admin key authentication.
  - Unified action-based authorization (`AuthAction`, `EvaluateAuthorization`), fail-closed `ExternalAuthorizer` (`auth.external_authorizer` HTTP/OPA webhook & `pkg/gateway.WithCustomAuthorizer` Go SDK hook), SSO group-to-role and group-to-team mappings (`group_role_mappings`), Access Groups covering models/MCP/A2A, and HMAC-signed SIEM audit webhook export (`audit.siem_webhook`) with keyset cursor pagination.
- **AES-256-GCM Envelope Encryption Vault, Virtual Keys & Secret Sinks (`internal/auth/vault.go`, `internal/auth/rotation.go`)**:
  - Per-credential DEK envelope encryption, zero-downtime rolling Master KEK rotation (`POST /admin/v1/security/rotate-kek` with `auth.previous_master_encryption_keys`), SHA-256 virtual key issuance (`sk-gw-...`), grace-period key rotation, expiry alert manager, self-service developer key APIs (`/v1/self/keys`), and transactional secret delivery sinks (`webhook`, `vault_kv2`, `aws_secrets_manager`).
- **Distributed Redis Lua Quota Engine & Integer Micro-Dollar FinOps (`internal/ratelimit/`, `internal/finops/`)**:
  - Multi-window sliding rate limits (RPM, TPM, ITPM, OTPM, RPD), descriptor-scoped quota policies (organization, team, project, user, virtual key, end-user, tag, session, MCP), PTU capacity fair-share scheduler, pre-execution budget leases, durable spend event outbox, and rolling 24-hour / periodic budget resets.
- **15-Driver Guardrail Pipeline & Sensitive Routing (`internal/guardrails/`)**:
  - Concurrent 3-phase (input, streaming chunk, output) guardrail evaluation across 15 built-in drivers (PII redaction, prompt injection, jailbreak, toxicity, secrets/credentials, code execution, topic blocklist, regex, schema validator, custom HTTP webhook, and `GuardrailActionRoute` sensitive route redirection).
- **Spec-Generated 5-Release MCP Virtual Hub (`cmd/mcpgen`, `internal/mcp/`)**:
  - Vendored YAML schemas and generated Go types/validators for all 5 official Model Context Protocol releases (`2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`, `2026-07-28`) with live runtime spec switching, stdio/SSE/StatefulStreamable HTTP transports, AEAD-encrypted multi-round tool resumption tokens (MRTR), SHA-256 tool schema pinning, and unconditional `ToolPolicy` / 3-state tool allowlist enforcement.
- **Linux Foundation A2A v1.0 Protocol Router & ReAct Orchestrator (`internal/a2a/`, `internal/orchestrator/`)**:
  - OpenAPI-first and Protobuf/gRPC A2A v1.0 task hub (`SendMessage`, `SendStreamingMessage`, `GetTask`, `ListTasks`, `CancelTask`, `SubscribeToTask`, push notifications, Agent Card discovery), outbound gRPC/JSON-RPC/REST bindings, retention pruning, emergency kill-switch controls, and multi-step ReAct agent orchestration.
- **Embedded React Operator Web UI, Go SDK & `goroute` Developer CLI (`web/`, `internal/ui/`, `pkg/gateway/`, `cmd/goroute/`)**:
  - Zero-Node runtime embedded React SPA (`/ui/`) with OIDC SSO + break-glass login, streaming Playground, Organizations/Teams/Projects/Access-Groups console, Virtual Keys, Provider Credentials, Models & Routing, FinOps & Quotas, Guardrails, Agentic Hub (MCP & A2A), and Configuration/Audit diff viewer.
  - Embeddable in-process Go SDK (`pkg/gateway`) and standalone developer CLI (`cmd/goroute`) with OIDC PKCE device login (`goroute login`, `goroute whoami`, `goroute models`, `goroute keys`, `goroute projects`).
- **Production Deployment Packaging & Verification Suites (`deployments/`, `tests/`)**:
  - Multi-arch Distroless `Dockerfile`, OCI Helm chart (`deployments/helm/goroute`), Kubernetes manifests (`deployments/k8s`), and 3-tier verification harness including unit/race suites, PostgreSQL 16 + Redis 7 E2E tests, Playwright Chromium UI E2E tests, and Keycloak 26 HA Docker production verification (`tests/prod-docker/`).
