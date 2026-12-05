# GoRoute AI Gateway — Claude Code Instructions

Shared repository guidance:

@AGENTS.md

Use [the codebase map](docs/CODEBASE_MAP.md) to find implementation, tests, and sources of truth. Treat runtime code and tests as authoritative when documentation differs.

## Common Commands

| Task | Command |
| --- | --- |
| Check Go formatting | `gofmt -l .` |
| Static analysis | `go vet ./...` |
| Generate and validate API contracts | `make specgen` |
| Validate embedded model catalog (235 models) | `go run ./cmd/catalog-sync -check` |
| Unit & guardrail tests with race detector | `go test -race -count=1 ./internal/... ./pkg/... ./cmd/... ./tests/guardrails/...` |
| Focused package tests | `go test -race -count=1 ./internal/<pkg>/...` |
| Live PostgreSQL persistence tests | `make test-postgres` (auto-provisions Docker PostgreSQL 16 + Redis 8 via `scripts/with-live-deps.sh`, or reuses explicit env / `make test-live-up`) |
| Strict live E2E tests (no skips) | `make test-e2e-strict` (auto-provisions Docker PostgreSQL 16 + Redis 8 via `scripts/with-live-deps.sh`) |
| Headless Chromium UI E2E | `make test-ui-e2e` (auto-provisions Docker PostgreSQL + Redis; requires Node.js and Playwright Chromium) |
| Production Docker verification suites | `make test-prod-docker`, `make test-cache-prod-docker`, `make test-obs-prod-docker`, `make test-verify` |
| Release workflow & Compose/Helm security gates | `make release-gate-test` |
| Lint & secret scan | `make lint` (`golangci-lint v2.15.0`), `make security-scan` (`gitleaks --no-git`) |
| Build gateway into ignored output directory | `go build -o bin/ai-gateway ./cmd/gateway` |
| Install UI dependencies | `make ui-install` |
| Web UI typecheck & Vitest unit tests | `cd web && npm run typecheck && npm test` |
| Build and synchronize UI assets | `make ui-build` |
| Check embedded UI asset parity & budget | `make ui-check-dist` |
| Build release tarballs & Helm package | `make release-assets` |

`make release-check` runs `vet`, `specgen` (which may rewrite drifted contract files), `ui-check-dist`, unit/guardrail/cmd tests, `test-e2e-strict` (requiring live PostgreSQL and Redis), read-only `gofmt -l .`, `go mod tidy -diff`, `catalog-sync -check`, and web typecheck/budget checks. Prefer narrower checks on a dirty worktree. `make ui-build` writes generated files under `internal/ui/dist/`.

## Release Invariants (v0.4.0)

- Route provider, OTLP exporter, SIEM webhook, and tool egress through `internal/security/network`; validate custom `BaseURL` inputs via `adapter.ValidateAndResolveBaseURL`, isolate untrusted user media fetches behind `DefaultPublicMediaPolicy` (`mediaPolicy`/`mediaClient`), block IPv6/NAT64/6to4/Teredo embedded-IPv4 metadata SSRF, scope embedded localhost models/mocks strictly via `allowed_loopback_targets` (rejected in non-dev environments), and keep private-network preflight probes restricted to `platform_admin`.
- Preserve tenant identity, `(org_id, oidc_issuer, oidc_subject)` federated binding (`0034`, including the transaction-locked duplicate-subject rollback preflight), tenant-scoped email/JWT uniqueness (`0051`), transactional auth invalidation (`0049`, `gw:auth:key:v3:<cache_epoch>:<hash>`), single-transaction SCIM group updates with `platform_admin` ceiling, `team_member_permissions` and `self_serve_budget_policy` enforcement, `team_admin` hierarchy boundaries (`0035`), tri-state JSON allowlist semantics (`null` = Inherit vs `[]` = Deny All via `optionalStringSlice` and explicit JSON tags without `,omitempty` on `IdentityContext`, `Team`, `Project`, and `VirtualKey`), and fail-closed authorization across Stage 1 `PreRouter` resolved targets (`AllowedModels` + `CustomAuthorizer` at depth `0` and fallback hops), `FilterPipeline`, operator roles, virtual keys, `CustomAuthenticator`, MCP tools, and A2A agents (including `a2a/{slug}` OpenAI bridge RBAC + RPM/TPM/concurrency admission).
- Keep `internal/router/` single-tier fast paths zero-alloc and preserve Stage 1 + Stage 2 non-embedding routing overhead within `< 500 µs` P99 in memory (`< 2 ms` with Redis pipelining). Graceful degradation is allowed only for adaptive routing signals and affinity caches (falling back to process-local state with `gateway.routing.signal_degraded` telemetry), while security/RBAC/quota checks remain fail-closed.
- Preserve lone-deployment circuit-breaker cooldown protection (minimum request volume & safety-net logic) alongside specialized fallback chains (`context_window_fallbacks`, `content_policy_fallbacks`, `fallback_targets`), PTU priority capacity sharing, `PriorityScheduler` bounds, and `orchestrator.max_spend_micros` enforcement.
- Keep accounting in integer micro-dollars, with integer pico-dollar intermediate arithmetic in `internal/finops`; never use floating point for cost or balance calculations.
- Keep provider credentials, staged rotation keys, operator `id_token` metadata, and `MCPServer.StaticHeaders` encrypted through the Vault with AAD binding (`security.vault.allow_legacy_aad_fallback: false` default) and HKDF-SHA256 MCP cache HMAC key derivation. `config.Default()` has zero hardcoded `master_admin_key`, `master_encryption_key`, or `postgres_dsn`; retired default keys are rejected across all environments, and non-dev environments enforce secret entropy/distinctness, verified PostgreSQL TLS, storage & cache Redis TLS, `discovery.auto_approve: false`, global `HostAllowlistMiddleware`, fail-closed CLI login origins, omitted `storage_path` on `/v1/files`, sanitized `/readyz` & HTTP 500 errors via `internal/redaction`, and `-validate-config`. Telemetry is pure OTLP/HTTP 3-signal export with default-on severity-filtered logs (`otel.logs.min_level: info`) and dot-separated `gateway.*` metrics (Prometheus `/metrics` removed).
- Preserve file-upload quotas and concurrency limits. Defaults are 5 GiB per organization and 8 concurrent uploads; zero disables the corresponding limit.
- Preserve durable spend delivery (`spend_event_outbox` + O(1) `outbox_capacity_gauges` `0054`), durable stream accounting (`0050`), quota reservation recovery (`0052`), exact-once stream settlement (`0053`), durable leased SIEM audit outbox (`0055`) and batch workers (`0056`), pricing uniqueness & batched ledger retention (`0057`), idempotent Redis reconciliation, upper-bound budget reservations, lease renewal, 288-bucket 5-minute `rolling_24h` Redis Hash (`roll24h:v2`) cold recovery from PostgreSQL (`503 quota_policy_unavailable` on history load failure), and budget-reset epoch isolation across multi-replica PostgreSQL/Redis deployments.
- Preserve streaming and MCP guardrail inspection and redaction, including canonical action severity precedence (`domain.PromoteGuardrailAction`: `block > redact > audit`), built-in `StreamRedactor` + external `post_call` sliding-window evaluation and `flushStreamGuardrailBeforeFinish` ordering, precision-preserving `json.Number` MCP scalar-leaf DLP, MCP `guardrail.triggered` audit logs and `X-Gateway-Guardrail-Action`/`X-Gateway-Output-Redacted` header parity (single and batch), bounded `blocked_keywords`, fail-closed ambiguous `generic_http` / `openai_moderation` handling, `logging_only` behavior, pre-first-chunk `X-Gateway-Provider`/`X-Gateway-Model`/`X-Gateway-Route-Reason` emission via `WithRouteMetaObserver`, and CORS `Access-Control-Expose-Headers`.
- Treat OpenAPI and protocol specs as contract sources. `make specgen` validates OpenAPI/MCP/A2A specs, runs `cmd/mcpgen`, and enforces `/v1`, `/admin/v1`, `/auth`, `/openai/v1`, and `/anthropic/v1` route parity (`124` OpenAPI paths: `27` `/v1`, `84` `/admin/v1`, `9` `/auth`, plus `4` provider aliases); it does not verify `/scim/v2/*`, MCP, or A2A routes automatically.
- Keep `pkg/gateway` 100% pure public with zero `internal/` type leaks across its exported surface, permanently enforced by `TestPublicAPISurfaceHasNoInternalTypeLeaks` in `pkg/gateway/public_api_surface_test.go` (including least-privilege `WithKey`, explicit `WithAdminKey`/`AdminKey()`, ephemeral default embedded admin/encryption keys in memory-only dev mode, fail-closed `"production"` default for `WithPostgres`, `WithEnvironment`/`WithMasterAdminKey`/`WithMasterEncryptionKey`/`WithSessionSecret`, `WithRedis`/`WithPostgres` backed by embedded `migrations.UpFS`, `WithLocalQuotaFallback`, `WithLogger` `ContextHandler` wrapping, `WithRemote` global-logger isolation and fail-closed validation, global-by-default `WithGuardrailScanner`/`WithGuardrailOrgID`, `WithExtraParams`, `WithThinkingBudget`, pure public `Identity`/`AuthError`/`CustomAuthenticator`/`CustomAuthorizer`/`KeySecretSink`/`MCPResponse`/`A2A*`, typed Admin CRUD helpers, streaming file transfers, `WithRoutingPlugin`/`WithPreRouter`/`WithPreRouterAlias`/`WithRoutingHints`, `ConnectRealtime`, modality/spend helpers, and bounded default `WithHTTPClient`), model pricing history append-only, and `internal/ui/dist/` strictly synced with `web/dist/` within the `<= 700 KB` / `<= 185 KB` gzip bundle budget.

## Scoped Rules & Skills

Shared repository rules and progressive-disclosure agent skills live in [`.agents/`](./.agents/README.md) ([`.agents/rules/`](./.agents/rules/) and [`.agents/skills/`](./.agents/skills/)). Optional machine-local overrides live in `.agents/local/`, `.agents/*.local.md`, and `.claude/` (gitignored and kept local only).

## Verification

- Run focused tests for changed packages; add race-tested repository checks when the change warrants them.
- Run `make specgen` after contract changes and review generated diffs.
- For `web/` changes, run `cd web && npm run typecheck && npm test`, `make ui-build`, `make ui-check-dist` (verifies `diff -rq web/dist internal/ui/dist` and `check-budget.mjs`), and `go test -race -count=1 ./internal/ui/...`.
- Live E2E (`make test-postgres`, `make test-e2e-strict`, `make test-ui-e2e`) auto-provisions Docker PostgreSQL 16 + Redis 8 via `scripts/with-live-deps.sh` (or reuses explicit env vars); always state which checks were run and which were skipped.
