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
| Unit tests with race detector | `go test -race -count=1 ./internal/... ./pkg/... ./cmd/...` |
| Focused package tests | `go test -race -count=1 ./internal/<pkg>/...` |
| Live PostgreSQL persistence tests | `make test-postgres` (requires PostgreSQL and Redis) |
| Strict live E2E tests (no skips) | `make test-e2e-strict` (requires PostgreSQL and Redis) |
| Headless Chromium UI E2E | `make test-ui-e2e` (requires PostgreSQL, Redis, Node.js, and Playwright Chromium) |
| Build gateway into ignored output directory | `go build -o bin/ai-gateway ./cmd/gateway` |
| Install UI dependencies | `make ui-install` |
| Build and synchronize UI assets | `make ui-build` |
| Check embedded UI asset parity | `make ui-check-dist` |
| Build release tarballs & Helm package | `make release-assets` |

`make release-check` runs `gofmt -w` through its `fmt` prerequisite, then vet, generation, unit tests, and E2E tests. It modifies files and requires PostgreSQL and Redis; inspect its prerequisites before running it on an existing worktree. `make ui-build` writes generated files under `internal/ui/dist/`.

## Release Invariants (v0.3.4)

- Route provider and tool egress through `internal/security/network`; validate custom `BaseURL` inputs via `adapter.ValidateAndResolveBaseURL`, isolate untrusted user media fetches behind `DefaultPublicMediaPolicy` (`mediaPolicy`/`mediaClient`), scope embedded localhost models/mocks strictly via `allowed_loopback_targets` (rejected in non-dev environments), and keep private-network preflight probes restricted to `platform_admin`.
- Preserve tenant identity, `(org_id, oidc_issuer, oidc_subject)` federated binding (`0034`, including the transaction-locked duplicate-subject rollback preflight), single-transaction SCIM group updates, `team_member_permissions` and `self_serve_budget_policy` enforcement, `team_admin` hierarchy boundaries (`0035`), tri-state JSON allowlist semantics (`null` = Inherit vs `[]` = Deny All via `optionalStringSlice` and explicit JSON tags without `,omitempty` on `IdentityContext`, `Team`, and `VirtualKey`), and fail-closed authorization across Stage 1 `PreRouter` resolved targets (`AllowedModels` + `CustomAuthorizer` at depth `0` and fallback hops), `DeploymentFilterChain`, operator roles, virtual keys, `CustomAuthenticator`, MCP tools, and A2A agents (including `a2a/{slug}` OpenAI bridge RBAC + RPM/TPM/concurrency admission).
- Keep `internal/router/` single-tier fast paths zero-alloc and preserve Stage 1 + Stage 2 non-embedding routing overhead within `< 500 µs` P99 in memory (`< 2 ms` with Redis pipelining). Graceful degradation is allowed only for adaptive routing signals and affinity caches (falling back to process-local state with `gateway.routing.signal_degraded` telemetry), while security/RBAC/quota checks remain fail-closed.
- Preserve lone-deployment circuit-breaker cooldown protection (minimum request volume & safety-net logic) alongside specialized fallback chains (`context_window_fallbacks`, `content_policy_fallbacks`, `fallback_targets`), PTU priority capacity sharing, and `PriorityScheduler` bounds.
- Keep accounting in integer micro-dollars, with integer pico-dollar intermediate arithmetic in `internal/finops`; never use floating point for cost or balance calculations.
- Keep provider credentials encrypted through the vault. Production validation must reject default admin, encryption, and JWT keys when either `ENV` or `GATEWAY_ENV` signals production.
- Preserve file-upload quotas and concurrency limits. Defaults are 5 GiB per organization and 8 concurrent uploads; zero disables the corresponding limit.
- Preserve durable spend delivery, idempotent Redis reconciliation, upper-bound budget reservations, lease renewal, `rolling_24h` `__init__:0` single-ZSET cold recovery from PostgreSQL (`503 quota_policy_unavailable` on history load failure), and budget-reset synchronization across multi-replica PostgreSQL/Redis deployments.
- Preserve streaming and MCP guardrail inspection and redaction, including canonical action severity precedence (`domain.PromoteGuardrailAction`: `block > redact > audit`), built-in `StreamRedactor` + external `post_call` sliding-window evaluation and `flushStreamGuardrailBeforeFinish` ordering, precision-preserving `json.Number` MCP scalar-leaf DLP, MCP `guardrail.triggered` audit logs and `X-Gateway-Guardrail-Action`/`X-Gateway-Output-Redacted` header parity (single and batch), fail-closed policy handling, `logging_only` behavior, pre-first-chunk `X-Gateway-Provider`/`X-Gateway-Model`/`X-Gateway-Route-Reason` emission via `WithRouteMetaObserver`, and CORS `Access-Control-Expose-Headers`.
- Treat OpenAPI and protocol specs as contract sources. `make specgen` validates OpenAPI/MCP/A2A specs, runs `cmd/mcpgen`, and enforces `/v1`, `/admin/v1`, and `/auth` route parity (`122` OpenAPI paths: `26` `/v1`, `84` `/admin/v1`, `8` `/auth`, plus `4` provider aliases); it does not verify `/scim/v2/*`, MCP, or A2A routes automatically.
- Keep `pkg/gateway` 100% pure public with zero `internal/` type leaks across its exported surface, permanently enforced by `TestPublicAPISurfaceHasNoInternalTypeLeaks` in `pkg/gateway/public_api_surface_test.go` (including least-privilege `WithKey`, explicit `WithAdminKey`/`AdminKey`, ephemeral default embedded `MasterAdminKey`/`WithMasterAdminKey`, `WithRedis`/`WithPostgres` backed by embedded `migrations.UpFS`, `WithLocalQuotaFallback`, global-by-default `WithGuardrailScanner`/`WithGuardrailOrgID`, fail-closed `WithRemote` validation, `WithExtraParams`, `WithThinkingBudget`, pure public `Identity`/`AuthError`/`CustomAuthenticator`/`CustomAuthorizer`/`KeySecretSink`/`MCPResponse`/`A2A*`, typed Admin CRUD helpers, `WithRoutingPlugin`, `WithPreRouter`, `WithPreRouterAlias`, `WithRoutingHints`, `ConnectRealtime`, modality/spend helpers, and bounded default `WithHTTPClient`), model pricing history append-only, and `internal/ui/dist/` strictly synced with `web/dist/` within the `<= 700 KB` / `<= 185 KB` gzip bundle budget.

## Scoped Rules & Skills

Shared repository rules and progressive-disclosure agent skills live in [`.agents/`](./.agents/README.md) ([`.agents/rules/`](./.agents/rules/) and [`.agents/skills/`](./.agents/skills/)). Optional machine-local overrides live in `.agents/local/`, `.agents/*.local.md`, and `.claude/` (gitignored and kept local only).

## Verification

- Run focused tests for changed packages; add race-tested repository checks when the change warrants them.
- Run `make specgen` after contract changes and review generated diffs.
- For `web/` changes, run `cd web && npm run typecheck`, `make ui-build`, `diff -rq web/dist internal/ui/dist`, and `go test ./internal/ui/...` (`make ui-check-dist` checks clean `git diff` against HEAD after committing).
- Run E2E tests only when PostgreSQL and Redis are available, and state which checks were run.
