# GoRoute AI Gateway — Testing & Verification Guide

GoRoute uses a 3-tier verification strategy spanning fast local static checks, in-memory `-race` package and live PostgreSQL/Redis E2E suites, and headless Chromium browser UI E2E verification.

---

## Prerequisites

| Tier | Required Local Tools / Services |
| :--- | :--- |
| **Tier 0 (Static, Contracts & Hygiene)** | Go `1.26+`, Node.js `22+` (`.nvmrc`), `gitleaks` |
| **Tier 1 (Unit `-race` & Live Postgres/Redis E2E)** | Go `1.26+`, Docker Compose (PostgreSQL 16 on `:15432`, Redis 8 on `:16379`) |
| **Tier 2 (Headless Chromium Operator Web UI)** | Go `1.26+`, Node.js `22+` (`.nvmrc`), Playwright Chromium (`tests/ui-e2e/`), Live Postgres + Redis |

---

## Tier 0 — Static Analysis, Contracts, UI Budget & Secret Hygiene

```bash
# Formatting (read-only check; use `gofmt -s -w <files>` to format)
test -z "$(gofmt -l .)"

# Go static analysis & full-repo Tier-A lint zero gate
make lint-tier-a

# Binary compilation
CGO_ENABLED=0 go build -o /dev/null ./cmd/gateway ./cmd/goroute

# OpenAPI 3.1/3.0 (10 specs), Multi-Release MCP YAML Schema (`cmd/mcpgen`), A2A v1.0 Protobuf SHA-256 & Architecture Matrix/ADRs
make specgen && git diff --exit-code -- internal/openapi/ internal/mcp/spec/

# Embedded model catalogue & curated verified_overrides.json integrity check
go run ./cmd/catalog-sync -check

# Operator Web UI OpenAPI TypeScript typegen freshness, typecheck, Vitest unit tests & bundle budget
(cd web && npm run gen:types && git diff --exit-code -- src/types/openapi.gen.ts && npx tsc --noEmit && npm test)
make ui-check-dist

# Full working-tree secret scanning (precision synthetic-fixture allowlists in .gitleaks.toml)
make security-scan
```

---

## Tier 1 — Unit Race Suites & Live PostgreSQL + Redis E2E

### In-Memory & Package Suites (`-race`)
Runs all unit, contract, architectural boundary, and security regression suites (including `internal/server/route_parity_test.go`, `internal/server/openapi_control_plane_contract_test.go`, `internal/storage/conformance_test.go`, `internal/admission/conservation_test.go`, `internal/controlplane/config_sanitizer_test.go`, `tests/guardrails/arch_boundaries_test.go`, and `tests/guardrails/complexity_budget_test.go`). CI enforces a `70.0%` handwritten statement coverage floor via `-coverpkg=./internal/...,./pkg/...,./cmd/...` excluding `*.gen.go`, `*.pb.go`, and `internal/mcp/spec/v*`:
```bash
go test -race -count=1 ./internal/... ./pkg/... ./cmd/... ./tests/guardrails/...
```

### Live PostgreSQL 16 + Redis 8 Strict Suites
`make test-postgres`, `make test-e2e-strict`, and `make test-ui-e2e` run through [`scripts/with-live-deps.sh`](../scripts/with-live-deps.sh), which sets `GATEWAY_REQUIRE_LIVE_DEPS=1` (zero live-dependency skips allowed) and handles container lifecycle automatically:

- **One-command cold start:** If PostgreSQL (`localhost:15432`) or Redis (`localhost:16379`) is not running and no explicit `GATEWAY_POSTGRES_DSN`/`GATEWAY_REDIS_ADDR` was supplied, `scripts/with-live-deps.sh` automatically boots `deployments/docker-compose.test.yml` (`up -d --wait`) and tears down only the services it started on exit (set `GATEWAY_KEEP_LIVE_DEPS=1` to keep them running, or `GATEWAY_AUTO_LIVE_DEPS=0` to disable auto-provisioning).
- **Pre-started stack / CI reuse:** If you start containers manually with `make test-live-up` (for faster iterative reruns) or supply explicit `GATEWAY_POSTGRES_DSN`/`GATEWAY_REDIS_ADDR` (such as GitHub Actions `services:` containers on `:5432`/`:6379`), `scripts/with-live-deps.sh` verifies readiness and reuses them without touching Docker.

```bash
# Direct one-command execution (auto-starts & tears down Postgres 16 + Redis 8 if not already up):
make test-postgres
make test-e2e-strict

# Or keep the stack running across multiple iterative runs:
make test-live-up
make test-postgres
make test-e2e-strict
make test-live-down
```

---

## Tier 2 — Headless Chromium Operator Web UI E2E

Playwright dependencies and specs live strictly isolated in [`tests/ui-e2e/`](../tests/ui-e2e) so [`web/`](../web) and its `700 KB` raw (`185 KB` gzipped) embedded bundle remain untouched:

```bash
# Auto-starts & cleans up ephemeral Postgres 16 + Redis 8 (or reuses an active `make test-live-up` stack):
make test-ui-e2e
```

[`tests/ui-e2e/run_ui_e2e.sh`](../tests/ui-e2e/run_ui_e2e.sh) builds the real gateway binary, launches a local mock OIDC IdP server (`mock_idp.mjs`), executes migrations, boots the gateway on `http://localhost:<PORT>`, and drives Chromium across [`operator_ui.spec.mjs`](../tests/ui-e2e/operator_ui.spec.mjs):
- Strict `/ui/` CSP (`script-src 'self'` and `style-src 'self'` without `'unsafe-inline'`, plus zero `securitypolicyviolation`, page, or console errors)
- OIDC-only LoginView (no password inputs, legacy `/auth/login` and `/auth/password` return 404/405), PKCE `S256` start redirect, full OIDC callback, and `org_admin` vs `platform_admin` RBAC
- Emergency Break-Glass Key tab (`GATEWAY_MASTER_ADMIN_KEY`) unlock and `/ui/cli` CLI device-approval flow
- `HttpOnly` `goroute_session` persistence across page reloads
- `KeysView` `llm_api` preset creation and manual grace-period key rotation badges
- `FinOpsView` -> `QuotasTab` per-model policy (`model_per_key`), `rolling_24h` budget window, `TempBudgetModal` persistence across reload, and `/auth/logout` session revocation
- `AgenticView` multi-release MCP protocol switching across `2024-11-05`..`2026-07-28`, persistence across reload, and `Register Upstream MCP Server` auto-transport selection
- Caching UI wiring across `OverviewView` (rich Response Cache card, org-scoped default Purge modal with `"Invalidation revision"` feedback), `PlaygroundView` (`JSON (Cacheable)` mode & `Cache Controls`), and `FinOpsView` (`All` / `Cache Hits` / `Semantic Cache` filter pills)

---

## Tier 3 — Production-Like Docker OIDC Verification (`make test-prod-docker`)

Runs an isolated production-topology Docker Compose stack (`deployments/prod-test/docker-compose.prod-test.yml`) featuring:
- 2× read-only non-root GoRoute AI Gateway replicas (`GATEWAY_ENV=production`, `enable_hsts: true`, fail-closed SSRF policy)
- Live Keycloak 26 production instance (`start` mode backed by PostgreSQL, `sslRequired: "all"`)
- Caddy TLS 1.3 reverse proxy terminating `https://gateway.prod.test` and `https://auth.prod.test` with an ephemeral test CA
- PostgreSQL 16 (TLS) and Redis 8 (`--requirepass`) on an isolated internal data network plus an SSRF trap service

```bash
make test-prod-docker
```

Executes Suites `1`–`9`, `5b`, `6b`, `7b`, `11` (plus opt-in Suite `10` when ephemeral `PROD_LIVE_*_API_KEY` env vars are provided in CI/local shell — never committed) and Suite `99`, covering all 19 enterprise authorization & access-control capabilities: startup fail-closed container checks, migrations `0039`/`0040`/`0041`, asymmetric JWT (`RS256`/`ES256`/`EdDSA`), expired/wrong-aud/forged JWT rejection, positive & negative `jwt_key_mappings`, RFC 7662 introspection, multi-replica SCIM/admin session revocation, `group_role_mappings` + `sync_roles_on_login`, full 7-role RBAC matrix (`platform_admin`..`viewer`), positive/negative `team_admin` & `team_member_permissions`, CSRF cookie enforcement, Org deactivation cutoff, self-service `/v1/self/keys` isolation, wildcard models + Org Model Policy & Org Provider Subscription gates, `Team ∩ Project ∩ Key` `allowed_deployments` & mandatory `allowed_routing_tags` across chat/responses/embeddings, Project `enforce_project_model_quota`, distributed Redis RPM/TPM/concurrency limits, multi-window `rolling_24h` & temporary budget boosts, multi-server `/mcp` Virtual Hub isolation, positive `allowed_mcp_tools`/`toolsets` enforcement, A2A `key_strict` isolation + emergency kill-switch, positive Unified Access Group & gated `ModelAccessGroup` + Dynamic `AccessGroupRule` grants, fail-closed `ExternalAuthorizer` (`deny_models`/`deny_tools`/`deny_agents`/`deny_paths` + 503 outage), Virtual Key endpoint allowlists/expiry/rotation grace window/revocation/delegation narrowing, filtered cursor audit logs & HMAC-signed `audit.siem_webhook` (including MCP/A2A admin mutations), `cmd/goroute` CLI E2E, SSRF/secret-scrubbing log scans, resilience (Keycloak outage stale-JWKS survival, Redis restart, live KEK rotation), and Playwright Chromium browser login + seamless Keycloak RP-Initiated Logout (`id_token_hint`).

See [AUTHORIZATION_AND_ACCESS_CONTROL.md](./AUTHORIZATION_AND_ACCESS_CONTROL.md) for the full 19-capability architectural reference and single-node `deployments/docker-compose.yml` smoke test instructions.

---

## Tier 3b — Production-Grade Docker Caching Verification (`make test-cache-prod-docker`)

Runs an isolated 2-replica production Docker stack (`deployments/cache-prod-test/docker-compose.cache-prod.yml`) featuring:
- 2× read-only non-root distroless GoRoute replicas (`GATEWAY_ENV=production`, `enable_hsts: true`, strict `https`-only outbound SSRF)
- Caddy TLS 1.3 load balancer (`https://gateway.prod.test:19443`, direct replica ports `:19444` & `:19445`)
- PostgreSQL 16 (TLS), primary `redis:8-alpine` (`redis-primary` for Auth L2, rate limits, budgets), and dedicated `redis:8-alpine` (`redis-cache` with `--maxmemory 128mb --maxmemory-policy volatile-lru` strictly for KV & RediSearch vector caching)

```bash
GATEWAY_TEST_GEMINI_API_KEY="<ephemeral-key>" make test-cache-prod-docker
```

Executes Suites `C0`–`C6` across all live cache modes (`local`, `redis`, `redis-semantic` `HNSW`, and `redis-semantic` `FLAT`) against live Gemini (`gemini-2.5-flash` + `gemini-embedding-001`), verifying fail-closed startup gates, LRU bounds, cross-replica KV & RediSearch vector hits (`FT.INFO`), dedicated vs primary Redis keyspace isolation, multi-tenant/scope isolation, strict AND admin invalidation, chaos fail-open survival & automatic recovery when `redis-cache` stops/restarts, 20-goroutine concurrency stress, PostgreSQL `$0` hit FinOps spend audit, Admin UI metrics snapshot parity, config secret redaction, and container log secret-leakage scanning.

---

## Tier 3c — Production-Grade Docker OTLP Observability Verification (`make test-obs-prod-docker`)

Runs an isolated 2-replica production Docker stack (`deployments/obs-prod-test/docker-compose.obs-prod.yml`) featuring:
- 2× read-only non-root distroless GoRoute replicas (`GATEWAY_ENV=production`, `enable_hsts: true`, strict `https`-only outbound SSRF, all 3 OTLP/HTTP signals enabled)
- Real `otel/opentelemetry-collector-contrib` instance writing OTLP JSONL for traces, metrics, and logs (`file` exporter)
- Caddy TLS 1.3 edge terminating `gateway.prod.test`, `otel.prod.test`, and `fixtures.prod.test`
- PostgreSQL 16 (TLS), Redis 8 (`--requirepass`), and deterministic HTTPS mock upstreams for all 6 adapters (`openai`, `anthropic`, `groq`, `openrouter`, `ollama`, `gemini`), MCP Streamable HTTP, A2A, and an HMAC-SHA256 SIEM audit webhook

```bash
make test-obs-prod-docker
# Or include live TLS Google Gemini verification (Suite O6):
OBS_LIVE_GEMINI_API_KEY="<ephemeral-key>" make test-obs-prod-docker
```

Executes Suites `O0`–`O9`: fail-closed startup rejection on unresolved `os.environ/` in `otel.headers` or per-signal `otel.traces.headers`, invalid sampler, unsupported `OTEL_EXPORTER_OTLP_PROTOCOL=grpc`, unsupported `OTEL_TRACES_EXPORTER=jaeger`, invalid `otel.logs.min_level`/`sample_ratio`; `otel.enabled=false` (`O0b`) and `OTEL_SDK_DISABLED=true` (`O0c`) zero-traffic verification; `404` on removed `/metrics`; GenAI semantic convention OTLP traces (`chat`, `embeddings`, `cache.lookup`, `guardrail.evaluate`, `execute_tool`, `invoke_agent`, `gen_ai.first_token`, standard `telemetry.sdk.*`/`service.instance.id`/`host.name` resources, zero prompt leakage); pure dot-separated `gen_ai.*` & `gateway.*` OTLP metrics (verifying absence of legacy `gw_*` and `vault_*_total` names); live Redis outage chaos (`gateway.redis.circuit_breaker.state` transitions `0` → `2`); post-scrub OTLP logs + JSON stdout correlation (`trace_id`, `span_id`, `org_id`, `virtual_key_id`, zero `/healthz` `DEBUG` probe leakage); 6-adapter outbound W3C `traceparent` propagation (`openai`, `anthropic`, `groq`, `openrouter`, `ollama`, `gemini`); HMAC-SHA256 SIEM webhook delivery + `/admin/v1/config` secret redaction; live OTel Collector outage chaos proving fail-open inference, sanitized `otel_export_errors` / `otel_export_last_error`, bounded rate-limited stdout logs (zero recursive log storm), and post-restart recovery (`SuiteO7`); canonical redaction canary sweep across `gsk_`, `?token=`, userinfo-only URLs, and SSNs (`SuiteO8`); live `OTEL_RESOURCE_ATTRIBUTES`, percent-encoded `OTEL_EXPORTER_OTLP_HEADERS`, and `OTEL_LOGS_EXPORTER=none` verification (`SuiteO9`); plus opt-in live TLS verification (`SuiteO6_LiveRealOllamaOverTLS` via `OBS_LIVE_OLLAMA_BASE_URL` and `SuiteO6b_LiveRealGeminiOverTLS` via `OBS_LIVE_GEMINI_API_KEY`).

Hermetic redaction fuzzing & ReDoS bounds (`go test -fuzz=FuzzScrubSecrets -fuzztime=5s ./internal/redaction/...`), hot-path logger benchmarks (`internal/logger/logger_bench_test.go`), and Operator UI OTLP badge unit tests (`web/src/views/OverviewView.test.tsx`) complement the live Docker suites.

---

## Extended Verification — Chaos, DR, Load, SLO & Kubernetes (`tests/verification/`)

[`tests/verification/run_verification.sh`](../tests/verification/run_verification.sh) orchestrates optional high-assurance verification phases built on the 2-replica TLS production Docker stack, isolated disaster-recovery Compose topologies, `promtool`, `kubeconform`, `kind`, and Dockerized Ollama. See [`tests/verification/README.md`](../tests/verification/README.md) for prerequisites, environment variables (`tests/verification/env.example`), and report artifact paths.

| Make Target | Runner Phase | What It Verifies |
| :--- | :--- | :--- |
| `make test-verify` | `baseline` | Tier 0 gate, catalogue check, `gitleaks`, `govulncheck`, distroless image build, Trivy scan, and `helm lint` |
| `make test-verify-live` | `preflight` + `functional` | Direct upstream credential preflight, 5-provider live contract & modality matrix, FinOps reconciliation, cache isolation/invalidation, streaming faults, SQL orphan audit, and container log secret scan |
| `make test-verify-matrix` | `matrix` | Standalone 5-provider live matrix: `response_format` (`json_object`/`json_schema` + invalid `400`), reasoning/thinking tokens, inline vision images, embeddings (`modality='embedding'`), and native `/v1/responses`, `/v1/messages`, `count_tokens`, `/v1/tokenize` routes |
| `make test-verify-load` | `load` | k6 `smoke`, `load`, `streaming`, `spike`, and `payload` scenarios (`VERIFY_INCLUDE_SOAK=1` to include `soak`) with p95/p99 summaries |
| `make test-verify-chaos` | `chaos` | Redis restart, PostgreSQL pause, single-replica `SIGKILL`, deterministic upstream faults, mid-stream `SIGKILL` recovery, spend outbox backpressure (`503`), poison outbox dead-letter quarantine, and SQL orphan audit |
| `make test-verify-dr` | `dr` | 6-node Redis 8 Cluster failover, Redis 8 Sentinel failover, PostgreSQL 16 `pg_dump`/`pg_restore` parity & streaming standby promotion, and zero-downtime rolling binary upgrade and rollback |
| `make test-verify-slo` | `slo` | `promtool check rules` and `promtool test rules` on `deployments/monitoring/prometheus-alerts.yaml`, plus a live 99.9% SLO burn-rate drill |
| `make test-verify-k8s` | `k8s` | `tests/release/helm_security_test.sh`, `kubeconform -strict` (default + opt-in destination-scoped OTLP `NetworkPolicy`), and a live `kind` cluster Helm install, pre-install migration Job, PDB, `kubectl rollout restart`, `helm upgrade`, and `helm rollback` under continuous in-cluster traffic |
| `make test-verify-ollama` | `ollama` | Dockerized `ollama/ollama:latest` (`qwen2.5:0.5b` + `all-minilm:latest`) + live Gemini driving `make test-obs-prod-docker` (`O0`–`O9` + `O6b` with zero skips) |
| `make test-verify-full` | `all` | Runs `baseline`, `preflight`, `functional`, `load`, and `chaos` sequentially |

---

## CI Service Image Pinning & Refresh Cadence

GitHub Actions service containers in `.github/workflows/ci.yml` (`e2e-live` and `ui-e2e`) pin `postgres:16-alpine` and `redis:8-alpine` by immutable multi-arch OCI index digest (`@sha256:...`) to prevent silent floating-tag drift in CI.

Refresh the pinned digests on a **quarterly** cadence (or immediately for upstream PostgreSQL/Redis security advisories) via a reviewed PR:

```bash
bash scripts/refresh-ci-service-images.sh
make release-gate-test
```
