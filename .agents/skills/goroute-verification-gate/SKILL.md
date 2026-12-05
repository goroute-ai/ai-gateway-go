---
name: goroute-verification-gate
description: >-
  Run GoRoute's multi-tier verification gates (formatting, static analysis, OpenAPI/MCP specgen, Web UI bundle parity, race unit/guardrails tests, and optional live Postgres/Redis/Playwright/Docker E2E).
  Use before committing, opening a pull request, or claiming a fix is complete.
  Do not use to run `make release-check` on a dirty worktree without checking prerequisites first: it requires live PostgreSQL/Redis and runs the strict E2E suite (formatting itself is read-only).
---

# GoRoute Multi-Tier Verification Gate

Choose the verification tier matching your change scope and available local services. Always report exact commands run and any skipped live-service checks.

## Tier 0 + Tier 1 (Always Run — No External Services Required)

Execute the bundled deterministic verification script:

```bash
bash .agents/skills/goroute-verification-gate/scripts/verify_tier0.sh
```

This script runs (checking formatting read-only; `make specgen` validates generated OpenAPI/MCP parity):
1. `gofmt -l .` (fails if any Go file is unformatted)
2. `go vet ./...` and `go mod tidy -diff`
3. `make specgen` + `git diff --exit-code internal/openapi internal/mcp/spec` parity check on generated OpenAPI/MCP outputs
4. `go run ./cmd/catalog-sync -check` (validates the 235-model embedded catalog & verified overrides)
5. `make ui-check-dist` unconditionally (plus `cd web && npm run typecheck && npm test` when `web/node_modules` is present)
6. `CGO_ENABLED=0 go build -trimpath -o /dev/null ./cmd/gateway` and `... ./cmd/goroute`
7. `go test -race -count=1 ./internal/... ./pkg/... ./cmd/... ./tests/guardrails/...`
8. `make release-gate-test` (read-only CI workflow, Compose, and Helm/K8s security hardening + `-validate-config` checks)
9. Optional incremental `golangci-lint --new-from-rev=origin/main` (if installed, matching CI) and `gitleaks protect` (unstaged + staged working-tree scan; use `make security-scan` for full `--no-git` scan)

Additional zero-external-service checks:
```bash
make lint           # pinned golangci-lint v2.15.0
make security-scan  # gitleaks detect --no-git
make test-security  # govulncheck (if installed) + TestSecurity
```

## Tier 1 Live Stack (PostgreSQL 16 + Redis 8 via Docker)

Run when modifying `migrations/`, `internal/storage/`, `internal/ratelimit/`, `internal/finops/`, `internal/auth/`, or `internal/router/`. Both targets auto-provision and cleanly tear down `deployments/docker-compose.test.yml` via `scripts/with-live-deps.sh` (or reuse `GATEWAY_POSTGRES_DSN`/`GATEWAY_REDIS_ADDR` or an active `make test-live-up` stack):

```bash
make test-postgres
make test-e2e-strict
```

*(Tip: for repeated iterative runs, start a persistent stack once with `make test-live-up`, run tests, and clean up with `make test-live-down`.)*

## Tier 2 Browser UI E2E (Playwright Chromium)

Run when modifying `web/`, `internal/ui/`, `/auth/*`, or `/admin/v1/*`. `make test-ui-e2e` auto-provisions Docker PostgreSQL 16 + Redis 8 via `scripts/with-live-deps.sh --preserve-dsn` (creating an isolated `aigateway_ui_e2e` DB) and checks CSP, console errors, and `axe-core` WCAG AA contrast:

```bash
make test-ui-e2e
```

## Tier 3 Production-Like HA Docker & Resilience Verification

Run when changing OIDC federation, Keycloak SSO, `cmd/goroute`, `ExternalAuthorizer`, `audit.siem_webhook`, caching, OTLP observability, TLS/SSRF production guards, or before cutting a release:

```bash
make test-prod-docker        # 2-replica Docker OIDC verification (Suites 1-6)
make test-cache-prod-docker  # 2-replica Docker caching (local, redis KV, redis-semantic HNSW & FLAT + chaos)
make test-obs-prod-docker    # 2-replica Docker OTLP observability (Suites O0-O9 + O6b)
make test-verify             # Orchestrated verification baseline (see make test-verify-* for load/chaos/dr/slo/k8s/ollama)
```
