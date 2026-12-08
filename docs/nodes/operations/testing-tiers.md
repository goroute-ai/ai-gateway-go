---
id: operations-testing-tiers
title: Multi-Tier Testing Strategy (Tier 0 Static, Tier 1 Race/Live, Tier 2 UI E2E)
kind: guide
hub: operations
summary: Local and CI testing tiers covering formatting, Tier-A lint, specgen, UI budgets, gitleaks, -race unit/guardrail suites, strict PostgreSQL/Redis live E2E, and Playwright Chromium UI E2E.
code_paths:
  - Makefile
  - scripts/with-live-deps.sh
  - deployments/docker-compose.test.yml
  - tests/ui-e2e/run_ui_e2e.sh
  - .github/workflows/ci.yml
tests:
  - tests/guardrails/arch_boundaries_test.go
  - tests/guardrails/complexity_budget_test.go
  - internal/storage/conformance_test.go
  - internal/storage/postgres_adopt_baseline_live_test.go
  - internal/router/goleak_test.go
  - internal/server/goleak_test.go
  - tests/ui-e2e/operator_ui.spec.mjs
depends_on:
  - platform-system-topology
related:
  - operations-verification-chaos-dr
  - operations-development-standards
  - protocols-operator-web-ui
  - platform-architecture-status
rules:
  - AGENTS.md
  - .agents/rules/50-testing.md
skills:
  - goroute-verification-gate
  - goroute-operator-ui
source_of_truth:
  - Makefile
  - scripts/with-live-deps.sh
  - .github/workflows/ci.yml
---

# Multi-Tier Testing Strategy (Tier 0, Tier 1, Tier 2)

GoRoute enforces progressive verification across fast static/contract checks (Tier 0), in-memory `-race` + strict live PostgreSQL/Redis E2E (Tier 1), and headless Chromium browser E2E (Tier 2).

## Prerequisites

- **Tier 0:** Go `1.26+`, Node.js `22+` (`.nvmrc`), `golangci-lint`, `gitleaks`, and `semgrep` (or Docker for `make security-pr`).
- **Tier 1:** Go `1.26+`, Docker Compose (`postgres:16-alpine` on `:15432`, `redis:8-alpine` on `:16379`).
- **Tier 2:** Go `1.26+`, Node.js `22+`, Playwright Chromium (`tests/ui-e2e/`), live PostgreSQL + Redis.

## Tier 0 — Static Analysis, Contracts, UI Budget & Secret Hygiene

```bash
test -z "$(gofmt -l .)"
make lint-tier-a
CGO_ENABLED=0 go build -o /dev/null ./cmd/gateway ./cmd/goroute
make specgen && git diff --exit-code -- internal/openapi/ internal/mcp/spec/ docs/graph.json docs/graph.md .claude/
make test-agent-tools && make nav ARGS="--file internal/router/reliability.go" >/dev/null
go run ./cmd/catalog-sync -check
(cd web && npm run gen:types && git diff --exit-code -- src/types/openapi.gen.ts && npx tsc --noEmit && npm run lint -- --quiet && npm test)
make ui-check-dist
make security-scan
make security-pr
```

## Tier 1 — Unit Race Suites & Strict Live PostgreSQL/Redis E2E

- **In-Memory & Guardrail Suites (`-race`):** Runs all unit, OpenAPI/route parity, storage conformance, admission conservation, architectural boundary (`tests/guardrails/arch_boundaries_test.go`), and cyclomatic complexity ratchet (`complexity_budget_test.go`) tests. `internal/router` and `internal/server` enforce zero-suppression `goleak.VerifyTestMain(m)` goroutine-leak checks on every `-race` run. CI enforces a `>= 70.0%` handwritten statement coverage floor (excluding `*.gen.go`, `*.pb.go`, and `internal/mcp/spec/v*`):
  ```bash
  go test -race -count=1 ./internal/... ./pkg/... ./cmd/... ./tests/guardrails/...
  ```
- **Live PostgreSQL 16 + Redis 8 Strict Suites (`scripts/with-live-deps.sh`):** `make test-postgres` (including live `TestPostgres_AdoptBaseline_*` `v0.4.0` cutover, savepoint diff, and `static_manifest` parity tests) and `make test-e2e-strict` enforce `GATEWAY_REQUIRE_LIVE_DEPS=1` (zero skips allowed). If local Postgres/Redis are not running and no explicit DSN is supplied, `with-live-deps.sh` automatically boots `deployments/docker-compose.test.yml` and tears down only what it started (or reuse an active stack via `make test-live-up` / `make test-live-down`).

## Tier 2 — Headless Chromium Operator Web UI E2E

`make test-ui-e2e` runs `tests/ui-e2e/run_ui_e2e.sh`, which compiles the real gateway binary, starts a mock OIDC IdP (`mock_idp.mjs`), executes migrations, and drives Playwright Chromium across `operator_ui.spec.mjs`:
- **Tier 0 (`web`):** `(cd web && npm run typecheck && npm run lint -- --quiet && npm test)` enforces ESLint 9 (`typescript-eslint`, `react-hooks`, `jsx-a11y`), TypeScript AST form-control accessibility (`web/src/a11y/formControls.test.ts`), and dead-class/sub-12px/no-`window.confirm` guards (`web/src/a11y/deadClasses.test.ts`).
- Strict `/ui/` CSP (zero `'unsafe-inline'`, zero `securitypolicyviolation` or console errors), full 10-view dark + light theme `axe-core` WCAG 2.1 AA audits (`0` `moderate`/`serious`/`critical` violations), single `<h1>`, `>=12px` visible text floor, `<=1px` horizontal overflow at desktop/`768px`/`390px` (with Escape-dismissible mobile drawer), `:focus-visible` ring, and `prefers-reduced-motion` checks.
- OIDC-only PKCE login, emergency break-glass key tab, `/ui/cli` device approval, `goroute_session` reload persistence, and `/auth/logout` revocation.
- Virtual key creation with quickstart snippets and grace rotation, multi-window `rolling_24h` & `TempBudgetModal`, MCP protocol switching (`2024-11-05`–`2026-07-28`), A2A Agents tab, searchable Config explorer, and cache/playground/FinOps range & user-breakdown flows.

## CI Service & Security Tool Image Pinning

`.github/workflows/ci.yml` pins `postgres:16-alpine` and `redis:8-alpine`, and `scripts/security-tools.env` pins `semgrep/semgrep` and `aquasec/trivy`, by immutable multi-arch OCI digest (`@sha256:...`). Refresh digests quarterly (or on security advisories) with `bash scripts/refresh-ci-service-images.sh && make release-gate-test`.

## Neighbors

- **Depends on:** [System Topology](../platform/system-topology.md)
- **Related:** [Verification, Chaos & DR](./verification-chaos-dr.md), [Development Standards](./development-standards.md), [Operator Web UI](../protocols/operator-web-ui.md), [Architecture Status](../platform/architecture-status.md)
