---
name: goroute-verification-gate
description: >-
  Run GoRoute's multi-tier verification gates (formatting, static analysis, Tier-A lint, OpenAPI/MCP/graph specgen, secret scan, Web UI bundle parity, race unit/guardrails tests, and optional live Postgres/Redis/Playwright/Docker E2E).
  Use before handing off a batch, opening a pull request, or claiming a fix is complete.
  Do not use to run make release-check blindly on a dirty worktree without checking prerequisites first (it requires live PostgreSQL/Redis and runs specgen).
---
<!-- Generated from .agents/skills/goroute-verification-gate/SKILL.md by make specgen; DO NOT EDIT. -->
# GoRoute Multi-Tier Verification Gate

Follow the core invariants in [`AGENTS.md`](../../../AGENTS.md) and [`.agents/rules/50-testing.md`](../../rules/50-testing.md). Always report exact commands run and any skipped live suites.

## Tier 0 + Tier 1 (No External Services Required)

Run the bundled deterministic script:

```bash
bash .agents/skills/goroute-verification-gate/scripts/verify_tier0.sh
```

What `verify_tier0.sh` enforces:
1. `gofmt -l .` (read-only formatting check)
2. `go vet ./...` and `go mod tidy -diff`
3. `make specgen` + parity check on `internal/openapi`, `internal/mcp/spec` (and `docs/graph.{json,md}` when present)
4. `go run ./cmd/catalog-sync -check` (235-model embedded catalog)
5. `make ui-check-dist` (plus `cd web && npm run typecheck && npm run lint -- --quiet && npm test` when `web/node_modules` is present)
6. `CGO_ENABLED=0` builds of `./cmd/gateway` and `./cmd/goroute`
7. `go test -race -count=1 ./internal/... ./pkg/... ./cmd/... ./tests/guardrails/...` *(enforces zero-suppression `goleak.VerifyTestMain(m)` in `internal/router` and `internal/server`)*
8. `make release-gate-test` (CI workflow, Docker, Compose, and Helm security checks)
9. `make lint-tier-a` (when `golangci-lint` is installed) and `make security-scan` (`gitleaks`, when installed)

Standalone zero-external-service targets:
```bash
make lint-tier-a      # full-repo Tier-A golangci-lint
make lint             # full golangci-lint v2.15.0
make security-scan    # gitleaks detect --no-git
make security-pr      # unified CI parity: gitleaks, Semgrep OSS (Docker/native), govulncheck, gosec, npm audit
make security-pr-full # security-pr + full git-history gitleaks + Trivy container image scan
make test-security    # govulncheck (if installed) + TestSecurity
```

## Tier 1 Live Stack (PostgreSQL 16 + Redis 8 via Docker)

Run when modifying `migrations/`, `internal/storage/`, `internal/ratelimit/`, `internal/finops/`, `internal/auth/`, or `internal/router/` (auto-provisions Docker deps via `scripts/with-live-deps.sh`; `make test-postgres` includes live `TestPostgres_AdoptBaseline_*` baseline cutover parity; see `docs/nodes/operations/testing-tiers.md`):

```bash
make test-postgres
make test-e2e-strict
```

## Tier 2 Browser UI E2E (Playwright Chromium)

Run when modifying `web/`, `internal/ui/`, `/auth/*`, or `/admin/v1/*`:

```bash
make test-ui-e2e
```

## Tier 3 Production-Like HA Docker, Chaos, Load & DR

Run for OIDC federation, caching, OTLP observability, TLS/SSRF guards, or release readiness (see `docs/nodes/operations/verification-chaos-dr.md`):

```bash
make test-prod-docker
make test-cache-prod-docker
make test-obs-prod-docker
make test-verify                                 # or make test-verify-{live,chaos,load,dr,slo,k8s,ollama}
VERIFY_K6_SCENARIOS=soak make test-verify-load   # sustained soak scenario
```
