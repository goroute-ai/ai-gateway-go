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

This script runs (in read-only mode on your working tree):
1. `gofmt -l .` (fails if any Go file is unformatted)
2. `go vet ./...`
3. `make specgen` + `git diff --exit-code internal/openapi internal/mcp/spec` parity check on generated OpenAPI/MCP outputs
4. `make ui-check-dist` unconditionally (verifies `web/dist` ↔ `internal/ui/dist` parity when built, otherwise the committed bundle and bundle budget)
5. `CGO_ENABLED=0 go build -trimpath -o /dev/null ./cmd/gateway` and `... ./cmd/goroute`
6. `go test -race -count=1 ./internal/... ./pkg/... ./cmd/... ./tests/guardrails/...`
7. Optional `gitleaks` secret hygiene scan (if `gitleaks` is installed)

## Tier 1 Live Stack (PostgreSQL 16 + Redis 8 via Docker)

Run when modifying `migrations/`, `internal/storage/`, `internal/ratelimit/`, `internal/finops/`, `internal/auth/`, or `internal/router/`:

```bash
make test-live-up
make test-postgres
make test-e2e-strict
make test-live-down
```

## Tier 2 Browser UI E2E (Playwright Chromium)

Run when modifying `web/`, `internal/ui/`, `/auth/*`, or `/admin/v1/*`:

```bash
make test-live-up
make test-ui-e2e
make test-live-down
```

## Tier 3 Production-Like HA Docker OIDC Suite

Run when changing OIDC federation, Keycloak SSO, `cmd/goroute`, `ExternalAuthorizer`, `audit.siem_webhook`, or TLS/SSRF production guards:

```bash
make test-prod-docker
```
