# Repository Guide for Coding Agents

GoRoute AI Gateway is a Go service and embeddable SDK that routes inference requests across model providers and exposes MCP and A2A interfaces. This file is the portable entry point for repository guidance; use linked source files as the authority for details.

## Start Here

- Browse [`.agents/`](.agents/README.md) for scoped coding-agent rules ([`.agents/rules/`](.agents/rules/)) and modular task runbooks ([`.agents/skills/`](.agents/skills/)).
- Read [the codebase map](docs/CODEBASE_MAP.md) to locate behavior, contracts, configuration, persistence, and tests.
- Read [the documentation index](docs/README.md) for API, architecture, internals, configuration, upgrading, and testing guides.
- Read [the testing guide](docs/TESTING.md) before modifying or running E2E or Playwright UI E2E suites, and [the upgrade guide](docs/UPGRADING.md) when touching migrations or rolling budget recovery.
- Before editing, inspect the relevant implementation and tests. Treat docs as navigation and explanation, not proof of current behavior.

## Repository Invariants

- Keep public API and provider wire behavior aligned with the applicable OpenAPI or protocol contract.
- Keep provider egress behind the network security policy; inspect `internal/security/network` before adding outbound HTTP calls.
- Preserve tenant identity and authorization checks when changing model, tool, or agent access.
- Financial values use integer micro-dollars; avoid floating-point accounting.
- Generated files must be updated through their documented generator, not hand-edited. Check `go:generate` directives and `Makefile` before changing generated code.
- Keep package dependencies pointed inward toward domain types and interfaces. Add package-specific guidance only where a real local convention needs explanation.

## Common Commands

| Goal | Command |
| --- | --- |
| Format Go | `gofmt -w <changed-go-files>` |
| Check formatting | `gofmt -l .` |
| Static analysis | `go vet ./...` |
| Generate gateway contracts and validate API/protocol specs | `make specgen` |
| Unit tests (race detector) | `go test -race -count=1 ./internal/... ./pkg/... ./cmd/... ./tests/guardrails/...` |
| End-to-end tests | `make test-e2e-strict` (auto-provisions Docker PostgreSQL 16 + Redis 8 via `scripts/with-live-deps.sh` if not already running, or reuses `GATEWAY_POSTGRES_DSN`/`GATEWAY_REDIS_ADDR`; see `.github/workflows/ci.yml`) |
| Headless Chromium UI E2E | `make test-ui-e2e` (auto-provisions Docker PostgreSQL + Redis if not already running; requires Node.js and Playwright Chromium; see [the testing guide](docs/TESTING.md)) |
| Release workflow & Helm/Compose security checks | `make release-gate-test` |
| Offline config validation | `GATEWAY_ENV=development GATEWAY_STORAGE_MODE=memory GATEWAY_MASTER_ADMIN_KEY=dev-validate-key-placeholder GATEWAY_MASTER_ENCRYPTION_KEY=$(printf '0%.0s' {1..64}) go run ./cmd/gateway -validate-config -config configs/config.yaml` |
| Build | `go build ./cmd/gateway` |

The CI workflow also builds the Docker image. `make release-check` runs `test-e2e-strict`, `specgen` (which may regenerate drifted contract files), and a read-only `gofmt -l .` check, so it requires live PostgreSQL and Redis; prefer the narrower checks above on a dirty worktree.

## Change Expectations

- Update the authoritative contract, config example, migration, or generated output when the change affects it.
- Add or update focused tests alongside behavior changes; run the narrow relevant tests, then applicable repository checks.
- State commands run and any checks not run in the change summary. Do not claim an integration check passed unless its required services were available.
- Preserve unrelated work already present in the working tree.
