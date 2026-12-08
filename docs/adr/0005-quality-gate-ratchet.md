# ADR-0005: Two-Tier Quality Gate Ratchet, Complexity Budgets & Handwritten Coverage

- **Status:** Accepted
- **Date:** 2026-12-07
- **Deciders:** GoRoute AI Gateway Engineering

## Context

Previously, `.golangci.yml` ran only outside CI or with a large legacy issue count, making regressions easy to introduce. Cyclomatic complexity grew unchecked in critical routing, billing, and batch functions (`gocyclo` > 100), and statement coverage included ~20k+ lines of generated OpenAPI/protobuf/MCP stubs, masking true handwritten test coverage.

## Decision

1. **Two-Tier `golangci-lint` Configuration:**
   - **Tier-A Zero-Baseline Gate (`.golangci.tier-a.yml`, `make lint-tier-a`):** Runs in CI across the entire repository with `max-issues-per-linter: 0` and `max-same-issues: 0`, enforcing correctness, resource-safety, security, documentation/style, and boundary linters (`govet`, `staticcheck`, `unused`, `errcheck`, `errorlint`, `noctx`, `nilerr`, `sqlclosecheck`, `rowserrcheck`, `bodyclose`, `unconvert`, `predeclared`, `errname`, `copyloopvar`, `durationcheck`, `reassign`, `ineffassign`, `bidichk`, `asciicheck`, `nolintlint`, `depguard`, `revive`, `godot`, `misspell`, `dupword`).
   - **Ratchet Milestone (2026-12-07):** `revive`, `godot`, `misspell`, and `dupword` reached `0` issues repository-wide and have been permanently promoted from the diff-only style gate into Tier-A (`make lint-tier-a`).
   - **Full Style/Complexity Gate (`.golangci.yml`):** Enforced on all new/modified code via `--new-from-rev` and local `make lint`.
2. **AST Cyclomatic Complexity Ratchet (`tests/guardrails/complexity_budget_test.go`):**
   - All newly extracted application service packages (`internal/files`, `internal/batches`, `internal/admission`, `internal/scim`, `internal/bootstrap`, `internal/audit`, `internal/controlplane`) are capped at `gocyclo <= 18`.
   - The 10 decomposed complexity hotspot functions are pinned at `gocyclo <= 25`.
   - All other new/modified production functions are capped at `gocyclo <= 35`.
   - Pre-existing functions above `35` are tracked in `legacyComplexityBaseline`; the test fails if any function grows above its baseline OR if a stale entry drops to `<= 35` without being removed, ensuring the ratchet only tightens.
3. **Handwritten-Only Coverage Denominator:**
   - CI (`unit-tests` in `.github/workflows/ci.yml`) filters generated files (`\.gen\.go:`, `\.pb\.go:`, and `/internal/mcp/spec/v[0-9]`) out of `coverage.out` before enforcing the statement coverage floor.
4. **Security & Contract Gates:**
   - CI runs digest-pinned `Semgrep OSS` (`p/golang`, `p/typescript`, `.semgrep.yml`), `gosec` (pinned `v2.30.0` with line-delimited `.gosec-baseline` zero-wildcard contract), `govulncheck`, `gitleaks`, `npm audit`, `actionlint`, `tests/release/release_gate_test.sh`, `cmd/specgen`, `cmd/catalog-sync -check`, `web` OpenAPI typegen freshness, Vitest, and `web/scripts/check-budget.mjs`, all mirrored locally via `make security-pr` and `scripts/security-tools.env`.

## Consequences

- **Positive:** Prevents silent lint, complexity, boundary, and contract regressions while keeping the baseline ratcheting strictly downward over time.
- **Trade-off:** Contributors touching legacy high-complexity functions must decompose them rather than adding branches, and any new package boundary violation fails CI immediately.
