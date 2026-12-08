---
id: operations-development-standards
title: Engineering Standards, Logging, Naming & PR Readiness
kind: standard
hub: operations
summary: Go naming conventions, timeless comment rules, structured slog/ContextHandler logging, error wrapping, two-tier golangci-lint gates, and Conventional Commit PR standards.
code_paths:
  - .golangci.tier-a.yml
  - .golangci.yml
  - .gitleaks.toml
  - internal/logger/logger.go
  - internal/redaction/redaction.go
tests:
  - tests/guardrails/arch_boundaries_test.go
  - tests/guardrails/complexity_budget_test.go
  - internal/logger/logger_bench_test.go
depends_on:
  - platform-system-topology
related:
  - operations-testing-tiers
  - platform-architecture-status
  - security-ssrf-and-redaction
rules:
  - AGENTS.md
  - .agents/rules/10-go-architecture.md
  - .agents/rules/60-documentation.md
skills:
  - goroute-go-review
  - goroute-pair-programming
source_of_truth:
  - .golangci.tier-a.yml
  - .golangci.yml
  - internal/logger/logger.go
---

# Engineering Standards, Logging, Naming & PR Readiness

Contributors and coding agents writing Go, SQL, TypeScript, or documentation in `goroute-ai/ai-gateway-go` follow these repository-wide engineering standards.

## Naming & Timeless Comment Rules

- **Packages & Types:** Short lowercase singular nouns (`router`, `finops`, `cache`, `redaction`)—never `util`, `common`, or `helpers`. Avoid package-name stuttering (`vault.Client`, not `vault.VaultClient`).
- **Source & Test Files:** Name files and `Test*` functions after the subsystem capability (`quota_recovery_lifecycle_test.go`, `stream_subscriber.go`)—never embed issue numbers, PR numbers, sprint waves, or audit finding IDs.
- **Godoc & Generic Comments:** Every non-generated package includes `doc.go`. Exported symbols in `pkg/gateway/` and core `internal/` packages carry complete-sentence godocs starting with the identifier and ending with a period (`.`). Comments explain *why* an invariant or lock exists in timeless present tense; `pkg/gateway/` docs never mention `internal/` paths or types.
- **SQL Migrations:** Start new schema changes at `0002_<snake_case>.{up,down}.sql` with 100% paired `.up`/`.down` files and zero `BEGIN;`/`COMMIT;` statements. Never modify a shipped migration.

## Structured Logging (`internal/logger.ContextHandler`)

- **Automatic Enrichment & Scrubbing:** `ContextHandler` attaches `trace_id`, `span_id`, `request_id`, `org_id`, `team_id`, `virtual_key_id`, `key_prefix`, and `user_id`, scrubs secrets/PII via `internal/redaction`, and bridges level-filtered logs (`otel.logs.min_level`, default `info`) to OTLP/HTTP.
- **Layer Boundaries:** Upper-tier packages (`internal/server`, `router`, `a2a`, `mcp`, `controlplane`, `audit`, `cmd/*`) call `logger.*Context`; leaf/infra packages (`domain`, `requestctx`, `redaction`, `auth`, `cache`, `storage`, `config`, `observability`) call `slog.*Context` (wired to `ContextHandler` via `logger.SetGlobal`). `internal/logger` never imports `auth`, `observability`, `storage`, `server`, or `config`.
- **Attributes & Messages:** Attach `slog.String("component", "<subsystem>")` and typed `slog.*` attributes; wrap untrusted errors with `redaction.Error(err)`; use concise sentence-case messages without trailing punctuation. Internal OTLP export diagnostics must pass `observability.WithSkipOTLPLog(ctx)` (or `logger.WithSkipOTLP(ctx)`) to prevent recursive log loops.

## Error Wrapping, Quality Gates & Commits

- **Errors:** Wrap with `%w`, inspect with `errors.Is`/`errors.As`, and keep error strings lowercase without trailing punctuation.
- **Two-Tier Linting:**
  - **Tier-A (`make lint-tier-a`, `.golangci.tier-a.yml`):** Zero-baseline across `./...` (`govet`, `staticcheck`, `unused`, `errcheck`, `errorlint`, `noctx`, `nilerr`, `sqlclosecheck`, `rowserrcheck`, `bodyclose`, `unconvert`, `predeclared`, `errname`, `copyloopvar`, `durationcheck`, `reassign`, `ineffassign`, `bidichk`, `asciicheck`, `nolintlint`, `depguard`, `revive`, `godot`, `misspell`, `dupword`).
  - **Style/Complexity (`make lint`, `.golangci.yml`):** Enforced on changed code (`gocyclo <= 18`, `nestif <= 6`, `funlen <= 140` lines / `<= 90` statements, `dupl` threshold `120`).
- **PR Readiness:** Follow Conventional Commits (`feat(scope): ...`, `fix(scope): ...`, `docs(graph): ...`), pass `gofmt`, `make lint-tier-a`, `make specgen`, `CGO_ENABLED=0 go build`, `go test -race`, and `make security-pr` (Semgrep OSS, `gitleaks`, `govulncheck`, `gosec`, `npm audit`), and keep commits free of real or realistic credentials.

## Neighbors

- **Depends on:** [System Topology](../platform/system-topology.md)
- **Related:** [Testing Tiers](./testing-tiers.md), [Architecture Status](../platform/architecture-status.md), [SSRF & Redaction](../security/ssrf-and-redaction.md)
