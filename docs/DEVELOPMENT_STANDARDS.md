# GoRoute AI Gateway — Development Standards

This guide defines the repository-wide engineering standards for contributors writing Go services, tests, and documentation in `github.com/goroute-ai/ai-gateway-go`.

---

## 1. Core Architectural Invariants

Every change must uphold these non-negotiable guarantees:

1. **Pure Go (`CGO_ENABLED=0`)**: All binaries and packages must build cleanly without Cgo on Linux, macOS, and Windows.
2. **Exact Integer Micro-Dollar Accounting**: All monetary values (prices, spend, budgets, leases) use 64-bit integers (`$1.00 = 1,000,000 µ$`) with integer pico-dollar intermediates in `internal/finops/`. Never use `float64` for financial accounting.
3. **SSRF-Protected Outbound Egress**: Every outbound HTTP/HTTPS call (providers, webhooks, OIDC issuers, JWKS endpoints, media URLs) must route through `internal/security/network`. Never use `http.DefaultClient` directly.
4. **Fail-Closed Multi-Tenant Security**: Preserve organization/team/project isolation, RBAC boundaries, and tri-state allowlists (`nil`/`null` = Inherit vs. `[]` = Deny All).
5. **Generator-Owned Artifacts**: Never hand-edit generated OpenAPI DTOs (`internal/openapi/*`), MCP protocol types (`internal/mcp/spec/*`), A2A protobufs (`internal/a2a/pb/*`), or embedded Web UI assets (`internal/ui/dist/*`). Regenerate them via `make specgen` or `make ui-build`.

---

## 2. Package, File & Test Naming Conventions

Keep filenames and symbol names domain-oriented so any contributor can locate behavior without knowing historical ticket numbers:

- **Packages**: Short, lowercase singular nouns (`router`, `finops`, `cache`, `redaction`)—never `util`, `common`, or `helpers`. Avoid type stuttering (`vault.Client`, not `vault.VaultClient`).
- **Source files**: Group cohesive domain responsibilities into focused files (for example `routing_snapshot.go`, `audit_siem_sink.go`, `batch_worker.go`, `ledger_retention.go`).
- **Test files & functions**: Name test files and `Test*` functions after the subsystem capability they verify (for example `grpc_stream_outbox_test.go`, `quota_recovery_lifecycle_test.go`, `tenant_isolation_and_request_bounds_test.go`). Avoid issue numbers, audit IDs, or vague `hardening` prefixes in filenames or function names.
- **SQL migrations**: Number migrations sequentially from the consolidated `0001_initial_schema.{up,down}.sql` baseline (`NNNN_<snake_case_description>.up.sql` / `.down.sql`), with 100% `.up`/`.down` pairing and zero `BEGIN;`/`COMMIT;` statements. Never rename, renumber, or edit a migration already shipped on `main`; see [`migrations/README.md`](../migrations/README.md).

---

## 3. Structured Logging Conventions

GoRoute routes all structured logs through `internal/logger.ContextHandler`, which automatically enriches records with `trace_id`, `span_id`, `request_id`, `org_id`, `team_id`, `virtual_key_id`, `key_prefix`, and `user_id` (`IdentityContext.UserID` / `OperatorContext.ActorID`), scrubs secrets/PII via the single canonical `internal/redaction` package, preserves `WithGroup` hierarchy, and bridges filtered records (`otel.logs.min_level`, default `info`) to OTLP/HTTP.

- **Bootstrap & global logger boundary**: Pre-server startup logs in `cmd/gateway/main.go` emit to stdout/stderr before `server.New` attaches the OTLP log bridge. Embedded SDK `gateway.WithLogger(...)` wraps the supplied handler via `logger.NewWithHandler` (updating the process-global logger for embedded mode only; `gateway.WithRemote` leaves global logging untouched).
- **Internal OTel diagnostics**: Any error emitted from OTLP export machinery must pass `observability.WithSkipOTLPLog(ctx)` (or `logger.WithSkipOTLP(ctx)`) so collector failures log to stdout/stderr without re-entering the OTLP log bridge.

- **Upper-tier packages** (`internal/server`, `internal/router`, `internal/a2a`, `internal/mcp`, `internal/controlplane`, `internal/audit`, `cmd/*`): Call `logger.InfoContext`, `logger.WarnContext`, `logger.ErrorContext`, or `logger.DebugContext` (or the non-context variants only when no `context.Context` exists).
- **Leaf & storage/infra packages** (`internal/domain`, `internal/requestctx`, `internal/redaction`, `internal/auth`, `internal/cache`, `internal/storage`, `internal/config`, `internal/observability`): Call `slog.InfoContext`, `slog.WarnContext`, `slog.ErrorContext`, or `slog.DebugContext`; `logger.SetGlobal` wires `slog.Default()` to `ContextHandler` automatically. `internal/logger` reads trace/request metadata strictly from `internal/requestctx` and must never import `auth`, `observability`, `storage`, `server`, or `config` (enforced by `tests/guardrails/arch_boundaries_test.go` and `depguard`).
- **Structured fields over string prefixes**: Always attach `slog.String("component", "<subsystem>")` and typed `slog.*` attributes (`slog.String`, `slog.Int`, `slog.Int64`, `slog.Uint64`, `slog.Bool`) instead of prefixing messages with `"cache: "` or `"auth: "`.
- **Sanitized error logging**: Wrap errors from untrusted or credential-bearing paths (storage, Redis, OIDC, webhooks, upstream protocols) with `redaction.Error(err)` or `redaction.ScrubString(...)`.
- **Message formatting**: Use concise, sentence-case messages without trailing punctuation (for example `"Exact cache lookup failed; failing open"`).

---

## 4. Go Code Quality & Documentation

Static analysis uses a two-tier `golangci-lint` setup enforced in CI:

- **Tier-A Zero-Baseline Gate ([`.golangci.tier-a.yml`](../.golangci.tier-a.yml), `make lint-tier-a`)**: Enforced across `./...` with zero allowed issues (`govet`, `staticcheck`, `unused`, `errcheck`, `errorlint`, `noctx`, `nilerr`, `sqlclosecheck`, `rowserrcheck`, `bodyclose`, `unconvert`, `predeclared`, `errname`, `copyloopvar`, `durationcheck`, `reassign`, `ineffassign`, `bidichk`, `asciicheck`, `nolintlint`, `depguard`).
- **Full Style/Complexity Gate ([`.golangci.yml`](../.golangci.yml), `make lint`)**: Enforced on new/modified code via `--new-from-rev`:
  - **Complexity & duplication bounds**: `gocyclo <= 18`, `nestif <= 6`, `funlen <= 140` lines / `<= 90` statements, `dupl` threshold `120`.
  - **Architectural & complexity guardrails**: `tests/guardrails/arch_boundaries_test.go` enforces inward import boundaries, startup `storage.Capabilities`, `GatewayServer` field budgets, and zero direct `s.repo.*` calls in HTTP handlers; `tests/guardrails/complexity_budget_test.go` enforces a non-regressing AST cyclomatic complexity ratchet.
- **Error handling**: Wrap errors with `%w`, inspect with `errors.Is`/`errors.As`, and keep error strings lowercase without trailing punctuation.
- **Package & exported godoc**: Every non-generated Go package includes a `doc.go` overview. Every exported symbol in `pkg/gateway/` and core `internal/` packages carries a complete-sentence godoc comment ending with a period (`.`). Exported `pkg/gateway/` documentation must never reference `internal/` types or paths.
- **Timeless comments**: Explain *why* an invariant, lock, or boundary exists—never reference transient issue numbers, sprint waves, or internal audit finding IDs in source comments.
- **Secret hygiene**: Never commit real or realistic API keys, tokens, or credentials in code, configs, or tests (`.gitleaks.toml` gates every PR).

---

## 5. Verification Tooling

Run these checks before opening a pull request:

```bash
# Formatting & static analysis
gofmt -l .
make lint-tier-a
make lint

# Contract generation & parity
make specgen

# Pure-Go build
CGO_ENABLED=0 go build ./cmd/gateway ./cmd/goroute

# Unit & guardrails tests with race detector
go test -race -count=1 ./internal/... ./pkg/... ./cmd/... ./tests/guardrails/...

# Secret scanning & vulnerability checks
make security-scan
```

See [Testing Guide](./TESTING.md) for live PostgreSQL 16, Redis 8, Playwright Chromium UI E2E, and Docker verification suites.
