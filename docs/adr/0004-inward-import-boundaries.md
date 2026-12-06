# ADR-0004: Inward Import Boundaries & Thin Remote SDK Client

- **Status:** Accepted
- **Date:** 2026-12-06
- **Deciders:** GoRoute AI Gateway Engineering

## Context

Over time, leaf packages developed inward layer inversions:
- `internal/domain` imported `net/http` helpers.
- `internal/config` imported `pgxpool` and runtime security/network implementation details.
- `internal/server` imported `pgconn` directly for Postgres error inspection.
- `pkg/gateway` pulled the entire embedded server, PostgreSQL (`pgx`), Redis (`go-redis`), and OpenTelemetry SDK dependency graph even for callers that only needed a lightweight remote HTTP/SSE/WebSocket client.

## Decision

1. **Pure Standard-Library Leaf Packages:**
   - `internal/domain` (including canonical `domain.Clock`) must import Go stdlib only and must never import `net/http`.
   - `internal/requestctx` and `internal/redaction` must remain pure Go stdlib leaf packages (zero external or internal imports).
2. **Dedicated HTTP Transport Utility Layer (`internal/httpx`):**
   - Transport-specific HTTP writers, error encoders, and header helpers live in `internal/httpx`, keeping `internal/domain` transport-agnostic.
3. **SSRF & Storage Boundary Isolation:**
   - Outbound network policy configuration and SSRF-protected transport ownership reside in `internal/security/network`.
   - `internal/config` must not import `github.com/jackc/pgx` (pool config translation lives in `internal/storage`).
   - `internal/server` must not import `pgconn` directly (storage translates driver errors into domain/storage sentinel errors).
4. **Thin Remote SDK Subpackage (`pkg/gateway/client`):**
   - Remote HTTP/SSE/WebSocket client logic and shared public request/response DTOs live in `pkg/gateway/client`.
   - `pkg/gateway` re-exports DTOs via Go type aliases (`type X = client.X`) and delegates `WithRemote(...)` to `pkg/gateway/client`, preserving 100% backwards compatibility.
   - `go list -deps ./pkg/gateway/client` must exclude `internal/server`, `internal/storage`, `github.com/jackc/pgx`, `github.com/redis/go-redis`, and `go.opentelemetry.io/otel/sdk`.
5. **Automated Enforcement:**
   - All boundaries are enforced continuously by `tests/guardrails/arch_boundaries_test.go`, `pkg/gateway/public_api_surface_test.go`, and `depguard` rules in `.golangci.tier-a.yml`.

## Consequences

- **Positive:** Prevents circular dependencies, guarantees compile-time separation between domain models, configuration, persistence drivers, and HTTP transport, and allows external Go services to consume `pkg/gateway/client` with a minimal transitive dependency graph.
- **Trade-off:** Introducing cross-layer types requires defining clean domain/interface abstractions rather than importing concrete driver or server packages directly.
