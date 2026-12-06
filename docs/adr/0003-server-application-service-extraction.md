# ADR-0003: Server Application Service Extraction & Immutable Constructor Wiring

- **Status:** Accepted
- **Date:** 2026-12-06
- **Deciders:** GoRoute AI Gateway Engineering

## Context

`internal/server` previously accumulated ~36.6k LOC of production code, mixing HTTP transport concerns (routing, JSON decoding, status codes, SSE framing) directly with business orchestration, multi-step repository transactions (`s.repo.*` calls inside HTTP handlers), background worker loops, and 54 post-construction `Set*` wiring methods across `ReliabilityManager`, `auth.Service`, `mcp.Hub`, and `ratelimit.Limiter`. This made handlers hard to unit-test in isolation, inflated cyclomatic complexity (`gocyclo` > 80–112 in batch, quota, and bootstrap flows), and risked race conditions during startup wiring.

## Decision

1. **Extract Focused Application Services Out of `internal/server`:**
   - `internal/files` — multi-tenant file asset lifecycle & storage orchestration.
   - `internal/batches` — asynchronous batch job submission, leasing, checkpointing, and `WorkerPool` execution.
   - `internal/admission` — pre-flight budget estimation, multi-descriptor quota acquisition, streaming settlement, and hedged request accounting.
   - `internal/scim` — SCIM v2 provisioning, RFC 7644 filter parsing, and transactional user/group patching.
   - `internal/bootstrap` — declarative startup seeding (`model_list`, default org/admin/key provisioning).
   - `internal/audit` — durable SIEM webhook outbox delivery (`SIEMSink`) and ledger retention workers.
   - `internal/controlplane` — administrative CRUD services (orgs, teams, projects, keys, credentials, routing, quotas, PTU, JWT mappings, access rules, lifecycle, and tag-driven `ConfigSanitizer`).
   - Domain-owned admin/provisioning logic for MCP, A2A, guardrails, and SSO moved into `internal/mcp`, `internal/a2a`, `internal/guardrails`, and `internal/auth` (with leaf subpackages `internal/auth/vault`, `internal/auth/session`, and `internal/auth/rotation`).
2. **Enforce Zero Direct `s.repo.*` Access in HTTP Handlers:**
   - `tests/guardrails/arch_boundaries_test.go` parses `internal/server/handlers_*.go` via Go AST and fails the build if HTTP handlers call `s.repo.*` directly instead of delegating to an application service.
3. **Immutable `Deps` / `Options` Constructors:**
   - Core engines expose explicit dependency constructors (`router.NewReliabilityManagerWithOptions`, `auth.NewServiceWithDeps`, `mcp.NewHubWithDeps`, `ratelimit.NewLimiterWithDeps`) used by `server.New`, eliminating ad-hoc post-construction mutation.
   - Only genuine runtime toggles (`SetDraining`, `SetRuntimeSettings`) and deterministic test clock hooks (`GatewayServer.SetNowFunc`, propagating canonical `domain.Clock` across all 11 clock-aware components) remain as setters.

## Consequences

- **Positive:** `internal/server` acts as a thin HTTP/gRPC transport and composition root (~19.9k prod LOC across streaming data-plane adapters, middleware, and route wiring), business logic is independently unit-testable without spinning up HTTP servers, and startup dependencies are explicit and race-safe.
- **Trade-off:** Adding new admin or data-plane orchestration requires placing domain logic in the corresponding service package and wiring a thin HTTP adapter in `internal/server`.
