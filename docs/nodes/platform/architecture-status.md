---
id: platform-architecture-status
title: Architecture Status Matrix & ADRs
kind: standard
hub: platform
summary: Enforced architectural invariants, automated CI verification gates, and authoritative links to ADR-0001 through ADR-0005.
code_paths:
  - cmd/specgen/docs_graph.go
  - tests/guardrails/arch_boundaries_test.go
  - tests/guardrails/complexity_budget_test.go
  - .golangci.tier-a.yml
tests:
  - cmd/specgen/docs_graph_test.go
  - tests/guardrails/arch_boundaries_test.go
  - tests/guardrails/complexity_budget_test.go
  - pkg/gateway/public_api_surface_test.go
depends_on:
  - platform-system-topology
  - platform-codebase-map
related:
  - operations-testing-tiers
  - operations-development-standards
rules:
  - AGENTS.md
  - .agents/rules/10-go-architecture.md
  - .agents/rules/60-documentation.md
skills:
  - goroute-verification-gate
  - goroute-openapi-contract
source_of_truth:
  - docs/adr/0001-openapi-contract-strategy.md
  - docs/adr/0002-postgres-repository-independence.md
  - docs/adr/0003-server-application-service-extraction.md
  - docs/adr/0004-inward-import-boundaries.md
  - docs/adr/0005-quality-gate-ratchet.md
---

# Architecture Status Matrix & ADRs

Authoritative record of GoRoute's enforced architectural invariants, automated verification gates, and Architecture Decision Records (`docs/adr/`). `cmd/specgen` verifies that this matrix and all five ADR documents remain present and linked.

## Architecture Status Matrix

| Architectural Area | Current Implemented State | Automated Enforcement | ADR Reference |
| :--- | :--- | :--- | :--- |
| **OpenAPI & Protocol Contracts** | `10` validated OpenAPI specs (`gateway`, `scim`, `mcp`, `a2a`, `6` providers); `models: true` DTO-only Go codegen (`oapi-codegen` v2.8.0); `5` embedded MCP YAML releases (`2024-11-05`–`2026-07-28`); A2A v1.0 protobuf SHA-256 digest manifest; `web` `openapi-typescript` DTO bindings (`web/src/types/openapi.gen.ts`). | `make specgen`, `internal/server/route_parity_test.go` (`chi.Walk` 11-group parity), `kin-openapi` contract tests, CI `ui-verify` typegen freshness | [ADR-0001](../../adr/0001-openapi-contract-strategy.md) |
| **PostgreSQL Persistence** | Independent `PostgresRepository` (zero shadow `MemoryRepository`; rejects `pool == nil`), atomic `pgx.Batch` catalogue seeding, reversible `0001_initial_schema.{up,down}.sql` baseline with fail-fast legacy guard, verified `migrate --adopt-baseline` (`v0.4.0` 16-shard gauge bridge, savepoint diff/`static_manifest`, non-mutating `--dry-run`, CLI/server non-dev TLS parity), domain-scoped store interfaces. | Compile-time interface assertions, `make test-postgres`, `make test-e2e-strict` | [ADR-0002](../../adr/0002-postgres-repository-independence.md) |
| **Application Service Layer** | Business logic extracted into `internal/files`, `internal/batches`, `internal/admission`, `internal/scim`, `internal/bootstrap`, `internal/audit`, `internal/controlplane`, and `internal/auth/{vault,session,rotation}`; immutable `Deps`/`Options` constructors; unified `domain.Clock` propagated across all 11 clock-aware components. | `tests/guardrails/arch_boundaries_test.go` (AST check banning `s.repo.*` in HTTP handlers), `go test -race` | [ADR-0003](../../adr/0003-server-application-service-extraction.md) |
| **Inward Import Boundaries & SDK** | Pure-stdlib `internal/domain`, `internal/requestctx`, `internal/redaction`; HTTP helpers in `internal/httpx`; SSRF transport in `internal/security/network`; `internal/config` decoupled from `pgx`; production `pkg/gateway` free of `testing`/`httptest` imports; thin remote client in `pkg/gateway/client` with zero server/DB/Redis/OTel SDK imports. | `tests/guardrails/arch_boundaries_test.go`, `pkg/gateway/public_api_surface_test.go`, `.golangci.tier-a.yml` (`depguard`) | [ADR-0004](../../adr/0004-inward-import-boundaries.md) |
| **Quality, Security & UI Budgets** | Zero-baseline Tier-A lint (`.golangci.tier-a.yml`, promoted `revive`/`godot`/`misspell`/`dupword`), AST complexity ratchet (`<= 18` extracted services, `<= 25` refactored hotspots incl. `resolveVirtualKeyIdentity`, `<= 35` default), zero-suppression `goleak.VerifyTestMain` in `internal/router` & `internal/server`, handwritten-only coverage floor, `Semgrep OSS`/`gosec`/`gitleaks`/`actionlint`, ESLint 9 (`jsx-a11y`/`react-hooks`), TS AST form & `>=12px` guards, 10-view dark+light+mobile WCAG 2.1 AA E2E, and modular Web UI views within `700 KB` / `185 KB` gzip budgets. | `make lint-tier-a`, `make security-pr`, `tests/guardrails/complexity_budget_test.go`, `go test -race`, `cd web && npm run lint -- --quiet && npm test`, `make ui-build && make ui-check-dist`, `make test-ui-e2e`, `make release-gate-test` | [ADR-0005](../../adr/0005-quality-gate-ratchet.md) |

## ADR Quick Index

- [ADR-0001: OpenAPI Contract Strategy](../../adr/0001-openapi-contract-strategy.md) — DTO-only Go codegen + live `chi.Walk` route parity + `kin-openapi` contract validation.
- [ADR-0002: PostgreSQL Repository Independence](../../adr/0002-postgres-repository-independence.md) — No embedded `MemoryRepository` shadow fallback; strict compile-time store parity.
- [ADR-0003: Server Application Service Extraction](../../adr/0003-server-application-service-extraction.md) — Thin HTTP transport in `internal/server`; domain services in dedicated `internal/*` packages.
- [ADR-0004: Inward Import Boundaries & Thin Remote SDK Client](../../adr/0004-inward-import-boundaries.md) — Pure-stdlib Layer 0 and zero-bloat `pkg/gateway/client`.
- [ADR-0005: Two-Tier Quality Gate Ratchet & Complexity Budgets](../../adr/0005-quality-gate-ratchet.md) — Zero-baseline Tier-A lint ratchet and AST complexity budgets.

## Neighbors

- **Depends on:** [System Topology](./system-topology.md), [Codebase Map](./codebase-map.md)
- **Related:** [Testing Tiers](../operations/testing-tiers.md), [Development Standards](../operations/development-standards.md)
