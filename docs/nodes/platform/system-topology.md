---
id: platform-system-topology
title: System Topology & 4-Layer Architecture
kind: architecture
hub: platform
summary: Single-binary pure-Go modular monolith topology, 4 concentric inward-dependency layers (0-3), and non-negotiable engineering invariants.
code_paths:
  - cmd/gateway/main.go
  - internal/domain
  - internal/requestctx
  - internal/server/server.go
  - internal/bootstrap
tests:
  - tests/guardrails/arch_boundaries_test.go
  - internal/server/server_bootstrap_lifecycle_test.go
depends_on: []
related:
  - platform-request-lifecycle
  - platform-codebase-map
  - platform-architecture-status
  - protocols-go-sdk-embedded
rules:
  - .agents/rules/00-core-invariants.md
  - .agents/rules/10-go-architecture.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/server/server.go
  - tests/guardrails/arch_boundaries_test.go
---

# System Topology & 4-Layer Architecture

GoRoute AI Gateway compiles into a single pure-Go (`CGO_ENABLED=0`) static binary that serves both the HTTP/gRPC data plane and control plane, and can also be embedded in-process via `pkg/gateway`.

## Concentric Dependency Layers

Dependencies point strictly inward (`Layer 3 -> Layer 2 -> Layer 1 -> Layer 0`), enforced by `.golangci.tier-a.yml` (`depguard`) and `tests/guardrails/arch_boundaries_test.go`.

```mermaid
flowchart TB
    L3["Layer 3: Composition, Transport & Public SDK\ncmd/* · internal/server · pkg/gateway · pkg/gateway/client"]
    L2["Layer 2: Application Services & Engines\ninternal/router · internal/controlplane · internal/admission\ninternal/mcp · internal/a2a · internal/orchestrator · internal/finops\ninternal/guardrails · internal/cache · internal/files · internal/batches · internal/scim"]
    L1["Layer 1: Infrastructure, Adapters & Security Leaves\ninternal/adapter/* · internal/storage · internal/ratelimit · internal/auth/*\ninternal/security/network · internal/observability · internal/config · internal/ui"]
    L0["Layer 0: Pure-Stdlib Core Contracts\ninternal/domain · internal/requestctx · internal/redaction · internal/httpx"]

    L3 --> L2 --> L1 --> L0
```

| Layer | Packages | Constraints |
| --- | --- | --- |
| **Layer 0** | `internal/domain`, `internal/requestctx`, `internal/redaction`, `internal/httpx` | Pure Go stdlib only (`internal/httpx` imports only `internal/domain` + stdlib). Zero storage, HTTP client, or framework deps. |
| **Layer 1** | `internal/adapter/*`, `internal/storage`, `internal/ratelimit`, `internal/auth/*`, `internal/security/network`, `internal/config`, `internal/observability`, `internal/logger`, `internal/health`, `internal/validation`, `internal/modelcatalog`, `internal/ui` | Leaf infrastructure and provider wire adapters. `internal/config` is decoupled from `pgx`; all outbound HTTP uses `internal/security/network`. |
| **Layer 2** | `internal/router`, `internal/controlplane`, `internal/admission`, `internal/finops`, `internal/guardrails`, `internal/cache`, `internal/files`, `internal/batches`, `internal/scim`, `internal/audit`, `internal/bootstrap`, `internal/modelmgmt`, `internal/mcp`, `internal/a2a`, `internal/orchestrator` | Pure application services with narrow `*Store` interfaces and immutable `Deps`/`Options` constructors; unified `domain.Clock` injection. |
| **Layer 3** | `internal/server`, `cmd/*`, `pkg/gateway`, `pkg/gateway/client` | Thin Chi HTTP/gRPC transport and composition root (`s.repo.*` banned in HTTP handlers). `pkg/gateway/client` has zero `internal/*`, DB, Redis, or OTel SDK imports. |

## Core Runtime Invariants

- **Stateless Horizontal Scaling:** Gateway pods hold no sticky session state. Shared rate limits, spend accumulators, circuit breakers, routing signals, and invalidation Pub/Sub live in Redis 8+; durable entities and outboxes live in PostgreSQL 16+.
- **Zero Synchronous DB Queries on `/v1/*`:** Hot-path authentication, RBAC, routing snapshots, and rate limiting resolve from process-local L1 caches and single-roundtrip Redis Lua scripts.
- **Exact Integer Accounting:** All financial amounts use `int64` micro-dollars (`$1.00 = 1,000,000 µ$`) with integer pico-dollar intermediates; floating-point financial math is forbidden.
- **Fail-Closed Tenancy:** Auth, RBAC, allowlists, quotas, and guardrails fail closed by default. Adaptive routing signals may degrade locally without relaxing authorization or quota limits.
- **Embedded Assets:** The Operator Web UI (`internal/ui/dist/`) and 235-model catalog (`internal/modelcatalog/catalog.json.gz`) are compiled directly into the binary via `embed.FS`.

## Neighbors

- **Related:** [Request Lifecycle](./request-lifecycle.md), [Codebase Map](./codebase-map.md), [Architecture Status](./architecture-status.md), [Embedded Go SDK](../protocols/go-sdk-embedded.md)
