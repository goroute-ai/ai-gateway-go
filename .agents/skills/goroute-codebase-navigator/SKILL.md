---
name: goroute-codebase-navigator
description: >-
  Locate source files, entrypoints, contracts, migrations, and focused tests across GoRoute AI Gateway.
  Use when starting an unfamiliar task, tracing a request lifecycle, or mapping a feature to its exact Go or React packages.
  Do not use for executing migrations or UI builds directly (use the dedicated domain skills instead).
---

# GoRoute Codebase Navigator

Follow this fast lookup flow before grepping across the entire repository:

## Step 1: Identify the Target Subsystem

Read [references/subsystem-map.md](./references/subsystem-map.md) for the exact package-to-file table covering all 21 subsystems (HTTP Server, 6 Providers, Router, Quotas/FinOps, OIDC/Authz, Vault, Guardrails, MCP, A2A, Observability/Logging, Redaction, Caching, Model Catalog/Discovery, SDK, CLI, Embedded Web UI, Migrations, Verification/Release Gates, and E2E suites).

## Step 2: Check the Authoritative Source of Truth

1. **Runtime behavior**: Read the package implementation and its colocated `*_test.go` files first; treat prose docs as orientation, not proof.
2. **HTTP contracts**: Inspect `docs/openapi/` (`gateway.openapi.yaml`, `mcp.openapi.yaml`, `a2a.openapi.yaml`, `scim.openapi.yaml`, and 6 provider specs), `cmd/specgen/routes.go`, and `internal/server/route_parity_test.go`.
3. **Configuration keys & defaults**: Inspect `internal/config/` (`config.go`, `types_*.go`, `defaults.go`, `env.go`, `validate.go`), `internal/storage/dsn.go`, and `configs/config.example.yaml`.
4. **Database schema**: Inspect ordered SQL migrations in `migrations/` (consolidated baseline `0001_initial_schema.{up,down}.sql`) alongside `internal/storage/repository.go`.
5. **Web UI**: Inspect `web/src/views/` and `web/src/api/` (never edit `internal/ui/dist/`).

## Step 3: Trace End-to-End Request Paths

- **Data Plane (`/v1/*`)**:
  `internal/server/server.go` → `middleware*` (HostAllowlist, RealIP, Tracing/Observability, Auth, RBAC) → `internal/validation/` → `internal/guardrails/` (pre-call) → `internal/cache/` (lookup) → `internal/ratelimit/` (Lua descriptors & `roll24h:v2` buckets) → `internal/router/` (PreRouter → `FilterPipeline` → Priority Tiers → LoadBalancer → Reliability/Fallbacks) → `internal/adapter/{openai,anthropic,groq,openrouter,ollama,gemini}/` (via `internal/security/network/`) → `internal/finops/` (micro-dollar ledger & durable spend outbox) → `internal/cache/` (post-spend store) → `internal/observability/` + `internal/redaction/`.
- **Control Plane (`/admin/v1/*`, `/auth/*`, `/scim/v2/*`)**:
  `internal/server/handlers_admin*.go` / `handlers_sso.go` / `handlers_scim.go` → `internal/controlplane/` / `internal/scim/` / `internal/auth/` (`authorizer.go`, `role_mapping.go`, `sso_service.go`, `jwt.go`, `introspection.go`, `invalidation_replay.go`, `vault/`, `session/`, `rotation/`) → `internal/storage/` (`postgres.go`, `postgres_*.go` / `memory.go`, `memory_*.go` / `quota_scopes_*.go` / `redis.go`, `redis_tls.go`) → `internal/audit/siem_sink.go` (durable `audit_siem_outbox`).
- **Agentic Hub (`/mcp*`, `/a2a*`, `/.well-known/agent-card.json`)**:
  `internal/mcp/` (`hub.go`, `tool_authz.go`, `static_headers_vault.go`, `spec/`, `spec_profile.go`) and `internal/a2a/` (`router_service.go`, `streaming.go`, `grpc_server.go`, `openai_bridge.go`, `outbox_worker.go`, `admission.go`, `card.go`, `pb/`) + `internal/orchestrator/` (`tool_loop.go`).
