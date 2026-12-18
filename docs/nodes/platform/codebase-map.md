---
id: platform-codebase-map
title: Codebase Map (57 Go Packages, Web UI & Tests)
kind: reference
hub: platform
summary: Authoritative directory and package ownership map covering all 57 Go packages, OpenAPI/protocol contracts, SQL migrations, Operator Web UI, and test suites.
code_paths:
  - cmd/catalog-sync
  - cmd/gateway
  - cmd/goroute
  - cmd/mcpgen
  - cmd/specgen
  - internal/bufpool
  - internal/domain
  - internal/requestctx
  - internal/runtimecfg
  - internal/httpx
  - internal/config
  - internal/logger
  - internal/server
  - internal/controlplane
  - internal/admission
  - internal/bootstrap
  - internal/health
  - internal/validation
  - internal/openapi
  - internal/openapi/providers
tests:
  - internal/server/route_parity_test.go
  - tests/guardrails/arch_boundaries_test.go
depends_on:
  - platform-system-topology
related:
  - platform-architecture-status
  - routing-providers-matrix
  - finops-postgres-schema
  - protocols-operator-web-ui
rules:
  - .agents/rules/10-go-architecture.md
  - .agents/rules/60-documentation.md
skills:
  - goroute-navigate
  - goroute-openapi-contract
source_of_truth:
  - internal/server/server.go
  - Makefile
---

# Codebase Map (57 Go Packages, Web UI & Tests)

Authoritative package directory for GoRoute AI Gateway. All 57 Go packages (excluding generated versioned MCP leaf profiles `internal/mcp/spec/v20*`) are grouped by domain below.

## Executables & Code Generators (`cmd/` — 5 Packages)

| Package | Role |
| --- | --- |
| `cmd/gateway` | Main standalone gateway binary (`serve`, `migrate`, `-validate-config`) |
| `cmd/goroute` | Operator/developer CLI client (OIDC device login, key/route inspection) |
| `cmd/specgen` | OpenAPI, MCP, A2A digest, ADR, and Knowledge Graph verifier/generator (`make specgen`) |
| `cmd/mcpgen` | Multi-release MCP YAML schema → Go package generator (`docs/specs/mcp/`) |
| `cmd/catalog-sync` | Embedded model catalog normalizer and drift verifier (`make catalog-sync`) |

## Core, Config, Transport & Services (`internal/` — 24 Packages)

| Package(s) | Role |
| --- | --- |
| `internal/domain`, `internal/requestctx`, `internal/httpx`, `internal/redaction`, `internal/bufpool`, `internal/runtimecfg` | Pure-stdlib Layer 0 types, context helpers, HTTP writers, redactor, buffer pools, cgroup memlimit |
| `internal/config`, `internal/logger`, `internal/observability` | YAML/env config loading & validation, scrubbed `slog` wrapper, pure OTLP/HTTP 3-signal telemetry & UI metrics snapshot |
| `internal/server` | Thin Chi HTTP/gRPC transport, composition root, strict JSON decoding (`admin_decode.go`), audit redaction (`audit_redaction.go`), security headers |
| `internal/controlplane`, `internal/admission`, `internal/bootstrap`, `internal/audit` | Extracted application services: admin governance & KEK rotation (`validation.go`, `config_sanitizer.go`), budget/quota admission, startup bootstrap, SIEM sink & retention |
| `internal/files`, `internal/batches`, `internal/scim` | Files storage & quota service, durable batch worker pool, SCIM v2 users/groups atomic provisioning |
| `internal/health`, `internal/validation`, `internal/modelcatalog`, `internal/modelmgmt` | Active deployment health monitor, pre-flight schema/capability validator, 235-model embedded catalog, 4-layer model discovery worker |
| `internal/openapi`, `internal/openapi/providers`, `internal/ui` | Generated OpenAPI DTOs (`gateway.gen.go`, provider wire types), embedded Operator Web UI static server (`//go:embed all:dist`) |

## Routing, Adapters, Security, FinOps & Protocols (`internal/` — 26 Packages)

| Package(s) | Role |
| --- | --- |
| `internal/router`, `internal/cache` | Stage 0–5 routing engine (pre-routers, filters, priority tiers, PTU sharing, 7 LB strategies, reliability, SSE continuation) and single-backend response cache |
| `internal/adapter`, `internal/adapter/{openai,anthropic,gemini,groq,openrouter,ollama,sse}` | OpenAPI-first provider adapters, BaseURL/media SSRF helpers, 2 MB SSE reader/writer |
| `internal/auth`, `internal/auth/{vault,session,rotation,upstream}`, `internal/security/network` | Virtual key/OIDC/JWT auth, RBAC, ABAC (`exports.go`), AES-256-GCM Vault & KEK coordinator, session cookies, key rotation, upstream IAM strategies, outbound SSRF policy/client |
| `internal/guardrails`, `internal/guardrails/drivers` | Built-in PII/injection/toxicity/regex engine, SSE sliding-window redactor, MCP leaf DLP, `generic_http` & `openai_moderation` external drivers |
| `internal/finops`, `internal/ratelimit`, `internal/storage` | Micro-dollar calculator & durable spend outbox worker, Redis Cluster Lua rate limiter & recovery worker, independent Postgres (`postgres_*.go`) / Memory (`memory_*.go`) / Redis stores |
| `internal/mcp`, `internal/mcp/spec`, `internal/a2a`, `internal/a2a/pb`, `internal/orchestrator` | Multi-release MCP Hub (`round_trip_token.go`, static-header Vault), A2A v1.0 HTTP/gRPC/SSE engine (`stream_proxy.go`, `stream_subscriber.go`) + protobufs, autonomous tool-loop orchestrator |

## Public SDK, Frontend, Schema & Verification (`pkg/` — 2 Packages + Assets)

| Path | Role |
| --- | --- |
| `pkg/gateway`, `pkg/gateway/client` | Pure-public embeddable Go SDK and zero-`internal/`-dep remote HTTP/SSE/Realtime client |
| `web/` | React 18 Operator UI (`web/src/{views,ui,a11y}/`, `openapi.gen.ts`, `eslint.config.js`, `check-budget.mjs`) |
| `migrations/`, `docs/openapi/`, `docs/specs/` | Consolidated reversible SQL baseline (`0001_initial_schema.{up,down}.sql`), 10 OpenAPI contracts, pinned MCP/A2A specs |
| `tests/{guardrails,e2e,ui-e2e,prod-docker,cache-prod-docker,obs-prod-docker,verification}/` | AST boundary & complexity guardrails, live Postgres/Redis E2E, Playwright UI E2E, HA Docker stacks, chaos/load/DR harness |

## Neighbors

- **Depends on:** [System Topology](./system-topology.md)
- **Related:** [Architecture Status](./architecture-status.md), [Providers Matrix](../routing/providers-matrix.md), [PostgreSQL Schema](../finops/postgres-schema.md), [Operator Web UI](../protocols/operator-web-ui.md)
