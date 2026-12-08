---
id: protocols-http-api-overview
title: Unified HTTP API Surfaces, Headers & OpenAPI SSOT
kind: reference
hub: protocols-and-sdk
summary: Canonical endpoint families (/v1/*, /admin/v1/*, /auth/*, /scim/v2/*, /openai/v1/*, /anthropic/v1/*), inbound/outbound X-Gateway-* headers, and cursor pagination backed by OpenAPI specs.
code_paths:
  - docs/openapi/gateway.openapi.yaml
  - docs/openapi/mcp.openapi.yaml
  - docs/openapi/a2a.openapi.yaml
  - docs/openapi/scim.openapi.yaml
  - internal/openapi/gateway.gen.go
  - internal/server/server.go
  - internal/server/handlers_completions.go
  - internal/server/handlers_responses.go
  - internal/server/handlers_messages.go
  - internal/server/handlers_admin.go
tests:
  - internal/server/handlers_messages_test.go
  - internal/server/openapi_contract_test.go
  - internal/server/openapi_control_plane_contract_test.go
  - tests/e2e/core_gateway_test.go
depends_on:
  - platform-request-lifecycle
  - platform-error-taxonomy
related:
  - protocols-mcp-hub
  - protocols-a2a-protocol
  - protocols-go-sdk-client
  - protocols-operator-web-ui
  - routing-reasoning-and-sanitization
  - security-oidc-and-sessions
rules:
  - AGENTS.md
  - .agents/rules/30-contracts-and-storage.md
skills:
  - goroute-openapi-contract
  - goroute-navigate
source_of_truth:
  - docs/openapi/gateway.openapi.yaml
  - internal/server/server.go
---

# Unified HTTP API Surfaces, Headers & OpenAPI SSOT

All HTTP request and response contracts are governed by OpenAPI 3.1/3.0 specifications under `docs/openapi/` (`124` paths in `gateway.openapi.yaml`, plus `mcp.openapi.yaml`, `a2a.openapi.yaml`, and `scim.openapi.yaml`). Generated Go DTOs live in `internal/openapi/` (`make specgen`).

## Endpoint Families

| Route Group | Purpose | Auth Boundary |
| --- | --- | --- |
| `/v1/*` | OpenAI-compatible chat (`<= 10 MiB` body), legacy completions, responses, embeddings, moderations, images, audio STT/TTS, files, batches, tokenize, realtime WebSocket | Virtual Key, OIDC/JWT bearer, or RFC 7662 introspection |
| `/v1/messages`, `/v1/messages/count_tokens` | Native Anthropic Messages API wire contract (`thinking`/`output_config`, canonicalized `tool_choice`, `thinking_delta` SSE, `cache_creation_input_tokens`/`cache_read_input_tokens`) | Virtual Key / Data-plane JWT |
| `/openai/v1/*`, `/anthropic/v1/*` | Provider-prefixed compatibility aliases | Virtual Key / Data-plane JWT |
| `/v1/goroute/mcp/*`, `/mcp-rest/*` | Virtual Hub MCP aggregator, scoped servers, toolsets, progressive registry, plain REST bridge | Virtual Key + 3-state MCP RBAC |
| `/a2a/v1/*`, `/.well-known/agent-card.json` | A2A v1.0 discovery, task dispatch, Subscribe-First SSE streaming | Virtual Key (`is_public` opt-in for card discovery) |
| `/admin/v1/*` | Control-plane CRUD (orgs, teams, users, keys, vault credentials, groups, deployments, quotas, guardrails, observability, MCP/A2A admin) | Operator Session (`X-CSRF-Token`), RBAC Admin Key, or Break-Glass Master Key |
| `/auth/*` | OIDC PKCE browser SSO (`/auth/sso/{provider}/{login,callback}`), CLI device login (`/auth/cli/*`), `/auth/me`, `/auth/logout` | Public bootstrap / Signed `goroute_session` cookie |
| `/scim/v2/*` | 12 SCIM 2.0 `/Users` and `/Groups` endpoints (single-tx org-scoped provisioning) | SCIM Bearer Token |
| `/healthz`, `/readyz`, `/ui/*` | Liveness/readiness probes (`cache_status` reported on `/readyz`) and embedded Operator Web UI | Unauthenticated health / SPA assets |

## Credential Extraction & Common Headers

- **Credential Extraction:** Accepts `Authorization: Bearer <token>`, `x-api-key`, `api-key`, `x-goog-api-key`, or `auth.custom_api_key_header`. Supplying conflicting credentials across multiple headers is rejected.
- **Inbound Routing & Delegation Headers:** `X-Gateway-Allowed-Region`, `X-Gateway-Session-Id`, `X-Gateway-Preferred-Deployment-Id`, `X-Gateway-Priority`, `X-Gateway-Hedge-After-Ms`, `X-Gateway-Tags`, `X-Gateway-Tag-<Name>`, `X-Gateway-Impersonate-{User,Email}`, `X-Gateway-Delegated-{User-Id,Team-Id}`.
- **Outbound Telemetry & Safety Headers:** `X-Gateway-Request-Id`, `X-Trace-Id`, `X-Gateway-Provider`, `X-Gateway-Model`, `X-Gateway-Original-Model`, `X-Gateway-Cost-Micros`, `X-Gateway-Routing-Micros`, `X-Gateway-Latency-Ms`, `X-Gateway-Route-Reason`, `X-Gateway-Fallback-Attempted`, `X-Gateway-Budget-{Fallback,Throttled}`, `X-Gateway-Tier-Stepdowns`, `X-Gateway-Stream-Continued`, `X-Gateway-Cache`, `X-Gateway-Cache-{Type,Similarity}`, `X-Gateway-Guardrail-Action`, `X-Gateway-Output-Redacted`, `X-Gateway-Pricing-Status`, `X-Gateway-Key-{Deprecated,Revoke-At}`, `X-Gateway-Dropped-Params`, and `Retry-After`.
- **Bounded Admin Pagination:** List endpoints accept bounded `limit` and opaque cursor tokens (`cursor`/`next_cursor`), preventing unbounded table scans.

## Neighbors

- **Depends on:** [Request Lifecycle](../platform/request-lifecycle.md), [Error Taxonomy](../platform/error-taxonomy.md)
- **Related:** [MCP Hub](./mcp-hub.md), [A2A Protocol](./a2a-protocol.md), [Remote Go SDK Client](./go-sdk-client.md), [Operator Web UI](./operator-web-ui.md), [Reasoning & Sanitization](../routing/reasoning-and-sanitization.md), [OIDC & Sessions](../security/oidc-and-sessions.md)
