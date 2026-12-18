---
id: protocols-mcp-hub
title: Multi-Release MCP Hub, Transports, Vault & Progressive Discovery
kind: architecture
hub: protocols-and-sdk
summary: 5-release YAML spec-generated MCP engine (2024-11-05 to 2026-07-28), Streamable/SSE/Stdio/OpenAPI transports, AAD static-header Vault, progressive handles, MRTR tokens, and tool authz.
code_paths:
  - cmd/mcpgen/main.go
  - internal/mcp/hub.go
  - internal/mcp/spec_profile.go
  - internal/mcp/transport.go
  - internal/mcp/transport_stateful_streamable.go
  - internal/mcp/adapter_2024_sse.go
  - internal/mcp/transport_stdio.go
  - internal/mcp/transport_openapi.go
  - internal/mcp/static_headers_vault.go
  - internal/mcp/progressive_discovery.go
  - internal/mcp/round_trip_token.go
  - internal/mcp/tool_authz.go
  - internal/mcp/cache.go
  - internal/mcp/rest_bridge.go
  - internal/mcp/spec/registry.gen.go
  - internal/mcp/spec/validator.go
tests:
  - internal/mcp/mcp_test.go
  - internal/mcp/schema_conformance_test.go
  - internal/mcp/static_headers_vault_test.go
  - internal/mcp/progressive_and_openapi_test.go
  - internal/mcp/tool_authz_test.go
  - internal/mcp/session_pinning_and_discovery_test.go
  - internal/mcp/spec/registry_test.go
depends_on:
  - platform-request-lifecycle
  - security-allowlists-and-scim
  - security-guardrails
  - security-vault-and-kek-rotation
related:
  - protocols-tool-orchestrator
  - protocols-http-api-overview
  - security-upstream-auth
  - finops-redis-keyspace
rules:
  - AGENTS.md
  - .agents/rules/20-security-and-auth.md
  - .agents/rules/30-contracts-and-storage.md
skills:
  - goroute-openapi-contract
  - goroute-go-review
source_of_truth:
  - internal/mcp/hub.go
  - internal/mcp/spec_profile.go
  - internal/mcp/static_headers_vault.go
---

# Multi-Release MCP Hub, Transports, Vault & Progressive Discovery

GoRoute's MCP Hub (`internal/mcp`) aggregates upstream MCP servers behind one governed multi-tenant gateway with strict JSON-Schema validation, SSRF protection, Vault-encrypted credentials, and scalar-leaf guardrail DLP.

## 5-Release YAML Spec Engine (`cmd/mcpgen`, `internal/mcp/spec`)

All five official MCP protocol schemas (`2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`, `2026-07-28`) live in `docs/specs/mcp/<version>/schema.yaml` and are compiled by `cmd/mcpgen` into `internal/mcp/spec` (deterministic gzipped JSON `schemas/<ver>/schema.json.gz`, Draft-07 and Draft 2020-12 `jsonschema/v6` validators + typed structs, verified by `cmd/specgen`). `SpecProfile` (`spec_profile.go`) governs ingress validation, JSON-RPC batching (`2025-03-26` only), and response shaping; operators switch active releases live via `PUT /admin/v1/mcp/spec` (`mcp_runtime_settings` + Redis Pub/Sub reload).

- **`2026-07-28` (default stateless core):** Pure Streamable HTTP `POST` (`server/discover`, `subscriptions/listen` `POST` SSE), mirrored headers (`Mcp-Method`, `Mcp-Name`, `Mcp-Param-*` with RFC 2047-style base64 sentinels), `-32022` / `-32021` negotiation errors.
- **`2025-03-26` / `2025-06-18` / `2025-11-25` (`transport_stateful_streamable.go`):** Manages `initialize` and `Mcp-Session-Id` in Redis (`gw:mcp25:sess:{id}`) cryptographically pinned to `SHA-256(OrgID:VirtualKeyID:UserID)` (mismatch rejects with `-32002`; upstream `404`/`410` maps to `-32025`).
- **Additional Transports:** Legacy `2024-11-05` SSE (`adapter_2024_sse.go`), governed local `stdio` (`transport_stdio.go`), OpenAPI-to-MCP bridge (`transport_openapi.go`), and plain HTTP REST bridge (`/mcp-rest/*`, `rest_bridge.go`).

## Security, Vault, Caching & Progressive Discovery

- **Static-Header Vault (`static_headers_vault.go`):** Encrypts non-empty `mcp_servers.static_headers` as `vault:<cipherHex>:<dekHex>` AES-256-GCM envelopes bound to canonical AAD `("mcp_servers", "static_headers:<header>", orgID, serverID)`, failing closed on unreadable envelopes and re-wrapping atomically during KEK rotation.
- **3-State Tool Authorization (`tool_authz.go`):** Virtual Hub `tools/list`, `resources/list`, and `prompts/list` fan out in parallel across servers allowed by the caller's tri-state RBAC allowlist (`_meta["goroute.ai/server_outcomes"]` reports partial failures).
- **Progressive Discovery (`progressive_discovery.go`):** `GET /v1/goroute/mcp/registry` returns lightweight catalogs with opaque handles `tool_hdl_<HMAC-SHA256(OrgID || ServerSlug || ToolName || SchemaHash)>` plus meta-tools `search_tools` and `get_tool_schema`; schema drift invalidates stale handles (`404`/`410`).
- **MRTR Resumption & Binary HMAC Cache (`round_trip_token.go`, `cache.go`):** Single-use anti-replay MRTR tokens (`gw:mcp:mrtr:jti:{jti}`) prevent replay of elicitation continuations. Length-prefixed binary HMAC-SHA256 cache keys (`gw:mcp:cache:{hmac}`) prohibit delimiter collisions and never cache `InputRequiredResult`, `requestState`, or MRTR continuations.

## Neighbors

- **Depends on:** [Request Lifecycle](../platform/request-lifecycle.md), [Allowlists & SCIM](../security/allowlists-and-scim.md), [Guardrails](../security/guardrails.md), [Vault & KEK Rotation](../security/vault-and-kek-rotation.md)
- **Related:** [Tool Orchestrator](./tool-orchestrator.md), [HTTP API Overview](./http-api-overview.md), [Upstream Auth](../security/upstream-auth.md), [Redis Keyspace](../finops/redis-keyspace.md)
