---
id: protocols-and-sdk
title: HTTP APIs, Agentic Protocols, Go SDK & Operator UI
kind: hub
summary: Unified OpenAPI HTTP surfaces, multi-release MCP Hub, A2A v1.0 durable agent protocol, autonomous tool orchestrator, embedded and remote Go SDKs, and embedded Operator Web UI.
children:
  - protocols-http-api-overview
  - protocols-mcp-hub
  - protocols-a2a-protocol
  - protocols-tool-orchestrator
  - protocols-go-sdk-embedded
  - protocols-go-sdk-client
  - protocols-operator-web-ui
---

# Protocols & SDK Hub

External wire interfaces, agentic protocol engines, Go SDK surfaces, and the embedded React Operator Web UI.

## Nodes

| Node | Kind | Covers |
| --- | --- | --- |
| [HTTP API Overview](../nodes/protocols/http-api-overview.md) | reference | Route groups (`/v1/*`, `/admin/v1/*`, `/auth/*`, `/scim/v2/*`), `X-Gateway-*` headers, pagination, OpenAPI SSOT |
| [MCP Hub](../nodes/protocols/mcp-hub.md) | architecture | 5-release MCP spec engine (`2024-11-05`–`2026-07-28`), transports, static-header Vault, progressive discovery, MRTR |
| [A2A Protocol](../nodes/protocols/a2a-protocol.md) | architecture | A2A v1.0 JCS/JWS signed agent cards (`is_public` fail-closed), gRPC server, SSE proxy/subscriber, `a2a/{slug}` |
| [Tool Orchestrator](../nodes/protocols/tool-orchestrator.md) | architecture | Server-side autonomous MCP tool loop, iteration caps, and `max_spend_micros` enforcement |
| [Embedded Go SDK](../nodes/protocols/go-sdk-embedded.md) | guide | Pure-public `pkg/gateway` embeddable library (`WithPostgres`, `WithRedis`, auth/routing/guardrail hooks) |
| [Remote Go SDK Client](../nodes/protocols/go-sdk-client.md) | guide | Thin remote `pkg/gateway/client` (zero `internal/` deps, Chat, StreamChat, StreamChatWithMessages, Responses, Tokenize, MCP, Realtime) |
| [Operator Web UI](../nodes/protocols/operator-web-ui.md) | architecture | Embedded React 18 + Vite + Tailwind SPA, WCAG 2.1 AA dark/light themes, CSP-safe SVG charts, Quickstart, Config explorer, `gen:types` & bundle budgets |

## Cross-Hub Links

- Back to [Knowledge Graph Root](../README.md)
- Related hubs: [Platform](./platform.md) · [Security & Identity](./security-and-identity.md) · [Operations](./operations.md)
