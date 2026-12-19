---
id: protocols-go-sdk-client
title: Remote Go SDK Client (pkg/gateway/client)
kind: guide
hub: protocols-and-sdk
summary: Standalone nested Go module (pkg/gateway/client/go.mod) with zero internal imports and one external dep (coder/websocket), offering scoped HTTP/SSE/WebSocket APIs.
code_paths:
  - pkg/gateway/client/go.mod
  - pkg/gateway/client/doc.go
  - pkg/gateway/client/client.go
  - pkg/gateway/client/options.go
  - pkg/gateway/client/streaming.go
  - pkg/gateway/client/realtime.go
  - pkg/gateway/client/types.go
tests:
  - pkg/gateway/client/client_test.go
  - pkg/gateway/client/example_test.go
  - pkg/gateway/client_security_test.go
depends_on:
  - protocols-http-api-overview
related:
  - protocols-go-sdk-embedded
  - protocols-mcp-hub
  - platform-error-taxonomy
rules:
  - AGENTS.md
  - .agents/rules/10-go-architecture.md
skills:
  - goroute-go-review
  - goroute-navigate
source_of_truth:
  - pkg/gateway/client/client.go
  - pkg/gateway/client/options.go
---

# Remote Go SDK Client (`pkg/gateway/client`)

`pkg/gateway/client` is a standalone nested Go module (`pkg/gateway/client/go.mod`, sole external dep `github.com/coder/websocket`) for remote GoRoute deployments. Guardrail tests run with `GOWORK=off` to enforce **zero** imports of `internal/*`, `pgx`, `go-redis`, or OpenTelemetry SDK packages so downstream binaries stay lean. CI, `Makefile`, `Dockerfile`, and `scripts/security-scan.sh` validate it independently with `GOWORK=off`.

## Least-Privilege Scoping & Safe HTTP Defaults (`client.go`, `options.go`)

```go
adminClient := client.New("https://gateway.example.com", os.Getenv("GATEWAY_API_KEY"))
// Derive a least-privilege tenant client that clears any inherited admin/master key:
tenantClient := adminClient.WithKey(os.Getenv("TENANT_VIRTUAL_KEY"))

res, err := tenantClient.Chat(ctx, "fast", "Summarize this incident.")
```

- **Key Isolation:** `Client.WithKey(virtualKey)` returns a shallow copy that clears `masterKey` so tenant code paths can never accidentally invoke `/admin/v1/*` endpoints. `Client.WithAdminKey(adminKey)` scopes an explicit admin copy.
- **Transport Timeouts:** Uses a cloned `http.Transport` with bounded dial (`10s`), TLS handshake (`10s`), response header (`60s`), and idle (`90s`) timeouts while keeping `Client.Timeout = 0` so long SSE streams rely on caller `context.Context` deadlines.
- **Bounded Response Reading:** Caps ordinary JSON and error bodies at `DefaultMaxResponseBytes` (`32 MiB`, configurable via option), returning `ErrResponseTooLarge` if exceeded so oversized upstream payloads cannot exhaust client memory.

## Supported Remote APIs

| Surface | Files | Capabilities |
| --- | --- | --- |
| **Chat & Streaming** | `client.go`, `streaming.go` | `Chat`, `ChatWithMessages`, `StreamChat`, `StreamChatWithMessages` (aggregated `ToolCalls`/`ExtraContent`, `ReasoningContent`, `FinishReason`, post-EOF `X-Gateway-Cost-Micros` HTTP trailer, and mid-stream error propagation) |
| **Responses & Tokenize** | `client.go`, `types.go` | `CreateResponse`, `Tokenize` (`/v1/tokenize` heuristic count) |
| **MCP & Files** | `client.go`, `types.go` | Scoped/Hub MCP JSON-RPC calls, tenant file upload/download helpers (streaming large bodies safely) |
| **Realtime WebSocket** | `realtime.go` | Bidirectional `/v1/realtime` session dialing and event framing |

## Neighbors

- **Depends on:** [HTTP API Overview](./http-api-overview.md)
- **Related:** [Embedded Go SDK](./go-sdk-embedded.md), [MCP Hub](./mcp-hub.md), [Error Taxonomy](../platform/error-taxonomy.md)
