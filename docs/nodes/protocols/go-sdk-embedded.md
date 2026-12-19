---
id: protocols-go-sdk-embedded
title: Embedded Go SDK (pkg/gateway)
kind: guide
hub: protocols-and-sdk
summary: Pure-public in-process GoRoute SDK with zero internal/ type leaks, PostgreSQL/Redis persistence options, custom auth/routing/guardrail hooks, and typed control-plane CRUD.
code_paths:
  - pkg/gateway/doc.go
  - pkg/gateway/sdk.go
  - pkg/gateway/types.go
  - pkg/gateway/auth.go
  - pkg/gateway/authz.go
  - pkg/gateway/routing.go
  - pkg/gateway/guardrails.go
  - pkg/gateway/admin.go
  - pkg/gateway/a2a.go
tests:
  - pkg/gateway/public_api_surface_test.go
  - pkg/gateway/sdk_test.go
  - pkg/gateway/sdk_routing_parity_test.go
  - pkg/gateway/streaming_sdk_test.go
  - pkg/gateway/auth_test.go
  - pkg/gateway/authz_test.go
  - pkg/gateway/guardrails_test.go
  - pkg/gateway/tristate_allowlist_test.go
  - pkg/gateway/example_test.go
depends_on:
  - platform-system-topology
  - finops-postgres-schema
related:
  - protocols-go-sdk-client
  - security-guardrails
  - security-rbac-and-capabilities
  - routing-prerouter-and-aliases
  - protocols-a2a-protocol
rules:
  - AGENTS.md
  - .agents/rules/10-go-architecture.md
skills:
  - goroute-go-review
  - goroute-navigate
source_of_truth:
  - pkg/gateway/sdk.go
  - pkg/gateway/types.go
  - pkg/gateway/public_api_surface_test.go
---

# Embedded Go SDK (`pkg/gateway`)

`pkg/gateway` embeds the full GoRoute inference router, FinOps engine, guardrails pipeline, MCP Hub, and A2A runtime directly inside any Go application without running a separate proxy binary.

## Strict Public Surface Boundary

`TestPublicAPISurfaceHasNoInternalTypeLeaks` (`public_api_surface_test.go`) uses `go/types` reflection to guarantee that zero `internal/*` types appear anywhere in `pkg/gateway`'s exported signatures. External Go modules import `github.com/goroute-ai/ai-gateway-go/pkg/gateway` cleanly using self-contained public types (`types.go`) and explicit `int64` micro-dollar fields.

## Initialization & Storage Options (`sdk.go`)

```go
gw, err := gateway.New(
    gateway.WithModelList(
        gateway.ModelEntry{ModelName: "fast", Model: "openai/gpt-4o-mini", APIKey: "os.environ/OPENAI_API_KEY"},
        gateway.ModelEntry{ModelName: "reasoning", Model: "anthropic/claude-sonnet-4-20250514", APIKey: "os.environ/ANTHROPIC_API_KEY"},
    ),
    gateway.WithPostgres(dsn), // runs embedded 0001_initial_schema migrations
    gateway.WithRedis(redisAddr),
)
if err != nil {
    return err
}
defer gw.Close()
```

- **Storage Backends:** Defaults to in-memory storage with ephemeral `MasterAdminKey` generation; configure `WithPostgres` (with pool options and embedded SQL migrations), `WithRedis`, and `WithLocalQuotaFallback` for production durability.
- **Data-Plane Calls:** `Chat`, `ChatWithMessages`, `StreamChat`, `StreamChatWithMessages` (SSE multi-turn/tool streaming with `ToolCalls`, `ReasoningContent`, `FinishReason`, `X-Gateway-Cost-Micros` HTTP trailer, and mid-stream error propagation), `CreateEmbedding`, `WithReasoningEffort`, `WithThinkingBudget`, `WithExtraParams`, plus MCP and A2A dispatch (`a2a.go`, opt-out via `WithA2A(false)`; defaults `PublicBaseURL` to its loopback origin when unset so embedded startup emits zero warnings). Production `pkg/gateway` has zero `testing`/`net/http/httptest` imports (enforced by `TestProductionFilesDoNotImportTestingPackages`).

## Pluggable Enterprise Hooks & Control-Plane CRUD

| Capability | Public API | Semantics |
| --- | --- | --- |
| **Custom Auth / Authz** | `CustomAuthenticator`, `CustomAuthorizer` (`auth.go`, `authz.go`) | Inject application-specific identity resolution and authorization without touching `internal/auth`. |
| **Custom Pre-Routing** | `WithPreRouterAlias`, custom pre-router hook (`routing.go`) | Declare smart aliases (`auto`, `fast`, `reasoning`, `router/*`) with resolved-target RBAC enforcement. |
| **In-Process Guardrails** | `WithGuardrailScanner`, `WithGuardrailOrgID` (`guardrails.go`) | Global (`OrgID: "*"`) or org-scoped scanners executing across sync chat, SSE streaming, and MCP JSON leaf redaction. |
| **Control-Plane CRUD** | `admin.go` methods | Typed CRUD for orgs, teams, users, virtual keys, tri-state allowlists (`tristate_allowlist_test.go`), quotas, guardrails, model groups, and deployments. |

Always call `gw.Close()` to drain background `SpendWorker`, outbox, and health-probe goroutines cleanly.

## Neighbors

- **Depends on:** [System Topology](../platform/system-topology.md), [PostgreSQL Schema](../finops/postgres-schema.md)
- **Related:** [Remote Go SDK Client](./go-sdk-client.md), [Guardrails](../security/guardrails.md), [RBAC & Capabilities](../security/rbac-and-capabilities.md), [PreRouter & Aliases](../routing/prerouter-and-aliases.md), [A2A Protocol](./a2a-protocol.md)
