---
id: platform-request-lifecycle
title: Data-Plane & Control-Plane Request Lifecycle
kind: architecture
hub: platform
summary: Step-by-step execution pipeline for synchronous /v1/* inference, real-time SSE streaming with 2 MB scanner buffers, and /admin/v1/* control-plane mutations.
code_paths:
  - internal/server/server.go
  - internal/server/handlers_inference.go
  - internal/server/request_id.go
  - internal/server/admission.go
  - internal/validation/validator.go
  - internal/health/monitor.go
  - internal/adapter/sse
tests:
  - internal/server/server_integration_test.go
  - internal/validation/validation_test.go
  - internal/health/health_test.go
depends_on:
  - platform-system-topology
  - platform-error-taxonomy
related:
  - routing-prerouter-and-aliases
  - routing-filters-and-load-balancing
  - routing-reliability-and-fallbacks
  - routing-response-caching
  - security-guardrails
  - finops-spend-outbox
rules:
  - .agents/rules/00-core-invariants.md
  - .agents/rules/10-go-architecture.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/server/server.go
  - internal/server/handlers_inference.go
---

# Data-Plane & Control-Plane Request Lifecycle

Every inbound request enters the Chi router in `internal/server/server.go` through baseline security, tracing, and identity middleware before branching to the data plane or control plane.

## Synchronous Data Plane (`/v1/*`)

```mermaid
sequenceDiagram
    actor Client
    participant Ingress as Chi Middleware + Auth
    participant Guard as Validator & Guardrails
    participant Quota as Admission (Redis Lua)
    participant Cache as Response Cache
    participant Router as Router (Stages 0-5)
    participant Adapter as Provider Adapter
    participant Outbox as Spend Outbox

    Client->>Ingress: POST /v1/chat/completions
    Ingress->>Ingress: X-Gateway-Request-Id, W3C traceparent, Host allowlist, Auth & RBAC
    Ingress->>Guard: Pre-flight validation + pre_call guardrails
    Guard->>Quota: Atomic multi-descriptor quota & micro-$ reservation
    Quota->>Cache: Lookup (local / redis / redis-semantic)
    alt Cache HIT
        Cache-->>Client: 200 OK (X-Gateway-Cache: HIT, Cost: 0)
    else Cache MISS
        Cache->>Router: Stage 0 PreRouter -> Stage 1-4 Filter/LB -> Stage 5 Reliability
        Router->>Adapter: Sanitized canonical request over SSRF transport
        Adapter-->>Router: Normalized CanonicalChatResponse + usage
        Router->>Guard: post_call output guardrails
        Guard->>Outbox: Commit durable spend_event_outbox row
        Outbox-->>Client: 200 OK + X-Gateway-* telemetry headers
    end
    Ingress->>Quota: Post-response token & budget reconciliation
```

1. **Ingress & Identity:** Assigns `X-Gateway-Request-Id`, propagates W3C `traceparent`/`tracestate`, enforces `server.allowed_hosts` and security headers, and resolves Virtual Key (SHA-256), OIDC JWT, RFC 7662 token, or SDK `CustomAuthenticator` into `domain.IdentityContext`.
2. **Pre-Flight Validation (`internal/validation`):** Rejects out-of-range parameters (`temperature` outside `[0, 2]`, `top_p` outside `[0, 1]`, `max_tokens <= 0`), verifies model capabilities (`supports_streaming`, `supports_tools`, `supports_vision`), and checks prompt context limits (deferring to Stage 2 when `context_window_fallbacks` or `default_fallbacks` are configured).
3. **Input Guardrails & Quota Admission:** Runs built-in + external `pre_call` guardrails, then acquires atomic Redis Lua RPM/TPM/ITPM/OTPM/TPD/concurrency and micro-dollar budget reservations (`internal/admission`).
4. **Response Cache & Routing (Stages 0–5):** Checks eligible non-streaming caches; on miss, runs PreRouter, candidate filtering (excluding unhealthy deployments tracked by `internal/health`), priority tiers, load balancing, reliability/fallbacks, and provider wire translation.
5. **Settlement & Telemetry:** Runs `post_call` output guardrails, commits a durable spend outbox row before writing to response cache, reconciles actual vs. estimated tokens in Redis, and emits `X-Gateway-Cost-Micros` and routing headers.

## Real-Time SSE Streaming (`stream: true`)

- Sets `Content-Type: text/event-stream`, `Cache-Control: no-cache`, and `Connection: keep-alive`, flushing every normalized `chat.completion.chunk` frame immediately via `http.Flusher`.
- Allocates **2 MB scanner line buffers** (`internal/adapter/sse`, `pkg/gateway/sdk.go`) instead of Go's 64 KB default so long reasoning chains and large tool arguments never hit `bufio.ErrTooLong`.
- Tracks in-flight streaming progress in `stream_accounting_sessions` for crash recovery and renews Redis concurrency/budget leases periodically.
- Mid-stream plain-text failures can continue on an alternate deployment via `StreamContinuationManager` (`X-Gateway-Stream-Continued: true`), or emit a structured `event: error` frame followed by `data: [DONE]`.

## Control Plane (`/admin/v1/*`, `/auth/*`, `/scim/v2/*`)

- Handlers in `internal/server/handlers_{admin*,sso,scim}.go` decode JSON via `admin_decode.go` (`server.admin_strict_json` rejects unknown fields), verify operator RBAC + `X-CSRF-Token` (on cookie sessions), and delegate business logic to `internal/controlplane`, `internal/scim`, or `internal/auth`.
- Mutations write atomically to PostgreSQL, emit redacted `audit_logs` + `audit_siem_outbox` entries, and publish Redis Pub/Sub invalidation events (`gw:events:invalidation`) to evict L1 caches across pods.

## Neighbors

- **Depends on:** [System Topology](./system-topology.md), [Error Taxonomy](./error-taxonomy.md)
- **Related:** [Pre-Router & Smart Aliases](../routing/prerouter-and-aliases.md), [Filters & Load Balancing](../routing/filters-and-load-balancing.md), [Reliability & Fallbacks](../routing/reliability-and-fallbacks.md), [Response Caching](../routing/response-caching.md), [Guardrails](../security/guardrails.md), [Spend Outbox](../finops/spend-outbox.md)
