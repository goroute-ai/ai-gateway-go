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
  - internal/server/shutdown_joins_test.go
  - internal/server/semantic_cache_spend_test.go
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
  - AGENTS.md
  - .agents/rules/10-go-architecture.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/server/server.go
  - internal/server/handlers_inference.go
---

# Data-Plane & Control-Plane Request Lifecycle

Every inbound request enters Chi (`internal/server/server.go`) through security, tracing, and identity middleware before branching to the data plane or control plane.

## Synchronous Data Plane (`/v1/*`)

```mermaid
sequenceDiagram
    actor Client
    participant Ingress as Chi + Auth
    participant Guard as Validator/Guardrails
    participant Quota as Admission (Lua)
    participant Cache as Cache
    participant Router as Router (0-5)
    participant Adapter as Adapter
    participant Outbox as Outbox

    Client->>Ingress: POST /v1/chat/completions
    Ingress->>Ingress: Request-Id, traceparent, Host, Auth & RBAC
    Ingress->>Guard: Validation + pre_call guardrails
    Guard->>Quota: Atomic quota & micro-$ reservation
    Quota->>Cache: Lookup (local/redis/semantic)
    alt Cache HIT
        Cache-->>Client: 200 OK (X-Gateway-Cache: HIT, Cost: 0)
    else Cache MISS
        Cache->>Router: Stage 0 PreRouter -> 1-4 Filter/LB -> 5 Reliability
        Router->>Adapter: Sanitized canonical req (SSRF transport)
        Adapter-->>Router: CanonicalChatResponse + usage
        Router->>Guard: post_call guardrails
        Guard->>Outbox: Commit spend_event_outbox row
        Outbox-->>Client: 200 OK + X-Gateway-* headers
    end
    Ingress->>Quota: Post-response token/budget reconciliation
```

1. **Ingress & Identity:** Assigns `X-Gateway-Request-Id`, propagates W3C `traceparent`/`tracestate`, enforces `server.allowed_hosts` and security headers, and resolves Virtual Key (SHA-256), OIDC JWT, RFC 7662, or SDK `CustomAuthenticator` into `domain.IdentityContext`.
2. **Pre-Flight Validation (`internal/validation`):** Rejects invalid parameters (`temperature` outside `[0, 2]`, `top_p` outside `[0, 1]`, `max_tokens <= 0`), checks model capabilities (`supports_streaming`, `supports_tools`, `supports_vision`), and checks prompt context limits (deferring to Stage 2 when `context_window_fallbacks` or `default_fallbacks` exist).
3. **Guardrails & Quota Admission:** Runs `pre_call` guardrails, then acquires atomic Redis Lua RPM/TPM/ITPM/OTPM/TPD/concurrency and micro-dollar reservations (`internal/admission`).
4. **Cache & Routing (Stages 0–5):** Checks eligible caches; on miss, runs PreRouter, filtering (`internal/health`), priority tiers, load balancing, reliability/fallbacks, and wire translation.
5. **Settlement & Telemetry:** Runs `post_call` guardrails, commits `spend_event_outbox` before caching, reconciles Redis tokens/spend, and emits `X-Gateway-Cost-Micros` + routing headers.

## Real-Time SSE Streaming (`stream: true`)

- Streams `text/event-stream` (`no-cache`, `keep-alive`), flushing each `chat.completion.chunk` via `http.Flusher` with **2 MB scanner buffers** (`internal/adapter/sse`, `pkg/gateway/sdk.go`) so long reasoning/tool payloads never hit `bufio.ErrTooLong`.
- Persists progress in `stream_accounting_sessions` and renews Redis leases; mid-stream plain-text failures continue via `StreamContinuationManager` (`X-Gateway-Stream-Continued: true`) or emit `event: error` + `data: [DONE]`.

## Control Plane (`/admin/v1/*`, `/auth/*`, `/scim/v2/*`)

- `internal/server/handlers_{admin*,sso,scim}.go` decode JSON via `admin_decode.go` (`server.admin_strict_json`), enforce RBAC + `X-CSRF-Token` (cookie sessions), and delegate to `internal/controlplane`, `internal/scim`, or `internal/auth`.
- Mutations write atomically to Postgres, emit redacted `audit_logs` + `audit_siem_outbox`, and publish Redis invalidations (`gw:events:invalidation`).

## Graceful Shutdown & Detached Spend Bounds

- Synchronous post-response detached spend enqueues (semantic cache embeddings, realtime turns) use bounded `5s` `detachedSpendContext` (`context.WithTimeout(context.WithoutCancel(ctx), ...)`) so caller disconnects never drop billing or leak unbounded work.
- Idempotent `GatewayServer.Shutdown(ctx)` drains deterministically: `WaitHedgeDrains` → `reliability.Close` → `healthMon.Stop`/`discovery.Stop` → `StopQuotaRecovery` → `waitWorkers` → `spendWorker.Stop` → `softBudgetNotifier.Wait` → `auditSIEMSink.Close` → `telemetry.Shutdown` → `ownedCacheRedis.Close`.

## Neighbors

- **Depends on:** [System Topology](./system-topology.md), [Error Taxonomy](./error-taxonomy.md)
- **Related:** [Pre-Router & Smart Aliases](../routing/prerouter-and-aliases.md), [Filters & Load Balancing](../routing/filters-and-load-balancing.md), [Reliability & Fallbacks](../routing/reliability-and-fallbacks.md), [Response Caching](../routing/response-caching.md), [Guardrails](../security/guardrails.md), [Spend Outbox](../finops/spend-outbox.md)
