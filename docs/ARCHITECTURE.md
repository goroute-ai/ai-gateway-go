# Enterprise AI Gateway (Pure Go) — Complete High-Level & Low-Level Architecture Specification

> **Document Status**: Production Reference Architecture (`v0.4.0`)  
> **Target Runtime**: Go version declared in `go.mod` (`net/http` + `go-chi/chi/v5`), PostgreSQL 16+, Redis 8+  
> **Provider Integrations**: OpenAPI-first adapters under `internal/adapter/` (`openai`, `anthropic`, `groq`, `openrouter`, `ollama`, `gemini`); consult those packages for exact wire translation.  
> **Contract Architecture**: Gateway and provider OpenAPI contracts are maintained under `docs/openapi/`. `make specgen` regenerates gateway/provider DTOs and multi-release MCP types (`cmd/mcpgen`), validates all contracts, and checks `/v1`, `/admin/v1`, `/auth`, and provider alias route parity (`124` OpenAPI paths). A2A protobuf generation is documented in `docs/specs/a2a/v1.0/generate.go`.

---

## Table of Contents

1. [Executive Summary & Architectural Vision](#1-executive-summary--architectural-vision)
2. [High-Level System Design (HLD)](#2-high-level-system-design-hld)
   - [2.1 Enterprise AI Control Plane & Multi-Protocol Architecture](#21-enterprise-ai-control-plane--multi-protocol-architecture)
   - [2.2 Data Plane vs. Control Plane Topology](#22-data-plane-vs-control-plane-topology)
   - [2.3 End-to-End Request Lifecycle (Synchronous vs. Asynchronous Paths)](#23-end-to-end-request-lifecycle-synchronous-vs-asynchronous-paths)
   - [2.4 Horizontal Scalability, Caching Hierarchy & Fault Tolerance](#24-horizontal-scalability-caching-hierarchy--fault-tolerance)
3. [Low-Level Design (LLD) — Component-by-Component Engineering](#3-low-level-design-lld--component-by-component-engineering)
   - [3.1 Component 1: OpenAPI Specification & Provider Adapter Engine](#31-component-1-openapi-specification--provider-adapter-engine)
   - [3.2 Component 2: 4-Layer Model Management & Automated Discovery Service](#32-component-2-4-layer-model-management--automated-discovery-service)
   - [3.3 Component 3: 6-Stage Routing Engine (PreRouter, FilterChain, Tiers & Load Balancer)](#33-component-3-6-stage-routing-engine-prerouter-filterchain-tiers--load-balancer)
   - [3.4 Component 4: Reliability Manager (Retries, Priority Tiers, Fallbacks & Mid-Stream Continuation)](#34-component-4-reliability-manager-retries-priority-tiers-fallbacks--mid-stream-continuation)
   - [3.5 Component 5: Dual-Boundary Authentication, Identity, RBAC & Credential Vault](#35-component-5-dual-boundary-authentication-identity-rbac--credential-vault)
   - [3.6 Component 6: Distributed Rate Limiting & Quota Engine (Redis Lua)](#36-component-6-distributed-rate-limiting--quota-engine-redis-lua)
   - [3.7 Component 7: FinOps Cost Calculation & Durable Spend Pipeline](#37-component-7-finops-cost-calculation--durable-spend-pipeline)
   - [3.8 Component 8: Exact-Match Response Caching](#38-component-8-exact-match-response-caching)
   - [3.9 Component 9: Embedded Operator Web UI & Streaming Chat Playground](#39-component-9-embedded-operator-web-ui--streaming-chat-playground)
4. [Storage Architecture: PostgreSQL Schema & Redis Keyspace](#4-storage-architecture-postgresql-schema--redis-keyspace)
   - [4.1 Entity-Relationship Diagram](#41-entity-relationship-diagram)
   - [4.2 PostgreSQL Table Definitions](#42-postgresql-table-definitions)
   - [4.3 Redis Keyspace & TTL Matrix](#43-redis-keyspace--ttl-matrix)
5. [Model Context Protocol (MCP Multi-Release Spec-Generated Engine)](#5-model-context-protocol-mcp-multi-release-spec-generated-engine)
6. [Agent-to-Agent Protocol (A2A v1.0) Service Engine](#6-agent-to-agent-protocol-a2a-v10-service-engine)
7. [Codebase Structure & Operational Runbook](#7-codebase-structure--operational-runbook)
8. [Architecture Status Matrix](#8-architecture-status-matrix)

---

## 1. Executive Summary & Architectural Vision

Modern production AI systems interact with multiple frontier and high-throughput LLM providers (`OpenAI`, `Anthropic`, `Groq`, `OpenRouter`, `Ollama`, and `Google Gemini`). Directly coupling client applications to individual provider SDKs creates severe operational bottlenecks:
- **Fragmented APIs**: Divergent request schemas, tool-calling formats, system prompt conventions, and streaming wire protocols (SSE vs. NDJSON).
- **Reliability Risks**: Single-provider outages, regional `429 Too Many Requests` rate limits, and `529 Overloaded` errors directly impact end users without automated multi-region retries and cross-provider fallback chains.
- **Security & Governance Gaps**: Distributing raw OpenAI or Anthropic master API keys across dozens of microservices makes rotation, revocation, and per-service model access control impossible.
- **Uncontrolled AI Spend**: Lack of real-time token accounting, per-team/per-key budgets, and pre-request quota enforcement leads to runaway cloud bills.

The design aims for low-overhead routing, resilient streaming, typed contracts, and single-binary deployment. Treat this document as architectural intent; use the current code and [codebase map](./CODEBASE_MAP.md) to confirm runtime behavior.

This gateway implements the complete **Tier-1 Enterprise AI Gateway stack in pure Go**, combining:
1. **OpenAPI-First Contract Parity (`ADR-0001`)**: Gateway, SCIM, MCP, A2A, and 6 upstream provider contracts live under `docs/openapi/`. `docs/openapi/gateway.codegen.yaml` generates typed Go DTO models only (`models: true`, `std-http-server: false`, `strict-server: false`) via pinned `oapi-codegen` v2.8.0; `web/` generates matching TypeScript schema types via pinned `openapi-typescript`. Live `chi.Walk` parity tests enforce 1:1 route coverage across all 11 mounted route groups, `kin-openapi` validates runtime payloads, and `cmd/specgen` verifies all 10 OpenAPI specs, embedded MCP YAML schemas, A2A protobuf SHA-256 digests, and architecture ADR links.
2. **Modular Application Services & Independent Storage (`ADR-0002`, `ADR-0003`, `ADR-0004`)**: Business orchestration lives in dedicated packages (`internal/files`, `internal/batches`, `internal/admission`, `internal/scim`, `internal/bootstrap`, `internal/audit`, `internal/controlplane`, and leaf auth packages `internal/auth/{vault,session,rotation}`), while `internal/server` remains a thin HTTP/gRPC transport and composition root with zero direct `s.repo.*` calls in handlers. `PostgresRepository` operates independently with zero shadow in-memory fallback, and external Go callers can import the thin remote SDK `pkg/gateway/client` without pulling server, Postgres, Redis, or OTel SDK dependencies.
3. **Low-Overhead Data Plane**: Redis and in-memory caches keep policy lookups fast. Spend accounting synchronously commits a compact event to a PostgreSQL outbox before the gateway reports success; a background worker delivers each event idempotently to the spend ledger.

---

## 2. High-Level System Design (HLD)

### 2.1 Enterprise AI Control Plane & Multi-Protocol Architecture

The gateway is structured as a cohesive **Enterprise AI Control Plane** maintaining a central policy, identity, and shared execution layer surrounded by thin protocol adapters:

```
             MCP Clients       OpenAI Clients       A2A Clients
                  │                  │                   │
                  ▼                  ▼                   ▼
             MCP Adapter       OpenAI Adapter       A2A Adapter
           (JSON-RPC / REST)  (Inference/Bridge)    (HTTP/gRPC)
                  │                  │                   │
                  └──────────────────┼───────────────────┘
                                     │
                                     ▼
                        [Unified Gateway Core Engine]
                  ┌──────────────────┬──────────────────┐
                  │ Identity Context │ RBAC & Guardrails│
                  │ Rate Limiters    │ FinOps Ledger    │
                  └──────────────────┴──────────────────┘
                                     │
                                     ▼
                          [Shared Execution Layer]
                  ┌──────────────────┬──────────────────┐
                  │ Inference Router │ MCP Hub Engine   │
                  │ (Reliability)    │ (List/Call Tools)│
                  │ A2A Router Svc   │ Tool Loop Engine │
                  └──────────────────┴──────────────────┘
                                     │
                                     ▼
                        [Upstream Transport Layer]
                  ┌──────────────────┬──────────────────┐
                  │ Streamable HTTP  │ AWS SigV4 Signer │
                  │ OpenAPI Adapter  │ Enterprise OAuth │
                  │ gRPC Client      │ Stdio Sandbox    │
                  └──────────────────┴──────────────────┘
```

The gateway is partitioned into nine foundational subsystems:

| Subsystem | Core Responsibilities | Primary Go Packages |
| :--- | :--- | :--- |
| **1. AI Traffic Gateway** | Unified OpenAI-compatible API (`124` OpenAPI paths: `27` `/v1`, `84` `/admin/v1`, `9` `/auth`, `4` provider aliases, plus `/scim/v2/*`), 6-stage intelligent pre-routing & modality routing (`PreRouter`, `DeploymentFilterChain`, `Deployment.Priority` tiers, 7 LB strategies, hedged racing, `PriorityScheduler`, PTU priority capacity), retries, specialized fallbacks, mid-stream SSE continuation & translation, and uniform `X-RateLimit-*` headers. | `internal/server`, `internal/router`, `internal/adapter`, `internal/openapi` |
| **2. AI Governance & Security** | Dual-boundary authentication, Virtual API Keys (`sk-gw-...` + grace-period rotation + `KeySecretSink`), Multi-tenant RBAC (Org $\rightarrow$ Team $\rightarrow$ Project $\rightarrow$ User $\rightarrow$ Key with `team_member_permissions` and self-service enforcement), `(org_id, oidc_issuer, oidc_subject)` federated OIDC/SSO/CLI login with PKCE `S256`, SCIM v2 provisioning, impersonation/delegation, `CustomAuthenticator`, 4-layer model access control, AES-256-GCM credential vault & transactional Master KEK rotation. | `internal/auth`, `internal/modelmgmt`, `pkg/gateway` |
| **3. AI FinOps & Quotas** | Integer micro-dollar precision token cost calculation ($1 = 1,000,000\ \mu\$$), multi-dimensional & per-model quota descriptors, simultaneous multi-window budgets (`hourly`, `daily`, `weekly`, `monthly`, `rolling_24h`, `never`) with atomic PostgreSQL cold recovery, soft budget alerts/throttling, temporary key budget boosts, PTU team shares, and priority classes. | `internal/finops`, `internal/ratelimit`, `internal/router` |
| **4. AI Model Lifecycle Automation** | Scheduled background discovery of new/deprecated models from provider APIs, capability & pricing registry enrichment, tenant subscription filtering. | `internal/modelmgmt` |
| **5. AI Observability & Audit** | OpenTelemetry (OTLP/HTTP) 3-signal export (GenAI traces, dot-separated `gen_ai.*`/`gateway.*` metrics, level-filtered post-scrub logs default-on when `otel.enabled: true`), W3C `traceparent` across all 6 adapters, canonical secret/PII redaction, structured JSON logs, immutable spend & governance audit ledgers, and durable leased HMAC-signed SIEM webhook outbox (`audit_siem_outbox`). | `internal/observability`, `internal/redaction`, `internal/logger`, `internal/finops`, `internal/server` |
| **6. MCP Hub & Tool Registry** | Spec-generated 5-release MCP hub (`2024-11-05`–`2026-07-28`, UI-switchable via `PUT /admin/v1/mcp/spec`), Plain REST Bridge (`/mcp-rest/*`), Progressive Tool Discovery (`/v1/goroute/mcp/registry` & 256-bit handles), Governed OpenAPI adapter, Stdio process sandboxing, tool pinning. | `cmd/mcpgen`, `internal/mcp/spec`, `internal/mcp` |
| **7. A2A Protocol Engine** | Linux Foundation A2A v1.0, Native gRPC Service (`lf.a2a.v1.A2AService`), OpenAI Chat Completions bridge (`model: "a2a/{slug}"`), JCS/JWS cryptographic cards, Subscribe-First SSE task streaming, transactional outbox with DLQ. | `internal/a2a` |
| **8. Autonomous Orchestrator & Enterprise Auth** | Server-side recursive tool loop orchestrator with zero double-billing FinOps ledger accounting, `DistributedTokenCache` & opt-in AWS RDS IAM, AWS SigV4 signing, CIMD with S256 PKCE, RFC 9207 & 8707 validation, RFC 8693 token exchange. | `internal/orchestrator`, `internal/auth/upstream`, `internal/storage` |
| **9. Operator Web UI & Playground** | Embedded SPA console at `/ui/` (`internal/ui`, `web`) with fail-closed 15-view role-aware RBAC (`usePermissions()`), OIDC SSO & Break-Glass Key sign-in (`LoginView`), CLI device approval (`/ui/cli`, `CLILoginView`), multi-turn streaming chat playground with token & latency telemetry, interactive model catalog & PTU/priority explorer, FinOps & multi-window quota/scope controls (`QuotasTab`, `TempBudgetModal`), consolidated Guardrails Console & dry-run Simulator, upstream credentials preflight validator, and read-only `ConfigView`. | `internal/ui`, `web` |

---

### 2.2 Data Plane vs. Control Plane Topology

```mermaid
flowchart TB
    subgraph Clients["Client Applications & AI Agents"]
        App1["Microservices & Web Apps\n(OpenAI Python/TS/Go SDKs)"]
        App2["Autonomous AI Agents\n(LangGraph / CrewAI / Custom)"]
        Admin["Platform Engineering\n(Admin API / Dashboard / CLI)"]
    end

    subgraph Edge["Ingress & Load Balancing"]
        LB["L7 Load Balancer / Kubernetes Ingress\n(TLS 1.3 Termination, HTTP/2, Connection Draining)"]
    end

    subgraph Cluster["Horizontally Scaled Go AI Gateway Cluster (No Sticky Sessions; Per-Pod L1 Caches)"]
        direction TB
        subgraph DataPlane["Data Plane (/v1/* Hot Path — Measured p50 2.75µs / p95 8.792µs / p99 35.916µs / p99.9 2.843125ms)"]
            AuthMW["1. Auth & RBAC Middleware\n(L1 Memory + L2 Redis Lookup)"]
            RateLimitMW["2. Quota & Budget Guard\n(Single Atomic Redis Lua Script)"]
            RespCache["3. Response Cache\n(local · redis · redis-semantic)"]
            PreRouter["4. Stage 0: PreRouter Registry\n(Heuristic / Semantic / Quality / Adaptive Bandit / Session Pin)"]
            Stage1Router["5. Stage 1-3: FilterChain & Priority Tiers\n(Plugins, Region, Tags, Budgets, Affinity, Priority)"]
            Stage2LB["6. Stage 4: Deployment Load Balancer\n(7 Strategies + Hedged Fastest-Response Racing)"]
            Reliability["7. Stage 5: Reliability & Scheduler\n(PriorityScheduler, RetryPolicy, Specialized Fallbacks, SSE Continuation)"]
            AdapterLayer["8. OpenAPI Provider Adapters & SSE Normalizer\n(OpenAI · Anthropic · Groq · OpenRouter · Ollama · Google Gemini)"]
        end

        subgraph ControlPlane["Control Plane (/admin/v1/* & Background Daemons)"]
            AdminAPI["Admin REST API\n(Orgs, Teams, Keys, Vault, Routing, Spend)"]
            DiscoveryWorker["Automated Model Discovery Worker\n(Redis Leader-Locked 6h Polling)"]
            SpendWorker["Durable Spend Outbox Worker\n(Postgres Outbox -> Idempotent Spend Ledger)"]
            PubSubInvalidator["Redis Pub/Sub Cache Invalidator\n(Best-Effort Cross-Pod L1 Eviction)"]
        end
    end

    subgraph BackingStores["Distributed State & Durable Storage"]
        Redis[("Redis 8+ Cluster\n- Rate Limit Counters (RPM/TPM/Conc)\n- Real-Time Spend Accumulators\n- Deployment Cooldowns & Latency EWMA\n- L2 Identity & KV/Semantic Response Cache\n- Pub/Sub Event Bus")]
        Postgres[("PostgreSQL 16+\n- 4-Layer Model Catalogue & Policies\n- Multi-Tenant Orgs, Teams, Users, Keys\n- AES-256-GCM Encrypted Credentials\n- Retention-Pruned Spend & Audit Logs")]
    end

    subgraph Upstreams["Supported OpenAPI-First Upstream Providers"]
        Native["Certified OpenAPI-First Adapters\n- OpenAI (Chat, Responses, Realtime WS, Images, Audio, Files, Batches)\n- Anthropic Claude (Messages API, Thinking & Streaming)\n- Groq (Low-Latency Inference & Whisper/Audio)\n- OpenRouter (Multi-Model Unified Routing)\n- Ollama (Local/Cloud OpenAI-Compatible Inference)\n- Google Gemini (GenerateContent, Embeddings & CountTokens)"]
        CompatProfiles["OpenAI-Compatible Provider Profiles\n- Groq OpenAI-compatible chat/audio/models\n- OpenRouter unified model routing\n- Ollama /v1 chat, completions, embeddings"]
        CustomDialect["Per-Credential Dialect Overrides\n- base_url normalization, static headers, optional Bearer auth"]
        CatalogEngine["Embedded Model Catalogue Engine\n- Audited model/provider records\n- Tri-state capabilities & micro-dollar pricing\n- In-memory lookup (`internal/modelcatalog`)"]
    end

    App1 & App2 -->|"POST /v1/chat/completions\nAuthorization: Bearer sk-gw-..."| LB
    Admin -->|" /admin/v1/*\nBearer MasterKey / AdminJWT"| LB
    LB --> AuthMW
    LB --> AdminAPI

    AuthMW --> RateLimitMW --> RespCache --> PreRouter --> Stage1Router --> Stage2LB --> Reliability --> AdapterLayer
    AdapterLayer ==>|"Commit outbox before success"| SpendWorker

    AuthMW <-->|"L2 Cache"| Redis
    RateLimitMW <-->|"Lua Eval"| Redis
    Stage2LB <-->|"EWMA & Cooldowns"| Redis
    PubSubInvalidator <-->|"SUBSCRIBE gw:events:*"| Redis
    AdminAPI ==>|"CRUD + Publish Invalidation"| Postgres
    AdminAPI -.->|"PUBLISH"| Redis
    DiscoveryWorker ==>|"Upsert Global Catalogue"| Postgres
    SpendWorker ==>|"Claim outbox + idempotent ledger insert"| Postgres
    SpendWorker -.->|"INCRBY Spend"| Redis

    AdapterLayer --> Native
    AdapterLayer --> CompatProfiles
    AdapterLayer --> CustomDialect
    AdapterLayer -.->|"Catalogue metadata"| CatalogEngine
```

---

### 2.3 End-to-End Request Lifecycle (Synchronous vs. Asynchronous Paths)

#### Synchronous Hot Path (Steps 1–7)
1. **Ingress & Request Normalization**:
   - The HTTP server assigns a unique `X-Gateway-Request-Id` (UUIDv4), initializes request context timeouts, and parses the incoming OpenAI-compatible JSON body into `domain.CanonicalChatRequest`.
2. **Boundary 1 Authentication (`internal/auth`)**:
   - Extracts `Authorization: Bearer sk-gw-...`.
   - Computes `SHA-256(token)` in ~150ns.
   - Queries **L1 In-Memory Cache** (per-pod `sync.Map` with TTL). On miss, queries **L2 Redis** (`gw:auth:key:v3:<cache_epoch>:<hash>`). On miss, queries **PostgreSQL** and populates L2 + L1.
   - Validates that the Virtual Key, its parent Team, and its Organization are `is_active = true` and `expires_at > now()`.
3. **4-Layer RBAC & Model Policy Check (`internal/auth/rbac.go`)**:
   - Verifies that the requested model (or routing alias `auto`/`fast`/`reasoning`) is permitted by:
     1. Virtual Key's `allowed_models` list (if restricted),
     2. Team's `allowed_models` list (if restricted),
     3. Organization's **Layer 3 Model Policy** (`org_model_policies.is_enabled = true`),
     4. Organization's **Layer 2 Provider Subscription** (`org_provider_subscriptions.is_enabled = true`).
   - **Fail-Closed Guarantee**: If repository queries fail due to database timeout or connection errors, GoRoute immediately fails closed with `HTTP 500 auth_repository_error`, preventing unauthorized model access during degraded states.
4. **Pre-Flight Token Estimation & Atomic Rate-Limit / Budget Check (`internal/ratelimit`)**:
   - Computes fast prompt token estimate (`EstimateRequestTokens(req)`).
   - Executes `check_and_increment.lua` on Redis in a **single network round-trip**:
     - Verifies Virtual Key, Team, and Organization accumulated spend is below `max_budget_micros`.
     - Verifies and increments `RPM` (+1), `TPM` (+estimated tokens), and `Concurrent Requests` (+1) across Key, Team, and Org scopes.
   - If any threshold is breached, immediately short-circuits with `HTTP 429 Too Many Requests` (`Retry-After` header + standard OpenAI error payload).
5. **Response Cache Lookup (`internal/cache`)**:
   - Single-backend response cache selected via `cache.type`: `"local"` (bounded in-memory LRU, default), `"redis"` (direct Redis KV), or `"redis-semantic"` (Redis 8+ RediSearch KNN cosine similarity on Hash documents).
   - For eligible non-streaming requests (`temperature == 0`, `seed != nil`, or `Cache-Control` / `X-Gateway-Cache-Control: enabled`/`force`), checks the configured backend scoped strictly to `(org_id, team_id, virtual_alias, model)`. Embeddings caching is disabled by default (`cache.excluded_call_types: ["embedding"]`) to protect shared Redis memory; opt in via `excluded_call_types: []` or configure a dedicated cache Redis (`cache.redis_addr`).
   - On cache hit, returns the cached response immediately (`X-Gateway-Cache: HIT`, `X-Gateway-Cache-Type: exact|semantic`, and `X-Gateway-Cache-Similarity` on semantic hits) with `X-Gateway-Cost-Micros: 0` and zero upstream calls.
6. **6-Stage Model Routing & Candidate Filtering (`internal/router`)**:
   - **Stage 0 (PreRouterRegistry)**: Resolves virtual aliases (`auto`, `router/heuristic`, `router/semantic`, `router/quality`, `router/adaptive`, or custom `PreRouter` hooks) and session affinity pins (`AffinityStore`). Also supports comma-separated hedged racing (`model-a,model-b`) and dynamic `provider/model` auto-provisioning from the embedded 235-model catalogue (`internal/modelcatalog`: `catalog.json.gz` + `verified_overrides.json`) if the tenant has an active credential. Fails closed (HTTP 404) on unconfigured explicit models or uncallable providers without custom endpoints.
   - **Stages 1–3 (Group Resolution, Filter Chain & Priority Tiers)**: `DeploymentFilterChain` evaluates `RBACEngine.AuthorizeDeployment` (fail-closed on repo errors), health & staleness (`health_staleness_threshold`), 3-state CB cooldowns, context windows, region, `&`/`!` tag expressions, deployment RPM/TPM/budget caps & provider budgets, affinity hints, and registered `RoutingPlugin` filters. Surviving candidates are grouped by ascending `Deployment.Priority` tier. Warm group/deployment/credential hydration is served from a revisioned, TTL-capped routing snapshot (`router.routing_snapshot_ttl`, default `10s`) that is evicted immediately by local admin/provisioning mutations and by cross-replica invalidation events, so revoked credentials never outlive the TTL.
   - **Stages 4–5 (Load Balancer & Scheduler)**: Selects the optimal deployment using the configured strategy (`weighted-shuffle`, `round-robin`, `least-busy`, `latency-based`, `fastest-response`, `usage-based-headroom`, or `lowest-cost`), optionally bounded by `PriorityScheduler`. Adaptive signals, affinity pins, and bandit updates use Redis with graceful fallback to process-local observations (`gateway.routing.signal_degraded` OTLP counter + warning log).
7. **Reliability Loop, Specialized Fallbacks & SSE Continuation (`internal/router/reliability.go` + `internal/adapter`)**:
   - Decrypts the deployment's upstream API key from the in-memory/vault cache (`internal/auth/vault`) and transforms `CanonicalChatRequest` into the target provider's OpenAPI or protocol schema.
   - Executes the request (or `fastest-response` hedged race):
     - Evaluates per-exception `RetryPolicy` (`rate_limit_retries`, `timeout_retries`, `server_error_retries`, etc.) with full-jitter backoff + `Retry-After` handling, adaptive failure-rate `CooldownPolicy` + lone-deployment safety net, and ascending `Deployment.Priority` tier step-downs (`X-Gateway-Tier-Stepdowns`).
     - If all tiers in the primary `ModelGroup` are exhausted, walks `context_window_fallbacks`, `content_policy_fallbacks`, `fallback_targets` (with per-target `overrides`), `fallback_group_ids`, or `router.default_fallbacks` (`X-Gateway-Fallback-Attempted: true`).
     - If `enable_mid_stream_continuation: true` is active and a plain-text SSE stream breaks mid-response, `StreamContinuationManager` stitches an assistant-prefill continuation (`X-Gateway-Stream-Continued: true`).

#### Post-Processing Path (Steps 8–9)
8. **Quota Reconciliation**:
   - Decrements the in-flight concurrency counter (`DECR gw:rl:conc:<key_id>`).
   - Adjusts the current minute's TPM counter by `(ActualTotalTokens - EstimatedPromptTokens)`.
9. **FinOps Cost Calculation & Durable Outbox (`internal/finops`)**:
   - Computes exact micro-dollar cost from `(PromptTokens, CachedTokens, CompletionTokens, ReasoningTokens)` using the model's pricing rates.
   - Commits each `SpendEvent` to `spend_event_outbox` before the request reports success. A persistence failure is returned to the request handler.
   - Background workers claim outbox rows using `FOR UPDATE SKIP LOCKED`, insert into `spend_logs` idempotently by event ID, and mark rows delivered. Bounded retries use backoff; exhausted rows enter `dead_letter`. Expired processing leases are reclaimed after restart.

---

### 2.4 Horizontal Scalability, Caching Hierarchy & Fault Tolerance

```mermaid
flowchart LR
    subgraph Pod["Gateway Pod Memory (L1)"]
        L1Key["L1 Key Cache\n(TTL: 15s)"]
        L1Model["L1 Model/Routing Cache\n(TTL: 30s)"]
        LocalRL["No Local Quota Fallback\n(HTTP 503 for governed requests)"]
    end

    subgraph RedisCluster["Redis Cluster (L2 Shared Fabric)"]
        L2Key["L2 Key Cache\n(TTL: 5m)"]
        LuaRL["Atomic Lua Rate Limiter"]
        PubSub["Pub/Sub Invalidation Channel"]
    end

    subgraph DB["PostgreSQL 16 (Source of Truth)"]
        PG["Durable Tables & Retention-Pruned Ledgers"]
    end

    L1Key -->|Miss| L2Key -->|Miss| PG
    PubSub -.->|"Evict on Key/Policy Update"| L1Key & L1Model
    LuaRL -.->|"Redis unavailable"| LocalRL
```

1. **Horizontal Pod Scaling**: Any number of Gateway instances can run concurrently. No sticky sessions are required; each pod keeps warm L1 key, model, routing, and response-cache state that is invalidated by policy mutations and TTLs.
2. **Measured Routing Throughput & Latency (2026-12-04, real PostgreSQL 16 + Redis 8)**:
   - `8000` routing operations completed in `13.76775 ms` (`581,068 ops/s`). The cold SQL/2-hop path value was `2` with `0` measured PostgreSQL calls; warm SQL/hop was `0.0003`.
   - End-to-end latency was p50 `2.75µs`, p95 `8.792µs`, p99 `35.916µs`, and p99.9 `2.843125 ms`.
   - `pgxpool` recorded `36` acquires and `21.156129 ms` total wait with `emptyAcquire=1`; `heapAlloc=3 MB`, `goroutines=5`, and `resolveErrors=0`.
3. **Redis Circuit Breaker (`sony/gobreaker`)**:
   - Every Redis operation is wrapped in a fast timeout (`50ms`) and circuit breaker (trips after 5 consecutive network failures, resets after `10s`).
   - When Redis is unavailable, requests with configured limits fail with HTTP 503. The gateway does not switch to per-process counters because replica-local state cannot preserve tenant-wide limits.
4. **Outbound Connection Pooling**:
   - Provider and outbound webhook calls share the SSRF-guarded `network.Policy` transport. Defaults are `MaxConnsPerHost: 256`, `MaxIdleConnsPerHost: 64`, `MaxIdleConns: 256`, `IdleConnTimeout: 90s`, and `ForceAttemptHTTP2: true`, avoiding ephemeral port exhaustion and TLS handshake latency under load.
5. **Multi-Pod Cache Invalidation**:
   - When virtual keys or policies are revoked via the control plane, GoRoute broadcasts an `InvalidationEvent` containing `KeyHash`, `KeyID`, and `OrgID` over Redis Pub/Sub (`gw:events:invalidation`) and bumps the relevant auth cache epochs.
   - Each gateway instance evicts the key from its local L1 in-process memory map when the invalidation is delivered; L1 entries also expire at their short TTL, so a delayed or dropped Pub/Sub message cannot keep a revoked key cached indefinitely.

---

## 3. Low-Level Design (LLD) — Component-by-Component Engineering

---

### 3.1 Component 1: OpenAPI Specification & Provider Adapter Engine

#### 3.1.1 Centralized OpenAPI Specification Hub (`docs/openapi/`)
All official upstream and public gateway OpenAPI 3.0 / 3.1 YAML specifications are organized in `docs/openapi/`:

| Specification File | OpenAPI Version | Upstream Vendor | Key Operations Modeled |
| :--- | :--- | :--- | :--- |
| `docs/openapi/gateway.openapi.yaml` | `3.1.0` | **Public Unified Gateway** | `27` `/v1` paths, `84` `/admin/v1` paths, `9` `/auth` paths, `4` provider aliases (`124` total paths, verified via `cmd/specgen`) |
| `docs/openapi/openai.openapi.yaml` | `3.0.0` | **OpenAI** | `createChatCompletion` (`/v1/chat/completions`), `createEmbedding` (`/v1/embeddings`), `listModels` (`/v1/models`) |
| `docs/openapi/anthropic.openapi.yaml` | `3.0.0` | **Anthropic Claude** | `POST /v1/messages` (`MessageRequestBody`, `MessageResponse`), `POST /v1/messages/count_tokens`, `GET /v1/models` |
| `docs/openapi/groq.openapi.yaml` | `3.0.3` | **Groq** | `POST /openai/v1/chat/completions`, `POST /openai/v1/completions`, `POST /openai/v1/audio/*`, `GET /openai/v1/models` |
| `docs/openapi/openrouter.openapi.yaml` | `3.0.3` | **OpenRouter** | `POST /api/v1/chat/completions`, `GET /api/v1/models` |
| `docs/openapi/ollama.openapi.yaml` | `3.0.3` | **Ollama** | `POST /v1/chat/completions`, `POST /v1/completions`, `POST /v1/embeddings`, `GET /api/tags`, `GET /v1/models` |
| `docs/openapi/gemini.openapi.yaml` | `3.0.3` | **Google Gemini** | `POST /v1beta/models/{model}:generateContent`, `:streamGenerateContent?alt=sse`, `:embedContent`, `:batchEmbedContents`, `:countTokens`, `GET /v1beta/models` |

#### 3.1.2 Build-Time Code Generation (`cmd/specgen`, `cmd/mcpgen` + `go generate`)
Executing `make specgen` generates typed Go DTO models from `docs/openapi/gateway.openapi.yaml` (`models: true` only; `std-http-server: false`, `strict-server: false` per [ADR-0001](./adr/0001-openapi-contract-strategy.md)), provider DTOs from `docs/openapi/*.openapi.yaml`, and all 5 MCP release packages from `docs/specs/mcp/*/schema.yaml`, then runs `cmd/specgen` to validate all 10 OpenAPI contracts (`gateway`, `scim`, `mcp`, `a2a`, and 6 providers), embedded MCP YAML schemas, committed A2A protobuf SHA-256 digests, and Architecture Status Matrix / ADR alignment. The generated gateway output is:
- `internal/openapi/gateway.gen.go` (generated with pinned `oapi-codegen` v2.8.0)

Checked-in provider wire DTO packages:
- `internal/openapi/providers/openai_types.go`
- `internal/openapi/providers/anthropic_types.go`
- `internal/openapi/providers/groq_types.gen.go`
- `internal/openapi/providers/openrouter_types.gen.go`
- `internal/openapi/providers/ollama_types.gen.go`
- `internal/openapi/providers/gemini_types.gen.go`

Runtime route registration in `internal/server/` stays on `go-chi/chi/v5` directly to support SSE streaming, WebSockets, multipart uploads, and custom middleware chains, while 1:1 route coverage across all 11 mounted route groups is verified against the live router via `chi.Walk` (`internal/server/route_parity_test.go`) and runtime payload shapes are checked via `kin-openapi` contract tests. On the frontend, `web/package.json` runs `openapi-typescript` (`npm run gen:types`) to emit `web/src/types/openapi.gen.ts` from `docs/openapi/gateway.openapi.yaml` with CI freshness enforcement.

#### 3.1.3 Semantic Translation Deep-Dive

##### A. Anthropic Claude (`anthropic.openapi.yaml` $\leftrightarrow$ Canonical OpenAI Schema)
1. **Authentication & Version Headers**:
   - Injects `x-api-key: <decrypted_key>` and `anthropic-version: 2023-06-01` (as mandated by `AnthropicVersionHeader` in `anthropic.openapi.yaml`).
   - If `reasoning_effort` or thinking budget is requested, injects `thinking: {"type": "enabled", "budget_tokens": N}`.
   - **Thinking Parameter Compatibility**: When thinking is active, Anthropic forbids customized temperatures. The adapter automatically omits `temperature` and `top_p` to avoid upstream 400 rejection.
2. **System Prompt Extraction**:
   - Anthropic `/v1/messages` forbids `role: "system"` inside the `messages` array. The adapter extracts all `system` and `developer` messages from `CanonicalChatRequest.Messages`, concatenates them into Anthropic's top-level `system` field, and ensures strictly alternating `user` / `assistant` roles.
3. **Tool Definitions & Tool Results**:
   - OpenAI `tools[].function.{name, description, parameters}` $\rightarrow$ Anthropic `tools[].{name, description, input_schema}`.
   - Assistant `tool_calls` $\rightarrow$ Anthropic `assistant` message with `content: [{type: "tool_use", id, name, input}]`.
   - **Strict Role Alternation on Tool Results**: OpenAI outputs consecutive `role: "tool"` messages for parallel tool calls. Because Anthropic strictly requires user/assistant turn alternation, the adapter merges consecutive tool results into a single `user` message with multiple `tool_result` content blocks.
4. **Real-Time SSE Event State Machine**:
   - Anthropic emits typed SSE events (`event: message_start`, `event: content_block_start`, `event: content_block_delta`, `event: message_delta`, `event: message_stop`).
   - The adapter parses each event and emits standard OpenAI `chat.completion.chunk` frames:
     - `message_start` $\rightarrow$ captures `message.usage.input_tokens` and emits initial chunk with `delta: {role: "assistant"}`.
     - `content_block_start` (`type == "tool_use"`) $\rightarrow$ emits chunk with `delta.tool_calls[{index, id, type: "function", function: {name: ...}}]`.
     - `content_block_delta` (`text_delta`) $\rightarrow$ emits `delta.content`.
     - `content_block_delta` (`thinking_delta`) $\rightarrow$ emits `delta.reasoning_content`.
     - `content_block_delta` (`input_json_delta`) $\rightarrow$ emits `delta.tool_calls[{index, function: {arguments: partial_json}}]`.
     - `message_delta` $\rightarrow$ captures `usage.output_tokens`, maps `stop_reason` (`end_turn` $\rightarrow$ `stop`, `max_tokens` $\rightarrow$ `length`, `tool_use` $\rightarrow$ `tool_calls`), and emits final chunk + `data: [DONE]\n\n`.

##### B. Groq, OpenRouter & Ollama (`groq.openapi.yaml`, `openrouter.openapi.yaml`, & `ollama.openapi.yaml` $\leftrightarrow$ Canonical OpenAI Schema)
- **Groq (`internal/adapter/groq`)**: Dispatches OpenAI-compatible chat, legacy completion, audio transcription/translation, and `/openai/v1/models` discovery using `groq_types.gen.go` DTOs and high-speed Bearer auth.
- **OpenRouter (`internal/adapter/openrouter`)**: Dispatches unified multi-model requests via `/api/v1/chat/completions` and `/api/v1/models` using `openrouter_types.gen.go` DTOs, translating `reasoning_effort` hints (`openrouter_reasoning`) and extracting credit/usage metadata.
- **Ollama (`internal/adapter/ollama`)**: Dispatches local or TLS-fronted cloud inference via `/v1/chat/completions`, `/v1/completions`, and `/v1/embeddings` alongside native `/api/tags` discovery (with `/v1/models` fallback) using `ollama_types.gen.go` DTOs, optional Bearer auth, root or `/v1` base URL normalization, and fail-closed SSRF enforcement.

##### C. OpenAI Reasoning Models (`o1`, `o3`, `o3-mini`)
1. **Developer Role Mapping**:
   - Reasoning models reject `role: "system"`. The adapter automatically normalizes `system` messages into `role: "developer"`.
2. **Completion Token & Sampling Parameter Normalization**:
   - Automatically maps `max_tokens` to `max_completion_tokens`.
   - Strips unsupported sampling parameters (`temperature`, `top_p`) that cause upstream 400 parameter validation errors on reasoning models.

---

### 3.2 Component 2: 4-Layer Model Management & Automated Discovery Service

To serve multi-tenant enterprises cleanly, model governance is architected across **4 orthogonal layers**:

1. **Layer 1 — Global Model Catalogue (`global_models`)**:
   - The master inventory of known models across `openai`, `anthropic`, `groq`, `openrouter`, `ollama`, and `gemini`.
   - Tracks `provider`, `model_name`, `display_name`, `max_input_tokens`, `max_output_tokens`, capabilities (`supports_streaming`, `supports_tools`, `supports_vision`, `supports_reasoning`, `supports_embeddings`), default pricing (`input_cost_micros_per_1m`, `output_cost_micros_per_1m`, `cached_input_cost_micros_per_1m`), and `lifecycle_status` (`discovered`, `active`, `preview`, `deprecated`, `retired`).
2. **Layer 2 — Organization Provider Subscriptions (`org_provider_subscriptions`)**:
   - Defines which LLM vendors an organization is subscribed to (e.g., Org A is subscribed to `openai` and `anthropic`; Org B enables `groq`, `openrouter`, `ollama`, and `gemini`).
3. **Layer 3 — Organization Model Availability Policies (`org_model_policies`)**:
   - Even if an organization subscribes to OpenAI and the Global Catalogue discovers a brand-new preview model, that model is **not** exposed to the organization's developers until enabled in `org_model_policies` (or matched by an org auto-approval policy).
   - `GET /v1/models` returns **strictly** the intersection of `Layer 1 (Active) ∩ Layer 2 (Org Subscribed Providers) ∩ Layer 3 (Org Enabled Models) ∩ VirtualKey/Team Allowed Models`.
4. **Layer 4 — Customer Deployments & Model Groups (`model_groups` & `model_deployments`)**:
   - Maps a logical model alias (`gpt-4.1`, `fast`, `reasoning`, `auto`) to one or more concrete provider endpoints, each bound to an encrypted `ProviderCredential`, regional base URL, traffic `weight`, `rpm_capacity`, and `tpm_capacity`.

---

### 3.3 Component 3: 6-Stage Routing Engine (PreRouter, FilterChain, Tiers & Load Balancer)

```mermaid
flowchart TD
    Req["Incoming Request\nmodel: 'auto' | 'router/semantic' | 'router/quality' | 'router/adaptive' | 'fast' | 'model-a,model-b'"]
    PreRoute{"Stage 0: PreRouterRegistry & Affinity\n(Heuristic / Semantic / Quality / Bandit / Session Pin)"}
    Resolve["Stage 1: IntelligentRouter\n(ModelGroup Resolution + Fallback Chains)"]
    Filter["Stage 2: DeploymentFilterChain\n(Health+Staleness, 3-State CB, Context Window, Region, &/! Tags, Dep/Provider Budgets, RoutingPlugin)"]
    Tier["Stage 3: Priority Tier Grouping\n(Ascending Deployment.Priority)"]
    Strategy{"Stage 4: LoadBalancer.Select"}
    Strategies["weighted-shuffle | round-robin | least-busy\nlatency-based | fastest-response | usage-based-headroom | lowest-cost"]
    Sched["Stage 5: PriorityScheduler & Execution\n(Bounded Queue + Hedged Race)"]

    Req --> PreRoute --> Resolve --> Filter --> Tier --> Strategy --> Strategies --> Sched
```

---

### 3.4 Component 4: Reliability Manager (Retries, Priority Tiers, Fallbacks & Mid-Stream Continuation)

The Reliability Manager wraps deployment execution with five coordinated recovery mechanisms:

1. **Per-Exception `RetryPolicy` & Intra-Tier Retries**:
   - Evaluates per-class retry budgets (`rate_limit_retries`, `timeout_retries`, `server_error_retries`, `auth_error_retries`, `not_found_retries`, `bad_request_retries`, `default_retries`).
   - Uses **Full-Jitter Exponential Backoff** (`sleep = rand(0, min(maxDelay, baseDelay * 2^attempt))`), honoring upstream `Retry-After` headers when present and within `maxDelay`.
2. **Sliding-Window + Failure-Rate Circuit Breaker & Lone-Deployment Safety Net**:
   - Trips a deployment to **Cooldown** (`gw:router:{dep:<dep_id>}:cooldown`) when failures reach `failure_threshold` (`allowed_fails`), on `401`/`403` auth errors, or when 1-minute failure rates (`fails_1m / reqs_1m`) exceed `cooldown_policy.failure_rate_threshold` at or above `min_requests_per_minute`.
   - Enforces a **lone-deployment safety net** so transient non-auth errors on the sole remaining deployment never permanently blackhole all traffic.
3. **Priority Tier Step-Down (`Deployment.Priority`)**:
   - Exhausts all eligible candidates and retries in tier `0` before stepping to tier `1`, `2`, etc., recording `X-Gateway-Tier-Stepdowns` and `X-Gateway-Route-Reason: priority_tier_stepdown`.
4. **Specialized & Cross-Provider Fallback Chains (`fallback_chains.go`)**:
   - Routes `context_length_exceeded` errors through `context_window_fallbacks`, content/safety blocks through `content_policy_fallbacks`, and remaining errors through `fallback_targets` (supporting per-target parameter `overrides`), `fallback_group_ids`, or global `router.default_fallbacks`, setting `X-Gateway-Fallback-Attempted: true`.
5. **Mid-Stream SSE Continuation (`stream_continuation.go`)**:
   - When `enable_mid_stream_continuation: true` is active and a plain-text SSE stream disconnects after emitting tokens, `StreamContinuationManager` re-routes with accumulated assistant prefill and adjusted `max_tokens`, emitting `X-Gateway-Stream-Continued: true`.

---

### 3.5 Component 5: Dual-Boundary Authentication, Identity, RBAC & Credential Vault

#### Boundary 1: Client $\rightarrow$ Gateway Authentication & Enterprise Identity
- **Virtual API Keys (`sk-gw-<8char_id>-<36char_secret>`)**:
  - Generated using `crypto/rand`; only `SHA-256(full_key)` is persisted (`virtual_keys.key_hash`) and compared via `crypto/subtle.ConstantTimeCompare`.
  - **Multi-Source Extraction & Grace Rotation**: Extracts keys consistently across `Authorization: Bearer`, `x-api-key`, `api-key`, `x-goog-api-key`, or `auth.custom_api_key_header`, rejecting contradictory multi-header credentials. Scheduled or manual rotations record prior hashes in `virtual_key_deprecated_hashes` and emit `X-Gateway-Key-Deprecated` / `X-Gateway-Key-Revoke-At` headers during grace.
- **Federated OIDC & Token Introspection**:
  - Multi-issuer asymmetric OIDC/JWT verification (`RS256`–`PS512`, `ES256`–`ES512`, `EdDSA`; `auth.oidc_issuers[]`, `auth.enable_data_plane_jwt`) binds subjects explicitly via `(org_id, oidc_issuer, oidc_subject)` (`0034`), supports explicit claim-to-key mappings (`jwt_key_mappings`) and ABAC rules (`access_group_rules`), and prevents implicit cross-issuer email account linking.
  - Supports RFC 7662 token introspection / OIDC UserInfo (`auth.introspection` with lazy OIDC Discovery endpoint resolution), SCIM 2.0 `/scim/v2/*` provisioning with single-transaction tenant-scoped group updates, and service-key impersonation/delegation (`X-Gateway-Impersonate-*`, `X-Gateway-Delegated-*`).
- **Operator OIDC SSO Sessions & Embedded SDK Auth**:
  - Browser & CLI sign-in (`/auth/sso/*`, `/auth/cli/*`) enforces OpenID Connect PKCE `S256`, `nonce`, and `at_hash` verification, issues signed `goroute_session` cookies (`operator_sessions`) with CSRF protection (`X-CSRF-Token`), and supports RP-Initiated Logout (`end_session_url`) alongside `GATEWAY_MASTER_ADMIN_KEY` break-glass access.
  - Embedded SDK callers can install `gateway.WithCustomAuthenticator` (`CustomAuthModeOff`/`On`/`Auto`, `AuthDecision`, `RunPostChecks`).

#### Boundary 2: Gateway $\rightarrow$ Provider Credential Vault (`internal/auth/vault`) & Cloud IAM
- Upstream API keys (`sk-proj-...`, `sk-ant-...`, `gsk_...`, `sk-or-...`) are never stored in plaintext in PostgreSQL.
- **Envelope Encryption Scheme**:
  1. Generate a fresh 256-bit **Data Encryption Key (DEK)** via `crypto/rand`.
  2. Encrypt the raw provider API key with the DEK using **AES-256-GCM** (`nonce_data` + `ciphertext_data`).
  3. Encrypt the DEK itself with the gateway's 256-bit **Master Key Encryption Key (KEK)** using **AES-256-GCM** (`nonce_dek` + `ciphertext_dek`).
  4. Zero out the plaintext DEK in memory after encryption.
- **Cloud IAM & `DistributedTokenCache`**: Opt-in `storage.rds_iam` and `auth.allow_ambient_cloud_iam` resolve short-lived PostgreSQL AWS RDS IAM credentials, while `internal/auth/upstream.DistributedTokenCache` (`gw:upstream_token:*`) coalesces and shares upstream OAuth2 and token-exchange credentials across replicas.

---

### 3.6 Component 6: Distributed Rate Limiting & Quota Engine (Redis Lua)

Rate limiting and spend budgets are enforced atomically across **Virtual Key**, **Team**, **User**, **Organization**, **End User**, **Tag**, **Model Access Group**, and **Agent Session** descriptors (including per-model patterns via `quota_policies`) for:
- **RPM, TPM, ITPM, OTPM, TPD**, **Max Concurrent In-Flight Requests**, and **Session Iteration Caps**
- **Hierarchical Hard Budgets, Temporary Increases & Multi-Window Budgets (`hourly`, `daily`, `weekly`, `monthly`, `rolling_24h`, `never`)**
- **Soft Budget Webhooks, Throttling & Model Fallbacks** (`finops.soft_budget_*`, `X-Gateway-Budget-Throttled`, `X-Gateway-Budget-Fallback`, `X-Gateway-Original-Model`) and **PTU / Priority Capacity Sharing** (`deployment_ptu_shares`, `priority_classes`)

All descriptor checks execute inside `internal/ratelimit/scripts/check_descriptors.lua` (with `check_and_increment.lua` for fast-path checks and `reconcile_descriptors.lua` / `renew_descriptors.lua` for post-call settlement and streaming reservation leases) in a **single atomic Redis `EVALSHA` call**, guaranteeing zero race conditions across concurrent gateway pods.

#### Rolling 24-Hour Window Cold Recovery Boundary
- **`rolling_24h` Windows**: Unlike periodic `daily`, `weekly`, and `monthly` limits, `rolling_24h` spend is tracked in at most **288 five-minute Redis Hash buckets** (`gw:dq:{org:<org_id>}:roll24h:v2:<entity>:buckets`), aging out as each 5-minute bucket leaves the trailing 24-hour window rather than resetting on `window_reset_at`.
- **Atomic Cold Recovery & Missing-Hash Detection**: On cold or evicted Redis state, `AcquireDescriptors` loads trailing 24h spend grouped by 5-minute bucket from PostgreSQL `spend_logs` (at most 288 integer pairs, plus any unexpired migration `rolling_hold_micros`) and initializes Redis atomically with admission (`ROLLING_WINDOW_COLD` handshake), keeping concurrent replica initialization idempotent and counting surviving in-flight reservations separately from settled spend. If the repository cannot load history, admission fails closed with `503 quota_policy_unavailable`.
- **Recovery Boundary**: PostgreSQL restores persisted spend after complete Redis state loss; in-flight reservations and settlements that existed only in Redis cannot be reconstructed from that PostgreSQL history.

---

### 3.7 Component 7: FinOps Cost Calculation & Durable Spend Pipeline

- **Micro-Dollar Ledger Arithmetic (`int64`)**:
  - $1.00 USD = `1,000,000` micro-dollars (`1 µ$ = $10^{-6}`).
  - Pricing rates in `global_models` are stored as micro-dollars per 1,000,000 tokens (which numerically equals **nano-dollars per token**, or **$USD per 1M tokens $\times 1,000,000$**).
  - Example: If GPT-4.1 input costs $\$2.00$ per 1M tokens (`2,000,000` micros/1M) and output costs $\$8.00$ per 1M tokens (`8,000,000` micros/1M), then a call with `1,500` prompt tokens and `500` completion tokens costs:
    $$\text{Cost}_{\mu\$} = \left\lceil \frac{1500 \times 2{,}000{,}000 + 500 \times 8{,}000{,}000}{1{,}000{,}000} \right\rceil = 3 + 4 = 7\ \mu\$\ (\$0.000007)$$
- **Durable Outbox Worker (`internal/finops/spend_worker.go`)**:
  - Commits each event to `spend_event_outbox` before success. The worker claims batches, retries failed ledger writes with bounded backoff, and acknowledges delivery only after a successful ledger write.
  - Stable event IDs and `ON CONFLICT DO NOTHING` make replay safe if the process crashes between ledger insertion and outbox acknowledgment.
  - Processing rows carry a lease and are reclaimed after expiry. After 12 failed delivery attempts, a row moves to `dead_letter` for operator inspection.

---

### 3.8 Component 8: Single-Backend Response Caching (`local` | `redis` | `redis-semantic`)

- Selects one clean backend per deployment via `cache.type`:
  - `local` (default): process-local bounded LRU map (`cache.max_entries`, `cache.max_item_bytes`) with TTL expiration and multi-replica admin invalidation broadcast via Redis Pub/Sub (`EntityType: "response_cache"`).
  - `redis`: direct Redis KV storage (`{namespace}:kv:{org_tag}:{sha256}`) via `GET` / `SET EX` and cursor `SCAN` + batched `MGET`/`Pipeline` + `UNLINK` invalidation.
  - `redis-semantic`: Redis 8+ RediSearch vector similarity search (`{namespace}:sem:{org_tag}:{sha256}` Hash documents stored atomically via `TxPipeline` `HSET`+`EXPIRE` with `FLOAT32` `COSINE` `HNSW`/`FLAT` index) scoped strictly by `TAG` filters (`scope`, `org_id`, `model`). Bypasses multimodal (`image_url`/`document`) and tool-call messages, binds prior conversation turns, `user`, and `extra_params` in `scope`, verifies vector dimension compatibility via `FT.INFO`, reuses the miss embedding for writes, records internal embedding spend under `endpoint: "_internal/semantic_cache"`, and degrades fail-open on Redis or embedding faults.
- Eligible on non-streaming requests when `temperature == 0`, `seed != nil`, or `Cache-Control` / `X-Gateway-Cache-Control: enabled` (and not excluded by `cache.excluded_call_types`, which excludes `"embedding"` by default). All 5 cached endpoints (`/v1/chat/completions`, `/v1/messages`, `/v1/responses`, `/v1/completions`, `/v1/embeddings`) record `$0` `cache_hit: true` audit rows in `spend_logs`.
- Supports optional dedicated cache Redis settings (`cache.redis_addr` / `cache.redis_addrs` / `cache.redis_tls`) so cache eviction never interferes with rate-limit or budget keys; `/readyz` stays HTTP `200` (fail-open) while reporting `"cache_status": "ok" | "degraded"`.

---

### 3.9 Component 9: Embedded Operator Web UI & Streaming Chat Playground

The gateway embeds a modern, single-page application (SPA) operator console directly into the compiled Go binary, mounted at `/ui/`:

```
                    Browser Client (http://localhost:8080/ui/)
                                      │
                                      ▼
                        [Chi Router: RegisterRoutes]
                                      │
                   ┌──────────────────┴──────────────────┐
                   ▼                                     ▼
        Path: /ui/assets/*                       Path: /ui/* (SPA route)
   Cache-Control: immutable, 1yr             HTML5 History API Fallback
                   │                                     │
                   └──────────────────┬──────────────────┘
                                      │
                                      ▼
                       [internal/ui: embed.FS (dist/)]
                                      │
         ┌────────────┬───────────────┼───────────────┬────────────┐
         ▼            ▼               ▼               ▼            ▼
     Overview    Playground        Catalogue      Guardrails  Credentials
    (Vitals)   (Streaming SSE)  (Models/Pricing)  (Simulator)   (Vault)
```

#### Core Design & Operational Principles:
1. **Single-Binary Zero-Dependency Embedding**:
   - The React 18 + TypeScript + Vite frontend in `web/` uses route-based `React.lazy` + `Suspense` code splitting, compiled into static assets and synchronized to `internal/ui/dist/`.
   - Go's `embed.FS` embeds all assets directly into the Go executable (`//go:embed all:dist`).
   - The gateway serves the full UI from memory without requiring Node.js, npm, or external CDN dependencies at runtime.
2. **Deterministic Caching & Client-Side Routing**:
   - Assets in `/ui/assets/` carry content hashes and are served with `Cache-Control: public, max-age=31536000, immutable`. Directory paths (e.g., `/ui/assets/`) return `404 Not Found` instead of directory listings.
   - Dynamic client-side routes (e.g. `/ui/playground`, `/ui/organizations`, `/ui/models`, `/ui/guardrails`) fall back to `index.html` with `Cache-Control: no-cache` using HTML5 History API semantics (`window.location.pathname` + `history.pushState`), enabling deep-linking and browser navigation.
3. **Frontend Bundle Budget Enforcement**:
   - Strict size constraints are enforced by `web/scripts/check-budget.mjs` during `make ui-build`.
   - Total uncompressed bundle size is constrained to `<= 700 KB` (gzipped `<= 185 KB`, CSS `<= 35 KB` / `<= 8 KB` gzipped, single JS chunk `<= 150 KB` / `<= 45 KB` gzipped), preventing binary bloat and keeping memory consumption compact inside the host process.
4. **Reproducible Container Builds**:
   - The production container (`deployments/Dockerfile`) builds solely via `golang:alpine`. Compiled frontend assets are checked into `internal/ui/dist/`, eliminating Node.js toolchains from Docker builds and reducing build times from minutes to seconds.
5. **Interactive Operator Capabilities**:
   - **Streaming Chat Playground**: Real-time Server-Sent Events (SSE) streaming with multi-turn history, parameter tuning (temperature, max tokens), system instructions, escaped code export, and live token, cost (`costMicros`), guardrail action, and latency telemetry.
   - **Organizations, Teams, Users & Policies**: Multi-tenant management for organizations, teams, users, micro-dollar budgets, provider subscriptions, and org model allow/block policies.
   - **Live Model Catalogue & Routing**: Filterable directory of AI models across OpenAI, Anthropic, Groq, OpenRouter, Ollama, and Google Gemini, showing real-time capability tags, context window sizes, input/output micro-dollar pricing, model groups, and deployment attachment.
   - **Guardrails & Security Console**: Configure built-in prompt injection, PII/secret masking, toxicity packs, and custom regex `blocked_patterns`, manage external `generic_http` / `openai_moderation` definitions with Vault-encrypted secrets, and run stateless dry-run simulations via `/guardrails/simulate`.
   - **Provider Credentials Vault & Preflight Validator**: Form-based credential management with live preflight validation against upstream provider endpoints and key rotation.

---

## 4. Storage Architecture: PostgreSQL Schema & Redis Keyspace

### 4.1 Entity-Relationship Diagram

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ TEAMS : contains
    ORGANIZATIONS ||--o{ ORG_PROVIDER_SUBSCRIPTIONS : enables_vendors
    ORGANIZATIONS ||--o{ ORG_MODEL_POLICIES : approves_models
    ORGANIZATIONS ||--o{ PROVIDER_CREDENTIALS : stores_keys
    ORGANIZATIONS ||--o{ MODEL_GROUPS : defines_routing
    ORGANIZATIONS ||--o{ FILES : uploads
    ORGANIZATIONS ||--o{ BATCHES : triggers
    FILES ||--o{ BATCHES : inputs_and_outputs
    TEAMS ||--o{ USERS : members
    TEAMS ||--o{ VIRTUAL_KEYS : issues
    USERS ||--o{ VIRTUAL_KEYS : owns
    GLOBAL_MODELS ||--o{ ORG_MODEL_POLICIES : governed_by
    GLOBAL_MODELS ||--o{ MODEL_DEPLOYMENTS : backs
    PROVIDER_CREDENTIALS ||--o{ MODEL_DEPLOYMENTS : authenticates
    MODEL_GROUPS ||--o{ MODEL_DEPLOYMENTS : load_balances
    VIRTUAL_KEYS ||--o{ SPEND_LOGS : incurs
```

### 4.2 PostgreSQL Table Definitions

The persistent relational schema is managed through a consolidated reversible PostgreSQL 16 baseline migration (`migrations/0001_initial_schema.{up,down}.sql`, consolidating historical migrations `0001`–`0058` into 51 application tables, constraints, indexes, and idempotent baseline seeds). Subsequent schema evolutions add paired `0002+` `.up.sql`/`.down.sql` migrations with zero explicit `BEGIN;`/`COMMIT;` statements, and pre-consolidation databases fail fast with `storage.ErrLegacyPreConsolidationSchema` (see [UPGRADING.md](./UPGRADING.md)).

#### 1. Multi-Tenant Identity, Federation, SSO & RBAC
- **`organizations` & `teams`**: Root tenant and departmental boundaries with integer micro-dollar budgets (`max_budget_micros`, `spent_micros`, `soft_budget_micros`, `budget_reset_period`, `budget_reset_at`), RPM/TPM/TPD/concurrency limits, team member permissions, routing affinity bounds, and default fallback policies.
- **`team_memberships` & `projects`**: Many-to-many user-to-team memberships and project sub-containers (`project_id` FK on `virtual_keys`) with tri-state MCP/A2A allowlists.
- **`users`**: Identity members indexed by tenant-scoped `(org_id, lower(email))`, `(org_id, oidc_issuer, oidc_subject)`, and `(org_id, scim_external_id)`, SCIM attributes, and per-user budgets/limits.
- **`operator_sessions`**: Durable, revocable control-plane OIDC operator sessions (`csrf_token`, expiration, revocation, `provider_id`, Vault-encrypted `id_token_hint` for RP-Initiated Logout).
- **`virtual_keys` & `virtual_key_deprecated_hashes`**: Client ingress API keys (`sk-gw-...`), temporary budget overrides (`temp_budget_increase_micros`, `temp_budget_expires_at`), key rotation grace schedules & staged replacement envelopes, lifecycle audit metadata, soft budgets, and deprecated grace hashes.
- **`jwt_key_mappings` & `access_group_rules`**: Explicit tenant-scoped `(org_id, issuer, claim_name, claim_value) -> virtual_key_id` bindings and dynamic ABAC model/MCP/A2A access-group rules.
- **`org_provider_subscriptions` & `org_model_policies`**: Layer 2 vendor enablement and Layer 3 model availability policies per organization.

#### 2. Vault, Routing & Deployments
- **`provider_credentials`**: AES-256-GCM encrypted provider keys (`encrypted_api_key`, `data_nonce`, `encrypted_dek`, `dek_nonce`, `base_url`, `headers`, `key_version`, rotation/validation timestamps).
- **`model_groups`**: Virtual model aliases (`fast`, `reasoning`) with `routing_strategy`, `fallback_group_ids`, `context_window_fallbacks`, `content_policy_fallbacks`, `saturation_fallbacks`, `fallback_targets`, `retry_policy`, `cooldown_policy`, `drop_unsupported_params`, and `disable_cooldowns`.
- **`model_deployments`**: Backing physical instances with `priority`, `weight`, `region`, `tags`, `max_budget_micros`, `budget_reset_period`, `rpm_capacity`, `tpm_capacity`, `itpm_capacity`, `otpm_capacity`, `max_parallel_requests`, and `status`.

#### 3. Global Catalogue, Capabilities & Pricing Provenance
- **`global_models`**: Verified model registry including `quality_tier`, context windows, tri-state `capabilities` JSONB matrix, `supported_operations`, modality pricing (`image_cost_micros_*`, `audio_*`, `cache_write_cost_micros_per_1m`), `pricing_status`, `pricing_provenance_source`, `discovered_at`, and lifecycle status. Seeded idempotently with 10 verified baseline models (Groq, OpenRouter, Ollama, Gemini, and OpenAI moderation).
- **`model_pricing_history`**: Immutable pricing audit revision log enforcing unique `(global_model_id, pricing_version)` (`uq_model_pricing_history_model_version`), covering token and modality rates, provenance, and actor metadata.
- **`spend_event_outbox` & `outbox_capacity_gauges`**: Durable inference/MCP event queue (`status`, `attempt_count`, `next_attempt_at`, `locked_at`, `gauge_shard`) backed by 16-shard `outbox_capacity_gauges` (`('spend', 0..15)` and `('audit_siem', 0..15)`) for contention-free O(1) admission backpressure and poison-row quarantine.

#### 4. Quotas, Audit, Security & FinOps Ledgers
- **`quota_policies` & `budget_window_limits`**: Per-model & multi-scope quota descriptors (`rpm`/`tpm`/`itpm`/`otpm`/`tpd`/`rpd`/`max_concurrent`) and simultaneous multi-window budgets (`hourly`, `daily`, `weekly`, `monthly`, `rolling_24h`, `never`) including `rolling_hold_micros` and `rolling_hold_expires_at`.
- **`end_users`, `tags`, `model_access_groups`, & `model_access_group_members`**: Persisted first-class quota scopes and model access groupings with independent budgets and limits.
- **`deployment_ptu_shares` & `priority_classes`**: Provisioned Throughput Unit team capacity reservations and priority scheduling weights.
- **`spend_logs`**: Append-only inference accounting ledger (`TEXT` `id`/`request_id`, `trace_id`, `protocol`, `org_id`, `team_id`, `project_id`, `user_id`, `virtual_key_id`, `end_user_id`, `tags`, `endpoint`, `modality`, `requested_model`, `resolved_model`, `provider`, `deployment_id`, token/modality usage, `cost_micros`, `latency_ms`, `ttft_ms`, `status_code`, `created_at`) plus retention and summary covering indexes.
- **`guardrail_policies`**: Per-organization built-in safety policies (`mode`, `scan_all_roles`, prompt injection, PII/secret redaction, toxicity filter & categories/exceptions, `blocked_keywords`, `blocked_patterns`).
- **`guardrail_definitions`**: Per-organization external guardrail definitions (`generic_http` webhook and `openai_moderation`, Vault-encrypted secrets, `hooks`, `enabled`, `fail_open`, `timeout_ms`, `precedence`).
- **`audit_logs`**: Administrative audit trails (`org_id`, `actor_id`, `action`, `resource`, `resource_id`, `details`, `before_value`, `after_value`, `created_at`) with retention and cursor pagination indexes.
- **HA Durability & Coordination Tables**: `kek_state` (multi-replica KEK fingerprint singleton), `auth_invalidation_events` & `auth_invalidation_cursors` (transactional auth cache invalidation log), `stream_accounting_sessions` (crash-recoverable SSE accounting), `quota_recovery_operations` (interrupted quota admission compensation), `budget_reset_outbox`, `outbox_capacity_gauges` (16-shard O(1) outbox backpressure), and `audit_siem_outbox` (durable leased SIEM webhook queue).

#### 5. Protocols, Stateful Assets & Batch Processing
- **`mcp_servers`, `mcp_tools`, `mcp_toolsets`, `mcp_user_credentials` & `mcp_runtime_settings`**: MCP Hub registry (with AAD-bound Vault-encrypted `static_headers` and `allowed_client_headers`), per-server protocol/transport definitions, SHA-256 tool digests, per-user OAuth credentials, and UI-selected Gateway active MCP specification (`active_protocol_version`, `strict_schema_validation`, seeded `'default'` row).
- **`a2a_agents`, `a2a_tasks`, `a2a_task_events`, `a2a_push_notification_configs`, `a2a_outbox_events` & `a2a_stream_publications`**: Durable Agent-to-Agent state machines (with fail-closed opt-in `is_public`), task lifecycles, and transactional outboxes for webhooks and SSE stream publication.
- **`files`**: Stateful multi-tenant file assets (`storage_path` is internal-only and omitted from `/v1/files` API responses).
- **`batches`**: Asynchronous batch processing jobs with durable multi-replica leases (`lease_owner`, `lease_until`, `attempt_count`, `checkpoint_line`, `last_error`, `estimated_tokens`, `reserved_cost_micros`).

### 4.3 Redis Keyspace & TTL Matrix

`RedisFabric` (`internal/storage/redis.go`) uses `go-redis` `UniversalClient` (`redis.NewUniversalClient`), supporting standalone Redis (`storage.redis_addr`), Redis Cluster (`storage.redis_addrs` with multiple seed nodes or `GATEWAY_REDIS_ADDRS`), and Redis Sentinel (`storage.redis_master_name` or `GATEWAY_REDIS_MASTER_NAME`).

All multi-key Lua scripts use Redis Cluster hash tags so every key touched in an atomic script hashes to the same CRC16 slot:
- Rate-limiting, concurrency, budget reservation, and spend keys share `{org:<OrgID>}` (falling back to `{org:default}` when `OrgID` is empty), aligning all 13 keys in `check_and_increment.lua`, 10 keys in `reconcile.lua`, and 6 keys in `record_spend.lua`.
- Per-deployment circuit-breaker keys share `{dep:<depID>}` (falling back to `{dep:default}` when `depID` is empty), aligning all 3 keys (`:circuit`, `:cooldown`, `:probe`) across `allow_circuit_probe`, `trip_circuit`, `close_circuit`, and `reopen_half_open`.

| Redis Key Pattern | Data Type | TTL | Description |
| :--- | :--- | :--- | :--- |
| `gw:auth:key:v3:{cache_epoch}:{sha256}` | `STRING` (JSON) | `300s` | Cached `VirtualKeyContext` (Key + Team + Org quotas & permissions) bound to transactional invalidation epoch (`0049`) |
| `gw:auth:{org_epoch,team_epoch}:{id}` | `STRING` (Int64) | Persistent | Epoch counters invalidating team/org auth caches cleanly on updates |
| `gw:auth:session:{active,revoked}:{jti}` | `STRING` | Session TTL | Active/revoked operator `goroute_session` state |
| `gw:auth:introspect:{sha256}` | `STRING` (JSON) | Configured | Cached RFC 7662 token introspection / UserInfo verification decisions |
| `gw:sso:state:{state}` & `gw:cli:{login,poll}:{id}` | `STRING` (JSON) | Short TTL | Browser OIDC PKCE/nonce state and CLI device login handshake tokens |
| `gw:rbac:{subs,policies,access_rules}:{org_id}` | `STRING` (JSON) | Cached | Cached tenant provider subscriptions, model policies, and ABAC access rules |
| `gw:lock:key_rotation` & `gw:upstream_token:{hash}` | `STRING` | Lease / TTL | Distributed rotation worker lock and shared Cloud IAM/OAuth2 upstream token cache (`DistributedTokenCache`) |
| `gw:rl:{org:<org_id>}:rpm:{scope}:{id}:{min}` | `STRING` (Int64) | `120s` | Fixed/Sliding minute request counter (`scope` $\in \{\text{key},\text{team},\text{user},\text{org}\}$) |
| `gw:rl:{org:<org_id>}:tpm:{scope}:{id}:{min}` | `STRING` (Int64) | `120s` | Minute token counter (`scope` $\in \{\text{key},\text{team},\text{user},\text{org}\}$) |
| `gw:rl:{org:<org_id>}:conc:{id}` | `STRING` (Int64) | `300s` | Active in-flight concurrent request counter (Key, Team, Org scopes) |
| `gw:spend:{org:<org_id>}:{scope}:{id}` | `STRING` (Int64) | `3600s` | Real-time accumulated spend in micro-dollars |
| `gw:budget:{org:<org_id>}:reservations:{scope}:{id}` | `ZSET` | `3660s` | In-flight budget reservation sorted set |
| `gw:budget:soft_alert:{org:<org_id>}:{scope}:{id}:{period}` | `STRING` | Cooldown | Soft budget webhook deduplication cooldown key |
| `gw:dq:{org:<org_id>}:{rpm,tpm,itpm,otpm,tpd,conc,iter,spend,res}:<entity>` | Mixed | Window/TTL | Descriptor-engine RPM/TPM/ITPM/OTPM/TPD/concurrency/session/budget & reservation state (`check_descriptors.lua`) |
| `gw:dq:{org:<org_id>}:roll24h:v2:<entity>:buckets` | `HASH` (5-min buckets) | `90000s` | Bounded 288-bucket trailing 24h settled spend & active migration holds (recovered atomically from PostgreSQL on cold state) |
| `gw:budget:{org:<org_id>}:dep:{dep_id}:{period}` | `STRING` (Int64) | Period | Per-deployment spend window counter (`DeploymentBudgetTracker`) |
| `gw:budget:{org:<org_id>}:prov:{provider}:{period}` | `STRING` (Int64) | Period | Per-provider spend window counter (`provider_budgets`) |
| `gw:router:{dep:<dep_id>}:circuit` | `STRING` | `60s` | Circuit breaker state (`open` / `half_open`) |
| `gw:router:{dep:<dep_id>}:cooldown` | `STRING` | `60s` | Cooldown state for an unhealthy deployment |
| `gw:router:{dep:<dep_id>}:probe` | `STRING` | `300s` | Half-open recovery probe lease token |
| `gw:router:{dep:<dep_id>}:failures` | `STRING` (Int64) | `30s` | Sliding window failure counter |
| `gw:router:{dep:<dep_id>}:reqs_1m` / `fails_1m` | `STRING` (Int64) | `60s` | 1-minute rolling request and failure counts for adaptive failure-rate cooldowns |
| `gw:routing:signals:<sha256>` | `HASH` | `600s` | Shared adaptive LB signals (`in_flight`, `used_rpm`, `used_tpm`, `ewma_latency_ms`, `ewma_ttft_ms`) |
| `gw:affinity:{org:<org_id>}:{session,resp,pcache}:*` | `STRING` | `1800s` | Session, Responses API, and prompt-cache deployment affinity pins |
| `gw:router:semantic:{org:<org_id>}:centroids` | `HASH` / `STRING` | Cached | Normalized centroid vectors for `SemanticPreRouter` |
| `gw:router:bandit:{org:<org_id>}:{bucket}` | `HASH` | Persistent | Thompson-sampling Beta posterior state for `BanditPreRouter` |
| `gw:cache:kv:{org_tag}:{sha256}` | `STRING` (JSON) | `3600s` | Direct Redis KV cached inference response (`cache.type: redis`) |
| `gw:cache:sem:{org_tag}:{sha256}` | `HASH` (+ Vector) | `3600s` | RediSearch KNN cosine-similarity cached chat response (`cache.type: redis-semantic`) |
| `gw:lock:discovery` | `STRING` (UUID) | `60s` | Distributed mutex for automated model discovery worker |
| `gw:events:invalidation` | `PUBSUB` | — | Broadcast channel for best-effort L1 cache eviction across pods |
| `gw:mcp25:sess:{sessionID}` | `STRING` (JSON) | `15m` | MCP 2025 stateful session mapping isolated by principal digest (configurable via `mcp.session_ttl_2025`) |
| `gw:mcp:mrtr:jti:{jti}` | `STRING` | `300s` | Single-use anti-replay token registry for MRTR resumption |
| `gw:mcp:cache:{bin_hmac}` | `STRING` (JSON) | `300s` | Delimiter-collision-proof binary length-prefixed MCP response cache |
| `gw:a2a:events:{taskID}` | `PUBSUB` | — | Redis Pub/Sub broadcast channel for Subscribe-First task event streams |

---

## 5. Model Context Protocol (MCP Multi-Release Spec-Generated Engine)

### 5.1 Spec-Generated Multi-Release Transport Architecture

```mermaid
flowchart TD
    Client["Client / Agent"] --> Ingress["GoRoute Data Plane (/mcp) + Active SpecProfile"]
    Ingress --> SSRF["Outbound SSRF Policy Engine"]
    SSRF --> Dispatcher["Transport Dispatcher"]
    Dispatcher -->|"2026-07-28 (Default)"| Stateless["Stateless Streamable HTTP (server/discover + Mirrored Headers)"]
    Dispatcher -->|"2025-03-26 / 2025-06-18 / 2025-11-25"| Stateful["StatefulStreamableTransport (Redis Session Fabric)"]
    Dispatcher -->|"2024-11-05"| LegacySSE["HTTP+SSE Adapter (GET /sse + POST /message)"]
    Stateless --> Upstream1["Modern MCP Server (2026-07-28)"]
    Stateful --> Upstream2["Streamable MCP Server (2025-*)"]
    LegacySSE --> Upstream3["Legacy SSE MCP Server (2024-11-05)"]
```

1. **Code-Generated Official Schemas (`cmd/mcpgen` -> `internal/mcp/spec`)**: Vendors all 5 official MCP JSON Schemas (`2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`, `2026-07-28`) and compiles typed Go structs + embedded `jsonschema/v6` validators. Operators switch the active Gateway spec live in the Web UI (`PUT /admin/v1/mcp/spec`), persisted in `mcp_runtime_settings` (`0038`) and broadcast across pods via Redis Pub/Sub.
2. **Modern Default (`2026-07-28`)**: Stateless Streamable HTTP over `POST` with `server/discover`, `subscriptions/listen` SSE, `resultType`/`cacheScope`/`ttlMs`, and mirrored `Mcp-Method`/`Mcp-Name`/`Mcp-Param-*` headers with base64 sentinel framing (`=?base64?...?=`).
3. **Stateful Streamable Transport (`2025-03-26`, `2025-06-18`, `2025-11-25`)**: `StatefulStreamableTransport` manages upstream `initialize` + `Mcp-Session-Id` lifecycles in Redis with caller principal digest isolation, enforces release-specific batching (`2025-03-26` allowed, `2025-06-18+` rejected with `-32600`), and translates upstream 404/410 into `-32025`. Cross-version `Hub` shaping automatically bridges between the active Gateway spec and each server's configured `protocol_version`.
3. **Virtual Hub Aggregation (`POST /mcp`)**: Fan-out discovery across all registered upstream servers. Merges tools, resources, and prompts, attaching `_meta["goroute.ai/server_outcomes"]` detailing success and per-server partial failure status without aborting overall aggregation.
4. **AEAD Model Resumption Tokens (MRTR)**: Encrypts execution resumption tokens using AES-256-GCM authenticated encryption with key rotation (`kid`), caller identity binding, and single-use `jti` anti-replay protection.
5. **Security & Guardrails**:
   - **Anti-Tool-Poisoning Scanner**: Rejects tool schemas containing prompt injections, executable scripts, and Unicode bidirectional override Trojans (`\u202E`).
   - **Cryptographic Tool Pinning**: Computes deterministic SHA-256 hashes of tool schemas upon admin synchronization. Blocks execution if upstream tool definitions drift.
   - **Precision Preservation**: Preserves arbitrary decimal precision and IEEE-754 overflow using Go's `big.Rat` and `json.Number`.

---

## 6. Agent-to-Agent Protocol (A2A v1.0) Service Engine

### 6.1 Protocol Architecture & Trust Boundaries

```mermaid
flowchart TD
    AgentCaller["Caller Agent"] --> GW["GoRoute Gateway (/a2a/v1/agents/{slug})"]
    GW --> Signer["Gateway Card Signer (RFC 8785 JCS + JWS)"]
    GW --> RouterSvc["A2A Router Service"]
    RouterSvc --> StateMachine["State Machine & Visibility Enforcer"]
    StateMachine --> Storage["PostgreSQL (Durable Task & Event Log)"]
    Storage --> StreamPub["Stream Publisher Daemon"]
    StreamPub --> RedisPubSub["Redis Pub/Sub (gw:a2a:events:{taskID})"]
    RedisPubSub --> Subscriber["Subscribe-First SSE Stream Subscriber"]
    Storage --> Outbox["Transactional Outbox Worker"]
    Outbox --> Webhook["Push Webhook Destination"]
    RouterSvc --> UpstreamAgent["Upstream Agent Service"]
```

1. **Separated Cryptographic Trust**:
   - Upstream Agent Cards signed by external keys are verified by `UpstreamCardVerifier` against trusted public keys (`ES256`, `RS256`, `EdDSA`).
   - The gateway strips external signatures, rewrites endpoint interfaces to the gateway's namespace (`GET /a2a/v1/agents/{slug}/tasks/{id}:subscribe`), applies RFC 8785 JSON Canonicalization Scheme (JCS), and signs with the Gateway's own Vault/KMS key.
2. **Dual-Binding Engine**:
   - Transparently handles both HTTP+JSON (`application/json`) and JSON-RPC 2.0 dispatch on `POST /a2a/v1/agents/{agentSlug}`.
   - Built on official `lf.a2a.v1` generated code with strict `protojson` unknown-field rejection (`DiscardUnknown: false`).
3. **Stateful Durability & Monotonic Event Sequencing**:
   - Tasks and event logs are durably sequenced in PostgreSQL with atomic sequence increments (`last_event_seq`).
   - Enforces legal state machine transitions (`submitted` -> `working` -> `completed` / `failed` / `canceled`). Terminal states cannot transition.
4. **Subscribe-First SSE Streaming**:
   - Clients subscribing via `GET /tasks/{taskID}:subscribe` subscribe to the Redis Pub/Sub channel FIRST to buffer in-flight events.
   - Historical events are backfilled from persistent PostgreSQL snapshots, deduplicating against buffered live events to guarantee zero message loss or duplicate deliveries across reconnects.
5. **Transactional Outbox & Safety Controls**:
   - Webhook push notifications are committed within the same database transaction as the task event.
   - An asynchronous outbox worker drains pending deliveries (`FOR UPDATE SKIP LOCKED`) with exponential backoff and a dead-letter queue.
   - Immediate administrative kill-switch overrides (`POST /admin/v1/a2a/agents/{id}/kill-switch`) instantly reject callers across all gateway pods with `HTTP 503 agent_killed`.


---

## 7. Codebase Structure & Operational Runbook

### 7.1 Repository Directory Layout
```text
ai-gateway-go/
├── README.md                         # Project overview, Quickstart, Go SDK & Config reference
├── LICENSE                           # Apache-2.0 License
├── CHANGELOG.md                      # Versioned release notes
├── cmd/
│   ├── gateway/main.go               # Main AI Gateway server, migrate subcommand & -validate-config entry point
│   ├── goroute/main.go               # Operator & developer CLI (PKCE login, profile/key management, chat)
│   ├── catalog-sync/main.go          # Embedded model catalog builder & -check validator
│   ├── mcpgen/main.go                # Build-time MCP multi-release schema generator
│   └── specgen/main.go               # Build-time OpenAPI/protocol contract validator
├── pkg/
│   └── gateway/                      # Public Go SDK (gateway.New, gateway.NewClient, Chat, StreamChat, WithCustomAuthenticator, WithCustomAuthorizer)
│       └── client/                   # Thin remote HTTP/SSE/WebSocket SDK client & shared DTOs (zero server/DB/Redis/OTel SDK deps)
├── docs/
│   ├── adr/                          # Architecture Decision Records (0001–0005)
│   ├── API_REFERENCE.md              # Complete REST, /auth, SCIM v2, MCP, A2A, Admin & Metrics API reference
│   ├── ARCHITECTURE.md               # This HLD & LLD reference architecture
│   ├── AUTHORIZATION_AND_ACCESS_CONTROL.md # 19-capability RBAC, tri-state allowlists, SSO/JWT, quotas & audit guide
│   ├── CODEBASE_MAP.md               # Subsystem-to-package map & authoritative sources of truth
│   ├── CONFIGURATION_GUIDE.md        # Comprehensive YAML, Go SDK & environment configuration guide
│   ├── DEPLOYMENT.md                 # Production Kubernetes, Helm NetworkPolicy, migration Jobs & release gates
│   ├── DEVELOPMENT_STANDARDS.md      # Go 1.26 conventions, structured logging, godoc & lint standards
│   ├── INTERNALS.md                  # Subsystem internals, algorithms, and sequence diagrams
│   ├── TESTING.md                    # Multi-tier verification manual (static/contracts, unit & Postgres/Redis E2E, Chromium UI, prod Docker)
│   ├── UPGRADING.md                  # Zero-downtime upgrade guide & migration rollback safety runbook
│   ├── openapi/                      # Official OpenAPI 3.0/3.1 YAML contracts (Gateway + MCP + A2A + 6 Providers)
│   └── specs/                        # Pinned vendor specifications (MCP 2024-11-05..2026-07-28 & A2A v1.0 protobuf)
├── migrations/
│   └── 0001_initial_schema.{up,down}.sql # Consolidated reversible PostgreSQL 16 baseline (51 tables, seeds; consolidates 0001..0058)
├── scripts/
│   └── with-live-deps.sh             # Self-provisioning Docker PostgreSQL 16 + Redis 8 test dependency wrapper
├── tests/
│   ├── e2e/                          # End-to-end live PostgreSQL + Redis, federation, SCIM, quota & cluster suites
│   ├── guardrails/                   # Isolated guardrail & /readyz sanitization test suite
│   ├── prod-docker/                  # Production-like HA Docker OIDC, authz parity, guardrails & CLI suites (Suites 1-12 + 99)
│   ├── cache-prod-docker/            # Production-like HA Docker caching & Redis 8 semantic vector suite (Suites C0-C6)
│   ├── obs-prod-docker/              # Production-like HA Docker 3-signal OTLP observability suite (Suites O0-O9 + O6b)
│   ├── verification/                 # Orchestrated resilience, k6 load, chaos, DR failover, SLO, kind & live Ollama harness
│   └── ui-e2e/                       # Playwright headless Chromium Operator Web UI E2E suite (incl. axe-core a11y)
├── web/                              # React 18 + TypeScript + Vite Operator Console SPA source, Vitest tests & bundle budget check
├── internal/
│   ├── config/                       # YAML + Env configuration, OTLP env mapping & declarative model_list parser (zero pgx imports)
│   ├── domain/                       # Pure-stdlib canonical structs, Clock, identity models, quotas, 4-layer model structures, errors
│   ├── requestctx/                   # Pure-stdlib request/tenant context propagation helpers
│   ├── httpx/                        # Transport-layer HTTP error/JSON writers and header utilities
│   ├── openapi/                      # Generated Go DTO models (`models: true`) from OpenAPI specs
│   ├── adapter/                      # OpenAI, Anthropic, Groq, OpenRouter, Ollama, and Google Gemini (OpenAPI-first adapters)
│   ├── admission/                    # Pre-flight budget estimation, multi-descriptor quota acquisition, stream & hedged settlement
│   ├── audit/                        # Durable SIEM webhook outbox sink & ledger retention workers
│   ├── auth/                         # Virtual keys, OIDC/SSO, RBAC, L1/L2 cache & leaf subpackages (vault/, session/, rotation/, upstream/)
│   ├── batches/                      # Asynchronous batch job submission, multi-replica leasing, checkpointing & WorkerPool
│   ├── bootstrap/                    # Declarative startup seeding (model_list, default org/admin/key provisioning)
│   ├── controlplane/                 # Admin CRUD application services (orgs, teams, projects, keys, credentials, routing, quotas, ConfigSanitizer)
│   ├── files/                        # Multi-tenant stateful file asset lifecycle & storage orchestration
│   ├── scim/                         # SCIM v2 provisioning service, RFC 7644 filter parser & transactional group patching
│   ├── redaction/                    # Pure-stdlib canonical zero-cycle secret, URL, error & PII scrubbing engine
│   ├── logger/                       # Structured slog JSON/text logging, request/tenant correlation & OTLP log fan-out
│   ├── mcp/                          # Multi-release MCP engine (2024-11-05..2026-07-28), spec_profile, MRTR, Vault headers, Cache & Hub
│   ├── a2a/                          # A2A v1.0 engine, Card signer/verifier, RouterService, gRPC, Streams & Outbox
│   ├── orchestrator/                 # Server-side agentic MCP tool-loop orchestrator & micro-dollar spend caps
│   ├── security/                     # Centralized outbound SSRF network policy engine & safe HTTP client
│   ├── guardrails/                   # Built-in guardrail engine, streaming redactor, MCP pinning & external drivers (generic_http, openai_moderation)
│   ├── validation/                   # Pre-flight parameter, response_format, capability & context-window validator
│   ├── health/                       # Active upstream deployment health prober
│   ├── ratelimit/                    # Redis Lua multi-descriptor atomic rate limiter, roll24h:v2 recovery, quota recovery & tokenizer
│   ├── cache/                        # Single-backend response cache (local LRU, Redis KV, Redis 8 semantic vector search)
│   ├── modelcatalog/                 # Embedded 235-model catalogue (catalog.json.gz + verified_overrides.json)
│   ├── modelmgmt/                    # 4-Layer model catalogue, org policies & automated discovery worker
│   ├── observability/                # Pure OpenTelemetry (OTLP/HTTP) 3-signal runtime, resources, export health, GenAI spans & UI snapshot
│   ├── router/                       # Stage 0–5 Intelligent Router, routing snapshots, FilterPipeline, PTU/LB, Reliability Manager
│   ├── finops/                       # Micro-dollar cost calculator, soft budgets & durable spend outbox worker
│   ├── storage/                      # Independent PostgreSQL (+ RDS IAM), Redis (+ TLS), and In-Memory repositories (compile-time parity)
│   ├── ui/                           # Embedded compiled SPA assets (//go:embed all:dist)
│   └── server/                       # Thin Chi HTTP/gRPC transport & composition root (zero s.repo.* calls in handlers)
├── configs/
│   ├── config.yaml                   # Default gateway configuration (requires explicit secrets via env)
│   └── config.example.yaml           # Annotated production configuration template
├── deployments/
│   ├── Dockerfile                    # Digest-pinned multi-stage distroless container build
│   ├── docker-compose.yml            # Local contributor stack: Gateway + PostgreSQL 16 + Redis 8 (loopback-only)
│   ├── docker-compose.prod.yml       # Production topology reference (verified TLS, read-only replicas, health checks)
│   ├── docker-compose.test.yml       # Integration test stack
│   ├── helm/goroute/                 # Production Helm chart (Deployment, HPA, PDB, NetworkPolicy, Migration Job)
│   ├── k8s/                          # Raw Kubernetes manifests & Kustomize overlay
│   ├── monitoring/prometheus-alerts.yaml # 99.9% SLO burn-rate & data-plane alert rules
│   └── otel/otel-collector.yaml      # Reference OpenTelemetry Collector (OTLP/HTTP traces, metrics, logs)
├── Makefile                          # Build, codegen, test, UI bundle check, and docker targets
└── go.mod
```

---

## 8. Architecture Status Matrix

The matrix below summarizes GoRoute's enforced architectural invariants, verification mechanisms, and authoritative Architecture Decision Records (`docs/adr/`). `cmd/specgen` verifies that this section and all five ADR documents remain present and linked.

| Architectural Area | Current Implemented State | Automated Enforcement | ADR Reference |
| :--- | :--- | :--- | :--- |
| **OpenAPI & Protocol Contracts** | `10` validated OpenAPI specs (`gateway`, `scim`, `mcp`, `a2a`, `6` providers); `models: true` DTO-only Go codegen (`oapi-codegen` v2.8.0); `5` embedded MCP YAML releases (`2024-11-05`–`2026-07-28`); A2A v1.0 protobuf SHA-256 digest manifest; `web` `openapi-typescript` DTO bindings (`web/src/types/openapi.gen.ts`). | `make specgen`, `internal/server/route_parity_test.go` (`chi.Walk` 11-group parity), `kin-openapi` contract tests, CI `ui-verify` typegen freshness | [ADR-0001](./adr/0001-openapi-contract-strategy.md) |
| **PostgreSQL Persistence** | Independent `PostgresRepository` (zero shadow `MemoryRepository` fallback; rejects `pool == nil`), atomic `pgx.Batch` catalogue seeding, consolidated reversible baseline `0001_initial_schema.{up,down}.sql` (with legacy pre-consolidation fail-fast guard), domain-scoped store interfaces. | Compile-time interface assertions, `make test-postgres`, `make test-e2e-strict` | [ADR-0002](./adr/0002-postgres-repository-independence.md) |
| **Application Service Layer** | Business logic extracted into `internal/files`, `internal/batches`, `internal/admission`, `internal/scim`, `internal/bootstrap`, `internal/audit`, `internal/controlplane`, and `internal/auth/{vault,session,rotation}`; immutable `Deps`/`Options` constructors; unified `domain.Clock` propagated across all 11 clock-aware components. | `tests/guardrails/arch_boundaries_test.go` (AST check banning `s.repo.*` in HTTP handlers), `go test -race` | [ADR-0003](./adr/0003-server-application-service-extraction.md) |
| **Inward Import Boundaries & SDK** | Pure-stdlib `internal/domain`, `internal/requestctx`, `internal/redaction`; HTTP helpers in `internal/httpx`; SSRF transport in `internal/security/network`; `internal/config` decoupled from `pgx`; thin remote client in `pkg/gateway/client` with zero server/DB/Redis/OTel SDK imports. | `tests/guardrails/arch_boundaries_test.go`, `pkg/gateway/public_api_surface_test.go`, `.golangci.tier-a.yml` (`depguard`) | [ADR-0004](./adr/0004-inward-import-boundaries.md) |
| **Quality, Security & UI Budgets** | Zero-baseline Tier-A lint (`.golangci.tier-a.yml`), AST cyclomatic complexity ratchet (`<= 18` extracted services, `<= 25` refactored hotspots, `<= 35` default), handwritten-only coverage floor, `gosec`/`gitleaks`/`actionlint`, modular Operator Web UI views (`< 500` LOC each) within `700 KB` / `185 KB` gzip bundle budgets. | `make lint-tier-a`, `tests/guardrails/complexity_budget_test.go`, `make ui-build && make ui-check-dist`, `make release-gate-test` | [ADR-0005](./adr/0005-quality-gate-ratchet.md) |
