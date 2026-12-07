# GoRoute AI Gateway — Documentation Hub

Welcome to the **GoRoute AI Gateway** (`github.com/goroute-ai/ai-gateway-go`) documentation suite. Claude Code users should start with [CLAUDE.md](../CLAUDE.md), which imports the shared [AGENTS.md](../AGENTS.md) guidance; other coding agents and contributors can start with `AGENTS.md`. Use the [codebase map](./CODEBASE_MAP.md) to find implementations and sources of truth.

---

## Documentation Architecture

```
docs/
├── CODEBASE_MAP.md            # Package navigation and source-of-truth map
├── DEVELOPMENT_STANDARDS.md   # Go conventions, structured logging, naming & verification standards
├── API_REFERENCE.md           # Authoritative REST, /auth, SCIM v2, MCP, A2A, Admin & Metrics API reference
├── AUTHORIZATION_AND_ACCESS_CONTROL.md # Authoritative guide to all 19 access-control, RBAC, quota, and audit capabilities
├── INTERNALS.md               # Code-level deep dive: sequence diagrams, algorithms, formulas & storage
├── ARCHITECTURE.md            # High-level & low-level production reference architecture
├── CONFIGURATION_GUIDE.md     # Configuration & developer reference (YAML, Go SDK & REST APIs)
├── DEPLOYMENT.md              # Production Kubernetes, Helm NetworkPolicy, migration Job & release safety guide
├── UPGRADING.md               # Zero-downtime upgrade path, consolidated 0001 baseline cutover & rollback safety runbook
├── TESTING.md                 # 3-tier verification manual (static/contracts, unit/Postgres/Redis E2E, Chromium UI)
├── adr/                       # Architecture Decision Records (ADR-0001 through ADR-0005)
├── openapi/                   # Formal OpenAPI 3.0/3.1 contracts (Gateway + MCP + A2A + SCIM + 6 providers)
│   ├── gateway.openapi.yaml
│   ├── gateway.codegen.yaml
│   ├── mcp.openapi.yaml
│   ├── a2a.openapi.yaml
│   └── README.md
└── specs/                     # Pinned vendor protocol specifications
    ├── mcp/<2024-11-05..2026-07-28>/schema.yaml
    └── a2a/v1.0/a2a.proto
```

---

## Core Guides & Specifications

1. **[Codebase Map (`CODEBASE_MAP.md`)](./CODEBASE_MAP.md)**  
   *Implementation paths, tests, consolidated SQL baseline (`migrations/0001_initial_schema.{up,down}.sql`), change workflows, and authoritative source locations.*

2. **[Authorization & Access Control Guide (`AUTHORIZATION_AND_ACCESS_CONTROL.md`)](./AUTHORIZATION_AND_ACCESS_CONTROL.md)**  
   *Single authoritative reference for all 19 enterprise authorization & governance capabilities, 7-role RBAC hierarchy, tri-state allowlist truth table (`null` vs `[]` vs `[...]`), Unified Access Groups & dynamic ABAC rules, OIDC/JWT/SSO role mapping, `ExternalAuthorizer` (Webhook/OPA) & SDK hooks, multi-window micro-dollar budgets, Redis Lua rate/concurrency limits, full audit action catalog (including MCP/A2A mutations), and Dockerized production testing runbooks.*

3. **[API Reference (`API_REFERENCE.md`)](./API_REFERENCE.md)**  
   *Authoritative endpoint and protocol guide for data plane, auth/SSO, SCIM v2, admin control plane, and web interfaces (`124` OpenAPI paths: `27` `/v1`, `84` `/admin/v1`, `9` `/auth`, and `4` provider aliases):*
   - Unified Multi-Modal Data Plane (`27` `/v1` OpenAPI paths, self-service key APIs, virtual router aliases `auto` / `router/semantic` / `router/quality` / `router/adaptive`, routing hints & telemetry headers, chat, embeddings, audio, images, files, batches, responses, and realtime).
   - Embedded Operator Web UI (`GET /ui/*`) with streaming SSE & cacheable JSON chat playground, cache controls & rich Response Cache telemetry, OIDC SSO / break-glass master key login, virtual key rotation & temp budgets, multi-window quotas, KEK rotation, and Agentic Hub Gateway MCP spec switcher.
   - Model Context Protocol (Spec-Generated Multi-Release `2024-11-05`–`2026-07-28` Virtual Hub, Scoped Servers, and Curated Toolsets).
   - Agent-to-Agent Protocol (A2A v1.0 JWS Agent Cards, Dual-Binding dispatch, Subscribe-First SSE).
   - Control Plane & Provisioning (`/auth/*`, `/scim/v2/*`, `/admin/v1/*`), including federated OIDC binding, SCIM 2.0 Users & Groups, multi-dimensional quotas, multi-window budgets (`rolling_24h`), PTU shares & priority classes, preflight credential validation, specialized fallback & budget fields on model groups/deployments, built-in & external guardrail policies (`generic_http` and `openai_moderation`), guardrail simulation, OpenTelemetry OTLP/HTTP export, and Admin UI telemetry snapshot (`/admin/v1/observability/metrics`).

4. **[Subsystem Internals & Engineering Guide (`INTERNALS.md`)](./INTERNALS.md)**  
   *Deep-dive code tour and mathematical specifications for core contributors and platform architects:*
   - Synchronous and Real-Time SSE Streaming Data Plane lifecycles with sequence diagrams, including `StreamContinuationManager` mid-stream SSE continuation.
   - Embedded Operator Web UI serving mechanics, memory footprint, cache header policy, and HTML5 History fallback.
   - Guardrails Pipeline (zero-latency built-in `Engine` for prompt injection, PII/secret masking, toxicity packs, regex `blocked_patterns`, and `StreamRedactor` + SSRF-enforced `generic_http` and `openai_moderation` external drivers with Vault-encrypted secrets) and preflight credential validation mechanics.
   - Stage 0 `PreRouterRegistry` (heuristic complexity, semantic embedding centroids, quality tiering, Thompson-sampling adaptive bandit), `DeploymentFilterChain` (`RoutingPlugin`, region, `&`/`!` tags, staleness, capacity/budget caps, session & prompt-cache affinity), `Deployment.Priority` tier walk, 7-strategy Load Balancer (including `fastest-response` hedged racing), PTU priority capacity sharing, and `PriorityScheduler`.
   - Adaptive `RetryPolicy` & failure-rate `CooldownPolicy` (with lone-deployment safety net) and specialized fallback chains (`context_window_fallbacks`, `content_policy_fallbacks`, `fallback_targets`).
   - AES-256-GCM Envelope Encryption (DEK/KEK), `(org_id, oidc_issuer, oidc_subject)` federation, OIDC PKCE `S256` & RP-Initiated Logout, key rotation grace windows, `CustomAuthenticator`, and Cloud IAM `DistributedTokenCache`.
   - Exact 64-bit micro-dollar integer accounting formula ($10^{-6}\text{ USD}$) with zero float drift.
   - Single-roundtrip atomic Redis Lua rate limiting (`check_and_increment.lua`, `check_descriptors.lua`), `rolling_24h` PostgreSQL cold recovery, and distributed routing/affinity/bandit Lua scripts.
   - MCP Virtual Hub aggregation, AEAD-encrypted MRTR tokens, and SHA-256 tool pinning.
   - Linux Foundation A2A v1.0 durability, Subscribe-First SSE, and transactional outbox.

5. **[System Architecture & Production Reference (`ARCHITECTURE.md`)](./ARCHITECTURE.md)**  
   *High-Level and Low-Level enterprise architecture specification:*
   - Enterprise AI Control Plane topology and 9 foundational subsystems, including the Embedded Operator Web UI.
   - Low-level design of embedded assets, zero-node container build, and bundle budget constraints.
   - Centralized outbound SSRF protection network engine and connect-time IP pinning.
   - 6-stage routing pipeline and Reliability Manager (`CLOSED` $\rightarrow$ `OPEN` $\rightarrow$ `HALF_OPEN`, priority tier step-downs, specialized fallback chains, and mid-stream recovery).
   - Horizontal pod scalability, consolidated PostgreSQL 16 schema (`migrations/0001_initial_schema.{up,down}.sql`), single-backend response & Redis 8 semantic vector caching (`local` | `redis` | `redis-semantic`), and Redis cluster keyspace.

6. **[Configuration & Developer Guide (`CONFIGURATION_GUIDE.md`)](./CONFIGURATION_GUIDE.md)**  
   *Step-by-step setup and operations guide:*
   - Embedded Operator Web UI browser access (`http://localhost:8080/ui/`) and Break-Glass Master Key / OIDC SSO authentication.
   - Declarative `model_list` setup via `configs/config.yaml`, `configs/config.example.yaml`, and environment variables.
   - In-process Go SDK (`pkg/gateway`, including `WithCustomAuthenticator`) integration and remote client usage.
   - Complete configuration parameters table with default values and security notes.

7. **[Deployment Guide (`DEPLOYMENT.md`)](./DEPLOYMENT.md)**  
   *Production deployment guide covering Helm `NetworkPolicy` egress overrides, Kubernetes pod security contexts, `gateway migrate` pre-upgrade Jobs, and release workflow dry-runs.*

8. **[Upgrade & Rollback Guide (`UPGRADING.md`)](./UPGRADING.md)**  
   *Upgrade guidance for `v0.4.0`+, consolidated baseline cutover (`0001_initial_schema.{up,down}.sql` + `ErrLegacyPreConsolidationSchema` guard), multi-replica KEK rotation (`stage -> dry-run -> rotate -> retire`), and `rolling_24h` cold recovery boundaries.*

9. **[Testing & Verification Guide (`TESTING.md`)](./TESTING.md)**  
   *Complete 3-tier testing workflow covering static/contract parity, unit/race checks, live PostgreSQL 16 & Redis 8 E2E suites, Playwright headless Chromium Web UI tests, and production Docker OIDC, Caching & OTLP Observability HA suites.*

10. **[OpenAPI Specifications (`openapi/README.md`)](./openapi/README.md)**  
    *Machine-readable API contracts:*
    - Unified Gateway Data Plane contract (`gateway.openapi.yaml`).
    - Model Context Protocol contract (`mcp.openapi.yaml`) and multi-release YAML schema generator (`cmd/mcpgen`).
    - Agent-to-Agent Protocol contract (`a2a.openapi.yaml`).
    - Official upstream provider contracts (`openai`, `anthropic`, `groq`, `openrouter`, `ollama`, `gemini`).

11. **[Development Standards (`DEVELOPMENT_STANDARDS.md`)](./DEVELOPMENT_STANDARDS.md)**  
    *Core architectural invariants, package/test naming conventions, structured logging architecture, godoc requirements, and local verification tooling (`.golangci.yml`, `.golangci.tier-a.yml`, `make lint`, `make lint-tier-a`, `make security-scan`).*

12. **[Architecture Decision Records (`adr/`)](./adr/)**  
    *Recorded architectural decisions governing GoRoute's contract, storage, service-layer, boundary, and quality-gate strategy:*
    - [ADR-0001: OpenAPI Contract Strategy](./adr/0001-openapi-contract-strategy.md)
    - [ADR-0002: PostgreSQL Repository Independence](./adr/0002-postgres-repository-independence.md)
    - [ADR-0003: Server Application Service Extraction](./adr/0003-server-application-service-extraction.md)
    - [ADR-0004: Inward Import Boundaries & Thin Remote SDK Client](./adr/0004-inward-import-boundaries.md)
    - [ADR-0005: Two-Tier Quality Gate Ratchet & Complexity Budgets](./adr/0005-quality-gate-ratchet.md)
