# GoRoute AI Gateway — Configuration & Developer Guide

Welcome to the official configuration and developer guide for **GoRoute AI Gateway** (`github.com/goroute-ai/ai-gateway-go`).

This guide explains how to configure, operate, and integrate every architectural system and platform module in your system using:
1. **Declarative YAML (`configs/config.yaml`)** — Declarative `model_list` and gateway settings.
2. **Go SDK (`pkg/gateway`)** — 1-line embedded router or remote client.
3. **HTTP Data Plane (`/v1/*`) & Control Plane (`/admin/v1/*`)** — OpenAI-compatible inference and multi-tenant enterprise governance.

---

## Table of Contents

- [Quickstart: Configuration Modes](#quickstart-configuration-modes)
- [Embedded Operator Web UI & Chat Playground](#embedded-operator-web-ui--chat-playground)
- [Unified API & Wire Normalization](#unified-api--wire-normalization)
- [Multi-Tenant Model & Provider Management](#multi-tenant-model--provider-management)
- [Intelligent Routing & Load Balancing](#intelligent-routing--load-balancing)
- [Dual-Boundary Auth, 4-Layer RBAC & Credential Vault](#dual-boundary-auth-4-layer-rbac--credential-vault)
- [Retries, 3-State Circuit Breakers & Fallbacks](#retries-3-state-circuit-breakers--fallbacks)
- [FinOps Usage, Micro-Dollar Cost Tracking & Budgets](#finops-usage-micro-dollar-cost-tracking--budgets)
- [Rate Limiting & Deterministic Response Caching](#rate-limiting--deterministic-response-caching)
- [Cross-Cutting Platform Modules (Guardrails, Validation & Observability)](#cross-cutting-platform-modules-guardrails-validation--observability)
- [Complete Configuration & Environment Variable Reference](#complete-configuration--environment-variable-reference)

---

## Quickstart: Configuration Modes

### Option A: Quick Local Development with Environment Variables (Fastest)
Generate ephemeral local secrets, select in-memory storage, set any upstream provider API key, and start the server (use `ai-gateway -validate-config -config configs/config.yaml` to verify configuration offline without opening DB/Redis connections). The gateway automatically seeds the default organization (`org_default`), encrypts your keys in the in-memory AES-256-GCM vault, and registers standard aliases (`"fast"`, `"reasoning"`, `"auto"`):

```bash
export GATEWAY_ENV="development"
export GATEWAY_STORAGE_MODE="memory"
export GATEWAY_MASTER_ADMIN_KEY="sk-gw-$(openssl rand -hex 24)"
export GATEWAY_MASTER_ENCRYPTION_KEY="$(openssl rand -hex 32)"
export GATEWAY_SESSION_SECRET="$(openssl rand -hex 32)"
export GATEWAY_DEFAULT_KEY="sk-gw-dev-$(openssl rand -hex 24)"

# OpenAPI-First LLM Providers
export OPENAI_API_KEY="sk-proj-..."
export ANTHROPIC_API_KEY="sk-ant-..."
export GROQ_API_KEY="gsk_..."
export OPENROUTER_API_KEY="sk-or-v1-..."
export GEMINI_API_KEY="your-gemini-api-key"

go run ./cmd/gateway -config configs/config.yaml
```

### Option B: Declarative `model_list` in `configs/config.yaml`
Define your models, logical aliases (`fast`, `reasoning`), load-balancing strategies, and fallback chains declaratively in YAML:

```yaml
auth:
  master_admin_key: "os.environ/GATEWAY_MASTER_ADMIN_KEY"
  master_encryption_key: "os.environ/GATEWAY_MASTER_ENCRYPTION_KEY"
  default_virtual_key: "os.environ/GATEWAY_DEFAULT_VIRTUAL_KEY"

model_list:
  - model_name: "fast"
    routing_strategy: "weighted-shuffle"
    fallbacks: ["reasoning"]
    model_params:
      model: "groq/llama-3.3-70b-versatile"
      api_key: "os.environ/GROQ_API_KEY"
      weight: 80
      rpm: 1000

  - model_name: "fast"
    model_params:
      model: "openai/gpt-4o-mini"
      api_key: "os.environ/OPENAI_API_KEY"
      weight: 20
      rpm: 1000

  - model_name: "reasoning"
    routing_strategy: "latency-based"
    model_params:
      model: "anthropic/claude-sonnet-4-20250514"
      api_key: "os.environ/ANTHROPIC_API_KEY"
      weight: 100

  - model_name: "openrouter-sonnet"
    model_params:
      model: "openrouter/anthropic/claude-sonnet-4-5"
      api_key: "os.environ/OPENROUTER_API_KEY"
      weight: 100

  # Local Ollama (requires security.network.outbound_ssrf.allow_loopback_http: true; api_key is optional)
  - model_name: "local-qwen"
    model_params:
      model: "ollama/qwen2.5:0.5b"
      api_base: "http://127.0.0.1:11434"
      weight: 100
```

### Option C: Embedded Go SDK (`pkg/gateway`)
Import `github.com/goroute-ai/ai-gateway-go/pkg/gateway` directly in your Go application. The SDK exposes a 100% self-contained public API with zero `internal/` type leaks (`gateway.ChatRequest`, `gateway.ChatResponse`, `gateway.Message`, `gateway.RoutingHints`, `gateway.RouterOptions`, `gateway.FallbackTarget`, `gateway.Identity`, `gateway.AuthError`, `gateway.AuthzRequest`, `gateway.VirtualKeyRequest`, `gateway.VirtualKeyInfo`, `gateway.OrganizationCreateRequest`, `gateway.TeamCreateRequest`, `gateway.UserCreateRequest`, `gateway.QuotaPolicyRequest`, `gateway.OrgGuardrailPolicyRequest`, `gateway.EndUserUpsertRequest`, `gateway.MCPServerConfig`, `gateway.MCPResponse`, `gateway.A2AAgentConfig`, `gateway.A2AMessageRequest`) and automatically applies embedded PostgreSQL migrations (`migrations.UpFS`) when `gateway.WithPostgres(dsn)` is enabled from any working directory:

```bash
go get github.com/goroute-ai/ai-gateway-go/pkg/gateway
```

```go
// Embedded gateway with silent stdout logging, routing/failover, and scoped storage options
gw, err := gateway.New(
    gateway.WithModelList(
        gateway.ModelEntry{
            ModelName:         "fast",
            Model:             "openai/gpt-4o-mini",
            APIKey:            "os.environ/OPENAI_API_KEY",
            RoutingStrategy:   "latency-based",
            Priority:          0,
            Region:            "us-central1",
            Tags:              []string{"tier:fast", "low-cost"},
            MaxBudgetMicros:   50_000_000,
            BudgetResetPeriod: "daily",
            ContextWindowFallbacks: []string{"long-context"},
        },
    ),
    gateway.WithSessionAffinity(30*time.Minute, true),
    gateway.WithMidStreamContinuation(true, 1),
    gateway.WithHedgeConfig(150, 2),
    gateway.WithSilentLogs(), // Suppresses internal gateway logger
)
// Use gw.WithKey(virtualKey) to derive a least-privilege client (clears inherited admin key),
// gw.AdminKey() to inspect the ephemeral 256-bit embedded MasterAdminKey, or WithMasterAdminKey /
// WithPostgres / WithRedis / WithGuardrailOrgID for explicit production wiring.
```

For embedded Go applications integrating bespoke corporate identity headers or mTLS claims, attach `gateway.WithCustomAuthenticator`:

```go
gw, err := gateway.New(
    gateway.WithCustomAuthenticator(gateway.CustomAuthModeAuto, gateway.CustomAuthenticatorFunc(
        func(ctx context.Context, r *http.Request) (*gateway.AuthDecision, error) {
            if rawKey := r.Header.Get("X-Corp-Gateway-Key"); rawKey != "" {
                return &gateway.AuthDecision{VirtualKey: rawKey}, nil
            }
            return nil, nil // abstain -> fall through to standard gateway auth in CustomAuthModeAuto
        },
    )),
)
```
Use `CustomAuthModeOn` to require the hook unconditionally (fail closed on errors or nil abstentions) and set `RunPostChecks: true` when supplying a direct `Identity` so model, endpoint, RBAC, and quota rules are enforced.

---

## Embedded Operator Web UI & Chat Playground

GoRoute AI Gateway embeds an operator web application directly into the binary. No Node.js runtime or separate static server is required.

### Accessing the Web UI
1. Launch GoRoute AI Gateway (`ai-gateway --config configs/config.yaml` or `docker compose up`).
2. Navigate to **`http://localhost:8080/ui/`** (or deep-link directly to `/ui/playground`, `/ui/organizations`, `/ui/models`, etc.) in any modern web browser.
3. When prompted, enter your Master Admin Key (configured via `auth.master_admin_key` or `GATEWAY_MASTER_ADMIN_KEY`; standalone binaries always require explicit keys and reject retired defaults in every environment, while embedded `pkg/gateway.New()` generates ephemeral 256-bit `sk-gw-admin-<hex>` admin and encryption keys accessible via `gw.AdminKey()`) or sign in via OIDC SSO. The UI validates the key against `GET /auth/me` before unlocking so scoped roles (`team_admin`, `org_viewer`) authenticate cleanly without triggering `403`s.

### Operator Console Features
- **Streaming Chat Playground**: Test prompts against any configured alias (`fast`, `reasoning`) or model with real-time SSE token streaming or cacheable JSON mode, temperature/token dials, latency, micro-dollar cost, and guardrail action telemetry.
- **Organizations, Teams & Policies**: Create and manage organizations, teams, projects, users, micro-dollar budgets, provider subscriptions, and org-level model policies (with role-aware RBAC gating across all 15 views).
- **Model Catalogue & Routing Explorer**: Search and filter models across `openai`, `anthropic`, `groq`, `openrouter`, `ollama`, and `gemini`, inspect and update micro-dollar pricing (including `reasoning_cost_micros_per_1m` and pricing history), context window boundaries, supported capabilities, and attach deployments to model groups.
- **Virtual Key Provisioning**: Create, rotate, boost, and revoke virtual API keys (`sk-gw-...`) with scoped team/project/user ownership, expiry, tri-state (`inherit` / `deny` / `allowlist`) MCP servers / A2A agents / client apps, monthly micro-dollar budget limits, and RPM/TPM rate limits.
- **Live FinOps Analytics**: View real-time spend dashboards with breakdown by team, virtual key, model, and provider, plus multi-window quotas and audit logs.
- **Guardrails Console & Dry-Run Simulator**: Configure the built-in organization policy (`guardrail_policies`: prompt injection, PII, secrets, 5 toxicity categories, blocked keywords, and validated regex `blocked_patterns`), manage Vault-encrypted external guardrail definitions (`generic_http` webhooks and `openai_moderation`), and test prompts/outputs safely via the stateless uncached `/admin/v1/organizations/{orgID}/guardrails/simulate` simulator.
- **Upstream Credentials Vault**: Add and rotate AES-256-GCM encrypted provider credentials with live preflight validation against provider endpoints.

---

## Unified API & Wire Normalization

### What It Does
Exposes a single OpenAI-compatible Data Plane (`/v1/chat/completions`, `/v1/embeddings`, `/v1/models`, `/v1/responses`, `/v1/messages`, `/v1/audio/*`, `/v1/images/*`, `/v1/files`, `/v1/batches`, `/v1/realtime`) and translates requests/responses strictly through OpenAPI-first adapters under `internal/adapter/`:
- **OpenAI** (`/v1/chat/completions`, `/v1/responses`, `/v1/embeddings`, `/v1/audio/*`, `/v1/images/*`, `/v1/realtime`)
- **Anthropic Claude** (`/v1/messages` with stateful SSE event synthesis: `message_start` $\rightarrow$ `content_block_delta` $\rightarrow$ `message_delta` $\rightarrow$ `message_stop`)
- **Groq** (`/openai/v1/chat/completions`, `/openai/v1/completions`, `/openai/v1/audio/*`, `/openai/v1/models`)
- **OpenRouter** (`/api/v1/chat/completions`, `/api/v1/models` with reasoning parameter mapping)
- **Ollama** (`/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`, `/api/tags`, `/v1/models` with optional keyless local auth)
- **Google Gemini** (`/v1beta/models/{model}:generateContent`, `:streamGenerateContent?alt=sse`, `:embedContent`, `:batchEmbedContents`, `:countTokens`, `/v1beta/models`)

### Key Techniques Normalized Automatically
| Feature | How the Gateway Normalizes It |
| :--- | :--- |
| **System Prompts** | Extracted into top-level `system` parameter for Anthropic and `developer` role for OpenAI reasoning models. |
| **Reasoning / Thinking** | `reasoning_effort: "low" \| "medium" \| "high"` maps to `budget_tokens` (`1024`/`4096`/`16384`) on Anthropic and OpenRouter `reasoning` effort fields; `"none"`/`"off"`/`"disabled"` disables or minimizes reasoning across Gemini (`thinkingBudget: 0` on 2.5 Flash, `128` floor on 2.5 Pro, `MINIMAL` on 3.x/4.x, omitted on non-thinking 2.0/1.5), OpenAI (`"none"` on GPT-5.1+/6, `"minimal"` on base GPT-5/mini/nano, `"low"` on o1/o3/o4 & codex, omitted on non-reasoning/o1-mini/pro), OpenRouter (`reasoning.enabled: false`), Anthropic, Groq (`"none"` on Qwen/DeepSeek/QwQ, `"low"` on `gpt-oss`), and Ollama. |
| **Tool / Function Calling** | OpenAI `tools[]` & `tool_calls[]` translate bidirectionally to Anthropic `tool_use`/`tool_result` blocks and Groq/OpenRouter tool calls. |
| **Zero-Buffer SSE Framing** | Flushes every SSE `data:` frame immediately via `http.Flusher` with zero intermediate response buffering. |

### Go SDK Usage & Routing Options
```go
res, err := gw.Chat(ctx, "fast", "Explain Pure Go network proxies.",
    gateway.WithSystem("Answer in one concise sentence."),
    gateway.WithTemperature(0.2),
    gateway.WithMaxTokens(256),
    gateway.WithReasoningEffort("medium"),
    gateway.WithRoutingHints(gateway.RoutingHints{
        AllowedRegion: "us-central1",
        Tags:          []string{"tier:fast", "!deprecated"},
        SessionID:     "sess_123",
        Priority:      10,
    }),
)
fmt.Printf("Provider=%s Reason=%s Stepdowns=%d Continued=%v\n",
    res.Provider, res.RouteReason, res.TierStepdowns, res.StreamContinued)

// Real-time SSE Streaming
streamRes, err := gw.StreamChat(ctx, "fast", "Stream a summary.", func(delta string) error {
    fmt.Print(delta)
    return nil
})
```
Custom Go hooks can also be injected at initialization with `WithRouterConfig`, `WithPreRouterMode`, `WithPreRouter`, `WithPreRouterAlias`, `WithRoutingPlugin`, `WithDefaultFallbacks`, and `WithDefaultFallbackTargets`.

### HTTP Request Routing Hints & Response Telemetry Headers
Every `/v1/chat/completions` call accepts optional inbound routing hint headers (`X-Gateway-Allowed-Region`, `X-Gateway-Session-Id`, `X-Gateway-Preferred-Deployment-Id`, `X-Gateway-Priority`, `X-Gateway-Hedge-After-Ms`, `X-Gateway-Tags`, `X-Gateway-Tag-<Name>`) and returns real-time telemetry headers:
- `X-Gateway-Request-Id`: Unique request correlation ID (`req_...`)
- `X-Gateway-Provider`: Winning upstream provider (`openai`, `anthropic`, `groq`, `openrouter`, `ollama`, `gemini`)
- `X-Gateway-Model`: Resolved upstream model (`gpt-4o-mini`, `claude-sonnet-4-20250514`, etc.)
- `X-Gateway-Cost-Micros`: Exact request cost in micro-USD ($10^{-6}\text{ USD}$)
- `X-Gateway-Latency-Ms`: End-to-end request latency in milliseconds
- `X-Gateway-Routing-Micros`: Stage 0–4 routing decision time in microseconds
- `X-Gateway-Route-Reason`: PreRouter or step-down routing reason (e.g., `priority_tier_stepdown`)
- `X-Gateway-Tier-Stepdowns`: Number of `Deployment.Priority` tier step-downs attempted
- `X-Gateway-Stream-Continued`: `true` if mid-stream SSE continuation stitched the response
- `X-Gateway-Cache`: `HIT` or `MISS` (for deterministic requests)
- `X-Gateway-Fallback-Attempted`: `true` or `false`

---

## Multi-Tenant Model & Provider Management

### What It Does
Enforces a strict **4-Layer Multi-Tenant Model Hierarchy** while supporting zero-friction **Dynamic `provider/model` Wildcard Routing** and **Automated Upstream Model Discovery**:
1. **Layer 1 (Global Model Catalogue)**: Capabilities (`supports_tools`, `supports_reasoning`, `max_input_tokens`) and versioned pricing (`input_cost_micros_per_1m`, `output_cost_micros_per_1m`) for all models.
2. **Layer 2 (Organization Provider Subscriptions)**: Controls which upstream vendors (`openai`, `anthropic`, `groq`, `openrouter`, `ollama`, `gemini`) a tenant organization is entitled to use.
3. **Layer 3 (Organization Model Policies)**: Explicit tenant compliance approval per `global_model_id`.
4. **Layer 4 (Model Groups & Physical Deployments)**: Maps logical aliases (`"fast"`, `"reasoning"`) to physical provider endpoints and encrypted Vault credentials.

### Configuring Automated Model Discovery (`configs/config.yaml`)
```yaml
discovery:
  enabled: true
  sync_interval: 6h
  auto_approve: false # Require explicit admin approval for newly discovered models
```

### Go SDK & Dynamic Wildcard Usage
You can pass any `"provider/model"` string (e.g., `"groq/llama-3.1-8b-instant"`, `"anthropic/claude-sonnet-4-20250514"`, `"openai/gpt-4.1-mini"`, `"openrouter/openai/gpt-4o-mini"`, `"ollama/qwen2.5:0.5b"`, `"gemini/gemini-2.5-flash"`) directly to `gw.Chat(...)` without pre-creating an alias:

```go
models, _ := gw.ListModels(ctx) // Returns tenant-filtered model IDs from GET /v1/models
res, _ := gw.Chat(ctx, "openai/gpt-4o-mini", "Direct wildcard routing!")
```

### Control Plane HTTP Endpoints
```bash
# Trigger immediate upstream model discovery sync across all active credentials
curl -X POST http://localhost:8080/admin/v1/catalogue/sync \
  -H "Authorization: Bearer $MASTER_ADMIN_KEY"

# Enable a provider subscription for an organization (Layer 2)
curl -X POST http://localhost:8080/admin/v1/organizations/org_default/subscriptions \
  -H "Authorization: Bearer $MASTER_ADMIN_KEY" \
  -d '{"provider":"anthropic","is_enabled":true,"auto_enable_new":true}'
```

---

## Intelligent Pre-Routing, Candidate Filtering & Load Balancing

### Stage 0: PreRouter & Model Resolution Modes
1. **Explicit Model (`"gpt-4o-mini"`, `"claude-sonnet-4-20250514"`)**: Routes directly to the specified model or `"provider/model"`.
2. **Logical Alias (`"fast"`, `"reasoning"`, `"coding"`)**: Routes to a named `ModelGroup` containing one or more priority-tiered, load-balanced deployments across regions or providers.
3. **Comma-Separated Racing (`"model-a,model-b"`)**: Races candidate groups/models concurrently with hedged stagger delays (`hedge_delay_ms`).
4. **Virtual Pre-Routers (`PreRouterRegistry`)**:
   - **`"auto"` / `"router/heuristic"`**: Runs a **Zero-LLM Sub-Millisecond Heuristic Complexity Classifier** ($<0.1\text{ ms}$) scoring prompt tokens, fenced code blocks, tools, `reasoning_effort`, and analytical keywords against `complexity_threshold` (`0.40`).
   - **`"router/semantic"`**: Matches request intent via embedding cosine similarity (`semantic_router.embedding_model`, `similarity_threshold`, `routes[]`) with Redis centroid caching.
   - **`"router/quality"`**: Escalates or maps prompts across `GlobalModel.QualityTier` capabilities.
   - **`"router/adaptive"`**: Runs a **Thompson-Sampling Contextual Bandit** (`bandit.*`) balancing Beta reward posteriors, latency weight, and cost weight with Postgres/Redis state sync.

### Stage 2: Candidate Filter Chain, Priority Tiers & 7 Load-Balancing Strategies
Before selection, `DeploymentFilterChain` narrows candidates by deployment health & `health_staleness_threshold`, 3-state circuit breakers, context window capacity, `allowed_region`, boolean `&`/`!` `tags` expressions, per-deployment `rpm`/`tpm`/`max_budget_micros` & `provider_budgets`, session/prompt-cache affinity (`AffinityStore`), and registered `RoutingPlugin` filters. Surviving candidates are grouped by ascending `Deployment.Priority` tier and ordered using `routing_strategy` (optionally gated by `PriorityScheduler`):

| Strategy Value | Selection Algorithm | Best For |
| :--- | :--- | :--- |
| `weighted-shuffle` | Random selection proportional to deployment `weight` ($P(d_i) = w_i / \sum w_j$). | Traffic splitting (e.g., 80% Groq / 20% OpenAI). |
| `round-robin` | Atomic deterministic rotation across healthy peers in the tier. | Even request distribution across homogeneous nodes. |
| `least-busy` | Picks deployment with lowest shared in-flight request count. | Long-running streaming & reasoning workloads. |
| `latency-based` | Picks lowest shared time-to-first-token EWMA (alpha 0.3); uses a 250 ms baseline for deployments without a sample. | Latency-critical interactive chat. |
| `fastest-response` | Dispatches staggered hedged requests (`hedge_delay_ms`, `max_hedge_concurrency`) and commits to the first responder. | Ultra-low tail-latency tolerance (P99 shielding). |
| `usage-based-headroom` | Picks deployment with most remaining TPM capacity over a 1-minute window. | Avoiding provider token limits across deployments. |
| `lowest-cost` | Picks deployment with lowest `(InputCostMicrosPer1M + OutputCostMicrosPer1M)`. | Cost-optimized batch processing. |

Adaptive strategies, affinity pins, and bandit updates share expiring state through Redis. If shared state cannot be read or updated, routing degrades gracefully to process-local observations, increments `gateway.routing.signal_degraded`, and emits a structured `routing_signal_store_unavailable` warning.

### YAML Configuration (`configs/config.yaml`)
```yaml
router:
  pre_router_mode: "heuristic" # "heuristic" | "semantic" | "quality" | "adaptive"
  default_fast_alias: "fast"
  default_reasoning_alias: "reasoning"
  default_coding_alias: "coding"
  complexity_threshold: 0.40
  long_context_tokens: 32000
  health_staleness_threshold: 90s
  strict_capacity_filtering: true
  session_affinity_ttl: 30m
  session_affinity_repin_on_failover: true
  prompt_cache_affinity: true
  hedge_delay_ms: 150
  max_hedge_concurrency: 2
  scheduler:
    enabled: true
    max_queue_depth: 256
    max_wait_time: 2s
    default_priority: 0
```

---

## Dual-Boundary Auth, 4-Layer RBAC & Credential Vault

### Dual-Boundary Security Architecture
- **Boundary 1 (Client $\rightarrow$ Gateway)**: Clients authenticate with Gateway-issued **Virtual API Keys (`sk-gw-...`)** (via `Authorization: Bearer`, `x-api-key`, `api-key`, `x-goog-api-key`, or `auth.custom_api_key_header`; conflicting credentials across sources are rejected). Only the **SHA-256 hex digest** is persisted; the raw key is returned once upon creation. Validated via a 2-tier cache (**L1 In-Process RWMutex Map** + **L2 Redis Cache**) with epoch bumps and best-effort Redis Pub/Sub invalidation; L1 entries also expire at their short TTL.
- **Enterprise Federation, SSO, Provisioning & Key Rotation**:
  - **Multi-Issuer OIDC & Introspection**: Configure `auth.enable_data_plane_jwt`, `auth.oidc_issuers[]` (per-issuer asymmetric JWKS/Discovery, claim mappings, email domain allowlists), and `auth.introspection` (RFC 7662 / OIDC UserInfo, supporting `issuer` / `discovery_url`). Bind human identities explicitly by `(org_id, oidc_issuer, oidc_subject)`.
  - **Operator OIDC SSO & CLI Login**: Browser sessions authenticate exclusively via standard OpenID Connect (`type: "oidc"`, PKCE `S256`, `state`, `nonce`, `at_hash`) and receive signed `goroute_session` cookies plus `X-CSRF-Token` validation on mutations; `/auth/logout` supports RP-Initiated Logout (`end_session_url`), and emergency break-glass access remains available via `GATEWAY_MASTER_ADMIN_KEY`. Both `auth.oidc_issuers[]` and `auth.sso_providers[]` support `group_role_mappings`, `group_team_mappings`, `role_mapping_strategy` (`highest_privilege` / `first_match`), and `sync_roles_on_login: true` (revoking stale sessions on role change).
  - **External Policy Authorizer & Audit SIEM Webhook**: Configure `auth.external_authorizer` (`mode: "webhook"` or `"opa"`, `fail_mode: "closed"`, `hmac_secret`) for post-auth policy checks across inference, MCP, A2A, and Admin APIs, and `audit.siem_webhook` for async HMAC-signed audit log streaming. See [AUTHORIZATION_AND_ACCESS_CONTROL.md](./AUTHORIZATION_AND_ACCESS_CONTROL.md) for full details and examples across all 19 access-control capabilities.
  - **SCIM 2.0 Provisioning & Key Rotation Grace Periods**: `/scim/v2/Users` and `/scim/v2/Groups` apply user and team membership changes in tenant-scoped atomic transactions. Scheduled or manual key rotations (`POST /admin/v1/keys/{keyID}/rotate`) support dual-valid grace windows emitting `X-Gateway-Key-Deprecated` and `X-Gateway-Key-Revoke-At`.
- **Boundary 2 (Gateway $\rightarrow$ Upstream Provider)**: Upstream vendor keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GROQ_API_KEY`, `OPENROUTER_API_KEY`, `GEMINI_API_KEY`) are encrypted using **AES-256-GCM Envelope Encryption** (or resolved via opt-in `auth.allow_ambient_cloud_iam` / `storage.rds_iam`):
  - Every credential gets a unique random 32-byte **Data Encryption Key (DEK)** + 12-byte `DataNonce`.
  - The DEK is encrypted by the gateway's 32-byte **Master Key Encryption Key (`master_encryption_key`)** + 12-byte `DEKNonce`.

> [!WARNING]
> **Fail-Closed Key & Secret Hardening**: `config.Default()` contains zero hardcoded default `master_admin_key`, `master_encryption_key`, or `postgres_dsn` values, and retired publicly known default keys are rejected across **all** environments (`development`, `test`, `staging`, `production`). Outside development/test, `Config.Validate()` additionally rejects weak/placeholder values, `< 32`-byte `session_secret`, duplicate secrets, and unverified database/Redis TLS. Validate configs offline prior to deploy with `ai-gateway -validate-config -config <path>`.

### Go SDK: Issuing, Scoping & Revoking Virtual Keys
```go
// 1. Issue a Virtual Key restricted to "fast" with 60 RPM limit using exported public types
vk, err := gw.CreateVirtualKey(ctx, gateway.VirtualKeyRequest{
    Name:          "checkout-service",
    AllowedModels: []string{"fast"},
    RPMLimit:      60,
})

// 2. Authenticate requests using the scoped Virtual Key
scopedClient := gw.WithKey(vk.Key)
res, err := scopedClient.Chat(ctx, "fast", "Allowed request")       // 200 OK
_, err = scopedClient.Chat(ctx, "reasoning", "Restricted request") // HTTP 403 Forbidden

// 3. Instant revocation (evicts L1 across all pods via Redis Pub/Sub KeyHash broadcast + marks inactive)
_ = gw.RevokeVirtualKey(ctx, vk.ID)
```

### Zero-Downtime Provider Key Rotation & Live Validation (`curl`)
```bash
# Rotate an upstream provider API key (re-encrypts with a fresh DEK and increments key_version)
curl -X POST http://localhost:8080/admin/v1/credentials/{credID}/rotate \
  -H "Authorization: Bearer $MASTER_ADMIN_KEY" \
  -d '{"api_key":"AIzaSyNewRotatedKey..."}'

# Validate live upstream connectivity for a stored credential
curl -X POST http://localhost:8080/admin/v1/credentials/{credID}/validate \
  -H "Authorization: Bearer $MASTER_ADMIN_KEY"
```

---

## Retries, Priority Tiers, Specialized Fallbacks & Mid-Stream Recovery

### How High-Availability Failover Works
1. **Per-Exception `RetryPolicy` & Error Classification**:
   - `retry_policy` configures distinct retry budgets per error class (`rate_limit_retries`, `timeout_retries`, `server_error_retries`, `auth_error_retries`, `not_found_retries`, `bad_request_retries`, `default_retries`).
   - `401 Unauthorized`, `403 Forbidden`: Classified as **AuthFailure** — immediately trips the deployment's circuit breaker to `OPEN` and fails over unless blocked by the lone-deployment safety net.
   - `400 Bad Request`: Non-retryable client error unless classified as `context_length_exceeded` / content-policy violation eligible for specialized fallbacks.
2. **Full-Jitter Exponential Backoff**:
   $$\text{sleep} = \text{rand}\left(0,\ \min\left(\text{MaxDelay},\ \text{BaseDelay} \times 2^{\text{attempt}}\right)\right)$$
   Honors upstream `Retry-After` headers when $\le \text{MaxDelay}$.
3. **3-State Circuit Breaker & Adaptive Cooldowns (`CooldownPolicy`)**:
   - Trips from `CLOSED` to `OPEN` when failure counts reach `failure_threshold` (`allowed_fails` per class) within `failure_window` **or** when 1-minute failure rates exceed `cooldown_policy.failure_rate_threshold` at or above `min_requests_per_minute`.
   - Includes a **lone-deployment safety net**: when only one deployment exists for an org/model group, non-auth transient errors avoid locking out 100% of traffic indefinitely.
   - With Redis configured, an atomic shared lease admits one `HALF_OPEN` probe across replicas before closing or extending backoff up to `max_cooldown_seconds`.
4. **Priority Tier Walk (`Deployment.Priority`) & Specialized Fallback Chains**:
   - Within a `ModelGroup`, healthy deployments in ascending `priority` tiers (e.g. `0` → `1` → `2`) are exhausted before stepping across groups (`X-Gateway-Tier-Stepdowns`).
   - `ReliabilityManager` routes `context_length_exceeded` errors via `context_window_fallbacks`, content/safety blocks via `content_policy_fallbacks`, and generic errors via `fallback_targets` (with per-target parameter `overrides`), legacy `fallbacks`, or global `router.default_fallbacks` (bounded by `max_fallback_depth`).
5. **Mid-Stream SSE Continuation (`StreamContinuationManager`)**:
   - When `enable_mid_stream_continuation: true` is configured, plain-text streaming interruptions retry via seamless assistant prefill with adjusted `max_tokens` (`max_stream_continuations`) and emit `X-Gateway-Stream-Continued: true`.

### YAML & SDK Configuration
```yaml
router:
  default_max_retries: 2
  base_retry_delay: 50ms
  max_retry_delay: 2s
  default_cooldown: 60s
  failure_window: 30s
  failure_threshold: 3
  max_fallback_depth: 16
  enable_mid_stream_continuation: true
  max_stream_continuations: 1
  retry_policy:
    rate_limit_retries: 3
    timeout_retries: 2
    server_error_retries: 2
  cooldown_policy:
    failure_rate_threshold: 0.50
    min_requests_per_minute: 20
    max_cooldown_seconds: 300
  default_fallbacks:
    - target: "safe-backup"

model_list:
  - model_name: "production-chat"
    context_window_fallbacks:
      - target: "long-context-claude"
        overrides: { max_tokens: 4096 }
    content_policy_fallbacks:
      - target: "backup-claude"
    fallback_targets:
      - target: "backup-claude"
    model_params:
      model: "openai/gpt-4o-mini"
      api_key: "os.environ/OPENAI_API_KEY"
      priority: 0
      region: "us-east"
      tags: ["tier:primary"]
  - model_name: "backup-claude"
    model_params:
      model: "anthropic/claude-sonnet-4-20250514"
      api_key: "os.environ/ANTHROPIC_API_KEY"
      priority: 1
```

---

## FinOps Usage, Micro-Dollar Cost Tracking & Budgets

### Integer Pico/Micro-Dollar Cost Formula
To eliminate IEEE-754 floating-point drift across millions of transactions, all pricing and spend ledgers use **64-bit integer micro-dollars** ($1\text{ USD} = 1,000,000\text{ micro-USD}$), computed via **pico-dollars** ($10^{-12}\text{ USD}$) with half-up rounding:

$$\text{picos} = (\text{UncachedPrompt} \times \text{InRate}) + (\text{CachedPrompt} \times \text{CacheRate}) + (\text{Completion} \times \text{OutRate}) + (\text{Reasoning} \times \text{ReasonRate})$$

$$\text{CostMicros} = \left\lfloor \frac{\text{picos} + 500,000}{1,000,000} \right\rfloor$$

### Non-Blocking Async Spend Worker & Hard Budgets
- **Durable Outbox Commit on the Request Path**: After every inference call, `SpendWorker.Enqueue()` synchronously commits a durable outbox event, then pushes a `SpendEvent` into a `16,384`-slot buffered Go channel flushed in batches of `250` every `500ms`. The channel handoff does not block on PostgreSQL batch flushing, but the durable outbox commit remains part of the success path so an unbilled response cannot be returned if persistence fails. Live routing itself measured `581,068 ops/s` against real PostgreSQL 16 + Redis 8 on 2026-12-04 (`p50 2.75µs`, `p95 8.792µs`, `p99 35.916µs`, `p99.9 2.843125ms`).
- **Multi-Dimensional Quotas & Multi-Window Budgets**: Configure `MaxBudgetMicros` and `BudgetResetPeriod` across **Virtual Key**, **Team**, **Organization**, **User**, **End User** (`/admin/v1/end-users`), **Tag** (`/admin/v1/tags`), **Model Access Group** (`/admin/v1/model-access-groups`), per-model `/admin/v1/quotas`, **Deployment**, and **Provider** levels, plus simultaneous **Multi-Window Budgets** (`/admin/v1/budget-windows`: `hourly`, `daily`, `weekly`, `monthly`, `rolling_24h`, `never`).
- **Soft Budget Alerts, Throttling & Temp Increases**: Configure `finops.soft_budget_webhook_url`, `finops.soft_budget_cooldown_sec`, `finops.budget_exceeded_throttle_pct`, per-key budget model fallback, and temporary budget boosts (`POST /admin/v1/keys/{keyID}/temp-budget`). Configure `router.priority_capacity` alongside `/admin/v1/deployments/{depID}/ptu-shares` and `/admin/v1/priority-classes` for Provisioned Throughput Unit guarantees and elastic borrowing.
- **Fail-Closed Estimate Requirements**: Budgeted chat, completion, Anthropic Messages, Responses, embeddings, image generation/edit/variation, and audio speech requests require known pricing and a deterministic pre-dispatch upper bound. For routed aliases, the reservation uses the maximum verified/custom rates available across matching catalog models. Embeddings use input byte length as a conservative token bound. Audio transcription, moderation, Realtime, and Batch currently return `503 budget_estimate_unavailable` before upstream dispatch/session/job creation. Redis unavailability prevents a budgeted request from dispatching unless `rate_limit.fallback_to_local_on_outage: true` is explicitly configured for single-replica degradation. Reservations expire after one hour if a process crashes before settlement; this can temporarily reduce available budget until expiry.

### Go SDK & Control Plane Usage
```go
res, _ := gw.Chat(ctx, "fast", "Track my token cost.")
fmt.Printf("Cost: %d micro-USD\n", res.CostMicros)

summary, _ := gw.GetSpendSummary(ctx)
fmt.Printf("Total Spend: %d micro-USD ($%.6f)\n", summary.TotalCostMicros, summary.TotalCostUSD)
```

```bash
# Update model pricing (automatically increments pricing_version and records audit history)
curl -X POST http://localhost:8080/admin/v1/catalogue/pricing \
  -H "Authorization: Bearer $MASTER_ADMIN_KEY" \
  -d '{
    "global_model_id": "openai/gpt-4o-mini",
    "input_cost_micros_per_1m": 150000,
    "output_cost_micros_per_1m": 600000
  }'
```

---

## Rate Limiting & Deterministic Response Caching

### Part A: Multi-Level Atomic Rate Limiting (RPM, TPM, TPD & Concurrency)
1. **Model-Specific BPE Pre-Flight Token Estimation**: Estimates input tokens using family-specific character-to-token ratios (`3.2` for Claude, `3.5` for GPT-4o/4.1/o3, `3.8` for Llama/open-weight models) + per-message chat template overhead + `1024` reserve when `reasoning_effort` is active.
2. **Single-Roundtrip Redis Lua Quota Check & Post-Response Reconciliation**: `check_descriptors.lua` atomically verifies RPM, TPM, ITPM, OTPM, TPD, Concurrency, Session Iterations, and Spend/Multi-Window Budgets across Key, Team, User, Org, End-User, Tag, Model-Access-Group, and per-model descriptors in 1 RTT, then `reconcile_descriptors.lua` reconciles `actual - estimated` tokens and replaces the micro-dollar reservation with settled spend.
3. **`rolling_24h` Windows & Cold Recovery Boundary**: In `rolling_24h` windows, settled spend is accumulated across at most 288 five-minute Redis Hash buckets (`gw:dq:{org:<org_id>}:roll24h:v2:<entity>:buckets`). On cold or evicted Redis state, `AcquireDescriptors` loads trailing 24h spend grouped by 5-minute bucket from PostgreSQL `spend_logs` (plus any unexpired migration hold) and initializes Redis atomically with admission (`503 quota_policy_unavailable` if PostgreSQL history cannot load). Note the recovery boundary: PostgreSQL restores persisted spend after complete Redis state loss; Redis-only in-flight reservations and settlements not yet persisted to PostgreSQL cannot be reconstructed from that history.
4. **Fail-Closed Redis Availability**: Requests with configured limits require shared Redis counters by default (`fallback_to_local_on_outage: false`). If Redis is unavailable, the gateway returns `HTTP 503 rate_limiter_unavailable`.

### Part B: Tenant-Isolated Single-Backend Response Cache (`local` | `redis` | `redis-semantic`)
- **Single-Backend Strategy (`cache.type`)**:
  - `local` *(default)*: Process-local bounded LRU map (`max_entries`, `max_item_bytes`) with TTL expiration and multi-replica admin invalidation broadcast over Redis Pub/Sub.
  - `redis`: Direct Redis KV exact-match cache (`{namespace}:kv:{org_tag}:{sha256}`) using `GET` / `SET EX` and cursor `SCAN` + batched `MGET` + `UNLINK` invalidation.
  - `redis-semantic`: Redis 8+ RediSearch vector similarity search (`{namespace}:sem:{org_tag}:{sha256}`) using `FLOAT32` `COSINE` `HNSW` (or `FLAT`) KNN search with strict `TAG` tenant/model isolation, multimodal and tool-call bypass, multi-turn prior-turn hashing, `FT.INFO` vector dimension validation, atomic `MULTI`/`EXEC` `HSET`+`EXPIRE`, single-embed-per-miss reuse, internal `_internal/semantic_cache` spend logging, and automatic fail-open degradation.
- **Multi-Tenant Isolation**: Both exact-match (`local`, `redis`) and semantic (`redis-semantic`) cache keys/scopes unconditionally partition by `OrgID`, `TeamID`, and effective caller model allowlists (`allowedModelScope`), including custom Stage 1 Pre-Router aliases registered via `WithPreRouterAlias` (even without a `router/` prefix).
- **Eligibility**: Caches non-streaming requests where `temperature <= 0`, `seed != nil`, or `Cache-Control` / `X-Gateway-Cache-Control: enabled` is sent (unless `no-cache`, `no-store`, or `bypass` is sent). Embeddings caching is disabled by default (`excluded_call_types: ["embedding"]`) to prevent batched embeddings from evicting rate-limit and budget keys on shared Redis instances; set `excluded_call_types: []` (and optionally a dedicated `cache.redis_addr`) to opt in.
- **Cache Hit Behavior**: Returns `X-Gateway-Cache: HIT`, `X-Gateway-Cache-Type: exact|semantic`, `X-Gateway-Cache-Similarity` (on semantic hits), and `X-Gateway-Cost-Micros: 0` without calling the upstream provider, and records a `$0` `cache_hit: true` audit event in `spend_logs`.

### YAML & SDK Usage
```yaml
rate_limit:
  enabled: true
  window_seconds: 60
  concurrency_ttl_sec: 300
  redis_timeout: 50ms

cache:
  enabled: true
  type: "local"                  # "local" | "redis" | "redis-semantic"
  default_ttl: 1h
  namespace: "gw:cache"
  max_entries: 4096              # deprecated alias: max_l1_entries
  max_item_bytes: 1048576        # 1 MiB per cached entry
  excluded_call_types: ["embedding"]
  # Optional dedicated Redis for cache isolation:
  # redis_addr: "localhost:6380"
  # redis_tls: false
  # semantic:
  #   embedding_model: "text-embedding-3-small"
  #   similarity_threshold: 0.90
  #   vector_algorithm: "HNSW"   # "HNSW" | "FLAT"
  #   max_messages: 4            # -1 = unlimited
```

```go
// Temperature 0.0 enables deterministic exact-match caching
r1, _ := gw.Chat(ctx, "fast", "What is 2 + 2?", gateway.WithTemperature(0.0)) // CacheStatus="MISS"
r2, _ := gw.Chat(ctx, "fast", "What is 2 + 2?", gateway.WithTemperature(0.0)) // CacheStatus="HIT", CostMicros=0
```

---

## Cross-Cutting Platform Modules (Guardrails, Validation & Observability)

### Module A: Security Guardrails Engine & External Webhooks

GoRoute combines a **built-in per-organization security policy** (`POST /admin/v1/organizations/{orgID}/guardrails`) with **external SSRF-protected guardrail definitions** (`generic_http` webhooks and `openai_moderation`) and an embeddable Go SDK hook (`gateway.WithGuardrailScanner`):

- **Built-In Organization Policy (`guardrail_policies`)**:
  - **Prompt Injection Protection**: Checks text against NFKC & zero-width normalized override signatures (`ignore previous instructions`, `disregard your system prompt`, `you are now dan`, etc.).
  - **PII & Secret Detection/Redaction**: Detects email addresses (`[REDACTED_EMAIL]`), US SSNs (`[REDACTED_SSN]`), Luhn-validated credit cards (`[REDACTED_CARD]`), phone numbers (`[REDACTED_PHONE]`), IPv4 addresses (`[REDACTED_IP]`), and leaked API keys / PEM private keys (`[REDACTED_SECRET]`).
  - **Built-In Content Moderation & Toxicity Packs**: Evaluates prompts and outputs across 5 selectable categories (`harm_toxic_abuse`, `harmful_violence`, `harmful_self_harm`, `denied_insults`, `bias`) with `low`/`medium`/`high` severity thresholds and custom `content_exceptions`.
  - **Custom Keywords & Regex Patterns**: Supports exact `blocked_keywords` and validated regular expressions (`blocked_patterns`), configurable `"block"`, `"redact"`, or `"audit"` actions under `"enforce"` or `"logging_only"` mode.
- **External Guardrail Definitions (`guardrail_definitions`)**:
  - **2 Built-In External Drivers**: `generic_http` (standard JSON webhook supporting `allow`, `block`, `flag`, `modify` and standard `action: NONE | BLOCKED | GUARDRAIL_INTERVENED` aliases, with SSRF-enforced transport, Vault-encrypted secrets, per-definition `timeout_ms`, and `fail_open` control) and `openai_moderation` (text and image moderation via OpenAI `/v1/moderations`).
  - **3 Lifecycle Hooks**: `pre_call`, `post_call`, and `logging_only` (shadow audit without blocking or mutating).
- **Endpoint & Streaming Coverage**: Input/output checks run across `/v1/chat/completions`, `/v1/completions`, `/v1/messages`, `/v1/responses`, `/v1/embeddings`, `/v1/moderations`, `/v1/images/*`, `/v1/audio/*`, `/v1/realtime`, Batch items, MCP hubs (including discovery poisoning, SHA-256 tool pinning, exact `json.Number` preservation, scalar leaf scanning across strings and unquoted JSON numbers, `guardrail.triggered` audit logs, and `X-Gateway-Guardrail-Action` / `X-Gateway-Output-Redacted` headers), and A2A flows. SSE streaming responses are scanned chunk-by-chunk through a bounded rolling-overlap buffer (`StreamRedactor`) that masks or halts streams before sensitive content leaks across chunk boundaries while preserving highest-severity action precedence (`block` > `redact` > `audit`).
- **Fail-Closed Policy Lookup**: If policy storage is unavailable, requests fail closed with `503 guardrail_policy_unavailable` before dispatch (or withhold outputs). A confirmed missing policy allows the request cleanly unless enabled external guardrail definitions apply.

```bash
curl -X POST http://localhost:8080/admin/v1/organizations/org_default/guardrails \
  -H "Authorization: Bearer $MASTER_ADMIN_KEY" \
  -d '{
    "enable_prompt_injection": true,
    "prompt_injection_action": "block",
    "enable_pii_detection": true,
    "pii_action": "redact",
    "enable_secret_detection": true,
    "secret_action": "redact",
    "redact_output_pii": true,
    "enable_toxicity_filter": true,
    "toxicity_action": "block",
    "toxicity_threshold": "medium"
  }'
```

#### Declarative YAML Seeding (`configs/config.yaml`)
Seed external guardrail definitions (`guardrails.definitions[]`, with Vault-encrypted `secrets`) at startup:

```yaml
guardrails:
  definitions:
    - name: "dlp-webhook"
      provider: "generic_http"
      event_hooks: ["pre_call", "post_call"]
      enabled: true
      timeout_ms: 2000
      fail_open: false
      precedence: 10
      config:
        url: "https://guardrails.internal.corp/v1/evaluate"
      secrets:
        bearer_token: "os.environ/GUARDRAIL_WEBHOOK_TOKEN"
    - name: "openai-safety"
      provider: "openai_moderation"
      event_hooks: ["pre_call"]
      enabled: true
      timeout_ms: 2000
      fail_open: false
      precedence: 20
      config:
        model: "omni-moderation-latest"
      secrets:
        api_key: "os.environ/OPENAI_API_KEY"
```

#### Embedded Go SDK Guardrail Scanners (`pkg/gateway`)
Applications embedding GoRoute can attach in-process `gateway.GuardrailScanner` implementations supporting `allow`, `block`, `flag`, and `modify` decisions, per-scanner timeouts, hooks, precedence, and fail-open control:

```go
gw, err := gateway.New(
    gateway.WithGuardrailScanner("custom-policy", gateway.GuardrailScannerFunc(
        func(ctx context.Context, req gateway.GuardrailScanRequest) (gateway.GuardrailScanResult, error) {
            return gateway.GuardrailScanResult{Decision: gateway.GuardrailDecisionAllow}, nil
        },
    ), gateway.WithGuardrailTimeout(1500*time.Millisecond), gateway.WithGuardrailEnabled(true)),
)
```

### Module B: Pre-Flight Request Validator
Validates parameters (`temperature` in `[0, 2]`, `top_p` in `[0, 1]`), model capabilities (`supports_tools`, `supports_reasoning`), and context window limits (`estPromptTokens + maxTokens <= GlobalModel.MaxInputTokens`) before consuming upstream quota.

### Module C: OpenTelemetry (OTLP/HTTP) Observability, W3C Tracing & Active Health Monitor
- **Unified OTLP/HTTP Export (`otel:`)**: GoRoute supports **pure OpenTelemetry OTLP/HTTP (`http/protobuf`) only** for telemetry export, emitting **Traces**, **Metrics**, and level-filtered post-scrub **Logs** (default-on when `otel.enabled: true`, gated by `otel.logs.min_level: info`) via pure-Go official OTel SDKs with zero non-OTLP scrape endpoints or vendor-specific exporters. External observability platforms integrate on top of OTLP/HTTP directly or through an OpenTelemetry Collector. All signal endpoints are validated by `internal/security/network` SSRF policies, and `otel.headers` supports `os.environ/VAR` secret expansion with fail-closed validation. Standard `OTEL_*` environment variables (`OTEL_SDK_DISABLED`, `OTEL_SERVICE_NAME`, `OTEL_SERVICE_VERSION`, `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_EXPORTER_OTLP_{ENDPOINT,PROTOCOL,HEADERS,TIMEOUT,COMPRESSION}`, per-signal `*_HEADERS`/`*_TIMEOUT`/`*_COMPRESSION`, `OTEL_{TRACES,METRICS,LOGS}_EXPORTER`, `OTEL_TRACES_SAMPLER`, `OTEL_METRIC_EXPORT_INTERVAL`) and `GATEWAY_OTEL_*` overrides are both supported; the legacy `tracing:` YAML block remains supported as a deprecated alias (emitting a deprecation warning and preserving `logs.enabled: false`).
- **GenAI Semantic Conventions & Privacy**: Outbound LLM calls, MCP tool executions (`execute_tool`), A2A invocations (`invoke_agent`), cache lookups (`cache.lookup`), and guardrail checks (`guardrail.evaluate`) emit standardized OTel spans and pure dot-separated `gen_ai.*` / `gateway.*` metrics. `otel.traces.capture_content` defaults to `false` so prompts and completions are never exported unless explicitly opted in, and `otel.logs.enabled` fans out records strictly downstream of `internal/logger` secret/PII scrubbing.
- **JSON Telemetry Snapshot (`GET /admin/v1/observability/metrics`)**: Admin-authenticated JSON snapshot strictly for the embedded Operator Web UI (`OverviewView`), exposing sliding-window P50/P95/P99 latency, per-provider metrics, OTLP 3-signal status, FinOps outbox health, SIEM delivery stats, and Redis circuit-breaker state.
- **Active Health Monitor (`health:` + `GET /admin/v1/health/deployments` & `POST /admin/v1/health/probe`)**: Periodically probes upstream credentials (configurable via `health.probe_enabled`, `health.probe_interval`, `health.probe_timeout`), publishes `gateway.deployment.healthy` OTLP gauges, and preemptively marks failing deployments unhealthy before user traffic hits them.

---

## Complete Configuration & Environment Variable Reference

| YAML Path | Environment Variable Override | Default | Description |
| :--- | :--- | :--- | :--- |
| `server.host` | — | `"0.0.0.0"` | HTTP network bind address. |
| `server.port` | `GATEWAY_PORT` | `8080` | HTTP listen port (1–65535). |
| `server.grpc_port` | `GATEWAY_GRPC_PORT` | `0` | Optional A2A gRPC listen port (`0` disables gRPC; `1–65535` enables when `a2a.enabled` is `true`). |
| `server.grpc_tls_cert_file` | `GATEWAY_GRPC_TLS_CERT_FILE` | `""` | Path to PEM TLS certificate for native A2A gRPC (required with `grpc_tls_key_file` when `grpc_port > 0` outside development/test). |
| `server.grpc_tls_key_file` | `GATEWAY_GRPC_TLS_KEY_FILE` | `""` | Path to PEM TLS private key for native A2A gRPC. |
| `server.grpc_allow_insecure_dev` | `GATEWAY_GRPC_ALLOW_INSECURE_DEV` | `false` | Explicit opt-in for plaintext gRPC in `development` only (rejected in `staging`/`production`). |
| `server.cors_allowed_origins` | `GATEWAY_CORS_ALLOWED_ORIGINS` | `[]` | Allowed CORS origins (empty disables CORS headers; wildcard `*`, `"null"`, and non-HTTPS origins are rejected in production). |
| `server.cors_allow_credentials` | — | `false` | Allows `Access-Control-Allow-Credentials: true` (rejected if origins include `*`). |
| `server.allowed_hosts` | `GATEWAY_ALLOWED_HOSTS` | `[]` | Global `Host` header allowlist enforced by `HostAllowlistMiddleware` (exempting `/healthz` and `/readyz`); also used for CLI login origin derivation when `server.public_base_url` is unset. |
| `server.enable_hsts` | — | `false` | Emits `Strict-Transport-Security` header on HTTP responses. |
| `server.admin_strict_json` | `GATEWAY_SERVER_ADMIN_STRICT_JSON` | `"warn"` | Controls unknown JSON field handling on `/admin/v1/*`: `"warn"` (adds `X-Gateway-Warning: unknown_field:<name>`), `"enforce"` (`400 unknown_field`), or `"off"`. Safety-critical routes (`kill-switch`, `rotate-kek`, `temp-budget`, `mcp/spec`, `budget-windows`, `keys/{id}/block`, `catalogue/models`) always enforce strict decoding. |
| `server.file_storage_dir` | `GATEWAY_FILE_STORAGE_DIR` (legacy: `GOROUTE_FILES_DIR`) | `os.TempDir()/goroute-files` | Directory for `/v1/files` and `/v1/batches` payloads (`0700` dir / `0600` file permissions). Mount a shared RWX volume across replicas in HA deployments. |
| `server.max_file_storage_bytes_per_org` | `GATEWAY_MAX_FILE_STORAGE_BYTES_PER_ORG` | `5368709120` | Per-organization file storage quota in bytes (`5 GiB` default; `0` = unlimited). |
| `server.max_concurrent_file_uploads` | `GATEWAY_MAX_CONCURRENT_FILE_UPLOADS` | `8` | Maximum concurrent `/v1/files` uploads (`0` = unlimited). |
| `server.max_response_stream_bytes` | `GATEWAY_MAX_RESPONSE_STREAM_BYTES` | `4194304` | Cumulative text + tool-argument accumulation cap for a `/v1/responses` stream (`4 MiB` default). On breach the upstream stream is canceled and a terminal `response_size_limit_exceeded` error is emitted. |
| `server.max_response_tool_items` | `GATEWAY_MAX_RESPONSE_TOOL_ITEMS` | `64` | Maximum distinct tool-call items accumulated on a `/v1/responses` stream. |
| `realtime.max_session_duration` | `GATEWAY_REALTIME_MAX_SESSION_DURATION` | `30m` | Hard upper bound on a realtime WebSocket session lifetime. |
| `realtime.idle_timeout` | `GATEWAY_REALTIME_IDLE_TIMEOUT` | `5m` | Reaps half-open realtime peers that send no inbound frame within this window. |
| `realtime.write_timeout` | `GATEWAY_REALTIME_WRITE_TIMEOUT` | `10s` | Per-frame write deadline; a failed frame tears down the session and cancels in-flight billing. |
| `realtime.ping_interval` | `GATEWAY_REALTIME_PING_INTERVAL` | `30s` | Keepalive ping cadence for realtime sessions. |
| `server.read_timeout` | — | `30s` | Maximum duration for reading the entire request. |
| `server.write_timeout` | — | `300s` | Maximum duration before timing out writes of the response (sized for reasoning streams). |
| `server.idle_timeout` | — | `120s` | Maximum amount of time to wait for the next request when keep-alives are enabled. |
| `server.shutdown_timeout` | — | `15s` | Graceful shutdown timeout before closing active connections. |
| `server.drain_delay` | `GATEWAY_SERVER_DRAIN_DELAY` | `0s` | Pre-shutdown readiness drain window (`0s`–`60s`): on `SIGINT`/`SIGTERM`, `/readyz` immediately returns `503 server_draining` while continuing to serve in-flight traffic for `drain_delay` so load balancers stop routing before listeners close. |
| `providers.request_timeout` | — | `2m` | Total deadline for non-streaming upstream provider requests. |
| `providers.response_header_timeout` | — | `2m` | Maximum wait for upstream response headers, including model prefill/TTFT. |
| `providers.stream_first_token_timeout` | `GATEWAY_PROVIDERS_STREAM_FIRST_TOKEN_TIMEOUT` | `2m` | Maximum wait for the first upstream streaming chunk/token. |
| `providers.stream_idle_timeout` | `GATEWAY_PROVIDERS_STREAM_IDLE_TIMEOUT` | `2m` | Maximum gap between upstream response-body chunks, including streams. |
| `providers.stream_total_timeout` | `GATEWAY_PROVIDERS_STREAM_TOTAL_TIMEOUT` | `0s` | Optional hard wall-clock cap for an entire upstream stream (`0s` = unlimited). |
| `providers.require_stream_done` | `GATEWAY_PROVIDERS_REQUIRE_STREAM_DONE` | `false` | Requires explicit `[DONE]` termination on legacy completion streams. |
| `providers.max_idle_conns` | — | `256` | Maximum retained idle provider connections across all hosts. Tune using dial and connection-reuse metrics. |
| `providers.max_idle_conns_per_host` | — | `64` | Maximum retained idle connections per host. Tune using protocol, dial, and connection-reuse metrics. |
| `providers.max_conns_per_host` | — | `256` | Hard cap on active upstream connections per host (including queued/dialing), bounding connection amplification. |
| `logging.level` | `GATEWAY_LOG_LEVEL` | `"info"` | Log verbosity: `"debug"`, `"info"`, `"warn"`, `"error"`. |
| `logging.format` | `GATEWAY_LOG_FORMAT` | `"text"` | Log encoding: `"json"` (cloud structured) or `"text"` (human readable). Auto-switches to `"json"` if `ENV=production`. |
| `logging.add_source` | `GATEWAY_LOG_ADD_SOURCE` | `false` | When true, annotates log records with caller `file:line`. |
| `storage.mode` | `GATEWAY_STORAGE_MODE` | `"memory"` | Storage backend: `"memory"` (zero external dependencies) or `"postgres"`. |
| `storage.allow_unsafe_memory_in_production` | `GATEWAY_STORAGE_ALLOW_UNSAFE_MEMORY_IN_PRODUCTION` | `false` | Explicitly permits ephemeral memory storage outside development and test. |
| `storage.allow_insecure_postgres_tls` | `GATEWAY_STORAGE_ALLOW_INSECURE_POSTGRES_TLS` | `false` | Temporarily permits a PostgreSQL connection without verified TLS outside development and test. |
| `storage.postgres_dsn` | `GATEWAY_POSTGRES_DSN` (alias `GATEWAY_STORAGE_POSTGRES_DSN`) | `""` | PostgreSQL connection string (no hardcoded default; must be supplied explicitly when `storage.mode: postgres`). Use `sslmode=verify-full` or `verify-ca` outside development and test. A DSN supplied in the environment selects PostgreSQL unless a storage mode is explicitly set. |
| `storage.rds_iam.enabled` | — | `false` | Enables dynamic AWS RDS IAM token generation for new PostgreSQL connections and migrations (`sslmode=verify-full`). |
| `storage.rds_iam.region` / `role_arn` / `web_identity_token_file` | — | `""` | Explicit RDS IAM region and credentials/IRSA fields. |
| `storage.redis_addr` | `GATEWAY_REDIS_ADDR` (alias `GATEWAY_STORAGE_REDIS_ADDR`) | `"localhost:6379"` | Standalone Redis host:port for L2 auth caching, Lua rate limiting, and response caching. |
| `storage.redis_addrs` | `GATEWAY_REDIS_ADDRS` (alias `GATEWAY_STORAGE_REDIS_ADDRS`) | `[]` | Comma-separated Redis Cluster or Sentinel seed nodes (takes precedence over `redis_addr`). |
| `storage.redis_master_name` | `GATEWAY_REDIS_MASTER_NAME` (alias `GATEWAY_STORAGE_REDIS_MASTER_NAME`) | `""` | Redis Sentinel master name when using Sentinel topology. |
| `storage.redis_pass` | `GATEWAY_REDIS_PASS` (alias `GATEWAY_STORAGE_REDIS_PASS`) | `""` | Optional Redis authentication password. |
| `storage.redis_db` | — | `0` | Redis logical database index. |
| `storage.redis_tls.enabled` | `GATEWAY_STORAGE_REDIS_TLS_ENABLED` | `false` | Enables verified TLS 1.2+ for bare `host:port` Redis addresses (or adds custom CA/mTLS to `rediss://`). |
| `storage.redis_tls.ca_file` / `cert_file` / `key_file` / `server_name` | `GATEWAY_STORAGE_REDIS_TLS_*` | `""` | Optional PEM CA bundle, client certificate/key for mTLS, and TLS ServerName override. |
| `storage.allow_insecure_redis_tls` | `GATEWAY_STORAGE_ALLOW_INSECURE_REDIS_TLS` | `false` | Temporary audited opt-out permitting plaintext Redis outside development/test. |
| `storage.auto_migrate` | `GATEWAY_STORAGE_AUTO_MIGRATE` | `true` in dev/test, `false` elsewhere | Runs schema migrations on gateway startup. Production should run `gateway migrate` (add `--dry-run` to verify checksums) instead. |
| `auth.master_admin_key` | `GATEWAY_MASTER_ADMIN_KEY` | `""` | Control plane bearer token (required explicitly; retired default keys rejected in all environments; `>= 32` high-entropy chars in non-dev). |
| `auth.master_encryption_key` | `GATEWAY_MASTER_ENCRYPTION_KEY` | `""` | 32-byte (64-char hex) AES-256-GCM Master Key Encryption Key (required explicitly; retired default keys rejected in all environments). |
| `auth.previous_master_encryption_keys` | `GATEWAY_PREVIOUS_MASTER_ENCRYPTION_KEYS` | `[]` | Ordered list (or comma-separated env list) of prior 32-byte KEKs accepted read-only during rolling restarts after KEK rotation. |
| `auth.allow_master_key_data_plane` | `GATEWAY_ALLOW_MASTER_KEY_DATA_PLANE` | `false` | Opt-in flag allowing Master Admin Key on `/v1/*` data plane endpoints (disabled by default). |
| `auth.allow_ambient_cloud_iam` | — | `false` | Opt-in flag allowing ambient `storage.rds_iam` credential resolution. |
| `auth.enable_data_plane_jwt` | `GATEWAY_ENABLE_DATA_PLANE_JWT` | `false` | Enables OIDC/JWT bearer token verification on `/v1/*` data plane routes. |
| `auth.custom_api_key_header` | `GATEWAY_CUSTOM_API_KEY_HEADER` | `""` | Custom header override for virtual key extraction (conflicts across sources are rejected). |
| `auth.require_client_app_header` | `GATEWAY_AUTH_REQUIRE_CLIENT_APP_HEADER` | `false` | Require `X-Gateway-Client-App` (or `X-Client-App`) on all non-master Data Plane requests (`403 client_app_required` if omitted). Explicit non-wildcard `allowed_client_apps` always require the header even when `false`. |
| `auth.allow_viewer_control_plane_read` | `GATEWAY_AUTH_ALLOW_VIEWER_CONTROL_PLANE_READ` | `false` | Legacy opt-in mapping `role: "viewer"` to Control Plane `org_viewer` read-only access. Keep `false` (default) so only `org_viewer` has Control Plane read access. |
| `auth.jwt_issuer` | `GATEWAY_JWT_ISSUER` | `""` | Default expected JWT `iss` claim for single-issuer verification. |
| `auth.jwt_audience` | `GATEWAY_JWT_AUDIENCE` | `""` | Default expected JWT `aud` claim. |
| `auth.oidc_jwks_url` | `GATEWAY_OIDC_JWKS_URL` | `""` | Single-issuer OIDC JWKS URL (`auth.oidc_issuers[]` preferred for multi-issuer). |
| `auth.oidc_issuers[]` | — | `[]` | Multi-issuer asymmetric OIDC verifier list (`issuer`, `audience`, `jwks_url`, `discovery_url`, `algorithms`, `claim_mapping`, `allowed_email_domains`). |
| `auth.sso_providers[]` | — | `[]` | Browser & CLI OIDC SSO identity providers (`id`, `type: "oidc"`, `client_id`, `client_secret`, `issuer`, `discovery_url`, `redirect_url`, `claim_mapping`, `group_role_mappings`, `group_team_mappings`, `role_mapping_strategy`, `sync_roles_on_login`). |
| `auth.introspection.*` | — | `{}` | RFC 7662 token introspection / OIDC UserInfo verification settings (`issuer`, `discovery_url`, `token_info_endpoint`, `mode`, `cache_ttl`). |
| `auth.external_authorizer.*` | — | `{}` | Optional post-auth external policy authorizer (`enabled`, `mode`: `webhook` \| `opa`, `url`, `timeout`, `fail_mode`: `closed` \| `open`, `cache_ttl`, `auth_header`, `hmac_secret`). |
| `auth.key_rotation_delivery_url` / `key_rotation_delivery_token` | `GATEWAY_KEY_ROTATION_DELIVERY_URL` / `_TOKEN` | `""` | HTTPS webhook destination and bearer secret required to promote scheduled replacement keys. |
| `auth.key_rotation_sink.*` | `GATEWAY_KEY_ROTATION_SINK_*` | `""` | Declarative secret-manager sink (`driver`: `webhook` or `vault_kv2`; `address`, `mount`, `path_prefix`, `namespace`, `token`). |
| `auth.key_rotation_poll_interval` | `GATEWAY_KEY_ROTATION_POLL_INTERVAL` | `1m` | Background worker interval checking due virtual key rotations and expired grace-hash cleanup. |
| `auth.key_rotation_grace_period` | `GATEWAY_KEY_ROTATION_GRACE_PERIOD` | `24h` | Default grace window during which a rotated key remains valid with deprecation headers. |
| `auth.key_expiry_alert_poll_interval` | — | `1h` | Background poll interval for organization `key_expiry_alert_days` webhook notifications. |
| `auth.session_secret` | `GATEWAY_SESSION_SECRET` | `""` | Signing secret for Control Plane operator cookie sessions (`goroute_session`). |
| `auth.session_ttl` | `GATEWAY_SESSION_TTL` | `0s` (`24h` runtime default) | Lifetime of revocable operator UI sessions in `operator_sessions`. |
| `auth.default_org_id` | — | `"org_default"` | Initial default organization ID seeded at startup. |
| `auth.default_virtual_key` | `GATEWAY_DEFAULT_KEY` | `""` | Optional pre-seeded client virtual key for immediate local testing. |
| `auth.l1_cache_ttl` | — | `15s` | In-memory L1 cache TTL for virtual key identity and permissions. |
| `auth.l2_cache_ttl` | — | `5m` | Redis L2 cache TTL for virtual key identity and permissions. |
| `security.network.outbound_ssrf.allow_loopback_http` | `GATEWAY_ALLOW_LOOPBACK_HTTP` | `false` | Permits plain `http://` strictly to loopback addresses (`127.0.0.1`, `::1`, `localhost`) for local OIDC IdPs like Keycloak dev while blocking private networks. When `allow_loopback_http`, `allow_insecure_http`, `allow_private_networks`, or `allowed_private_cidrs` is enabled, custom credential `base_url` overrides require `platform_admin`. |
| `security.network.outbound_ssrf.allowed_loopback_targets` | — | `[]` | Exact loopback origin allowlist (`scheme://loopback-host:port`, e.g. `["http://127.0.0.1:11434"]`) enforced at both URL validation and dial IP+port pinning. Used by embedded SDK mode to scope localhost model entries and demo mocks without exposing unrelated loopback ports or RFC 1918 networks; rejected in non-development environments. |
| `router.default_fast_alias` | — | `"fast"` | Default model group aliased to low-latency models. |
| `router.default_reasoning_alias` | — | `"reasoning"` | Default model group aliased to high-reasoning frontier models. |
| `router.default_coding_alias` | — | `"coding"` | Default model group aliased to code generation models. |
| `router.complexity_threshold` | — | `0.40` | Heuristic prompt complexity score `[0, 1]` above which `"auto"` routes to `"reasoning"`. |
| `router.long_context_tokens` | — | `32000` | Token threshold for routing to long-context-specialized models. |
| `router.default_max_retries` | — | `2` | Intra-group retry attempts before failing over to next fallback group. |
| `router.base_retry_delay` | `GATEWAY_ROUTER_BASE_RETRY_DELAY` | `50ms` | Base backoff delay for full-jitter exponential retries. |
| `router.max_retry_delay` | `GATEWAY_ROUTER_MAX_RETRY_DELAY` | `2s` | Upper bound for exponential backoff retry delays. |
| `router.default_cooldown` | `GATEWAY_ROUTER_DEFAULT_COOLDOWN` | `60s` | Duration a tripped deployment stays in `OPEN` circuit-breaker cooldown. |
| `router.failure_window` | — | `30s` | Sliding window for counting consecutive upstream errors. |
| `router.failure_threshold` | — | `3` | Consecutive errors required to trip circuit breaker into `OPEN` state. |
| `router.default_fallbacks` | — | `[]` | Global fallback targets (`{target, overrides}`) evaluated if group-level chains are exhausted. |
| `router.max_fallback_depth` | `GATEWAY_ROUTER_MAX_FALLBACK_DEPTH` | `16` | Maximum inter-group fallback hops allowed per request. |
| `router.retry_policy.*` | — | `{}` | Per-class retry budgets (`rate_limit_retries`, `timeout_retries`, `server_error_retries`, `auth_error_retries`, `not_found_retries`, `bad_request_retries`, `default_retries`). |
| `router.cooldown_policy.*` | — | `{}` | Adaptive cooldown bounds (`allowed_fails`, `failure_rate_threshold`, `min_requests_per_minute`, `max_cooldown_seconds`). |
| `router.enable_mid_stream_continuation` | `GATEWAY_ROUTER_ENABLE_MID_STREAM_CONTINUATION` | `false` | Enables seamless SSE assistant-prefill recovery on plain-text mid-stream drops. |
| `router.max_stream_continuations` | `GATEWAY_ROUTER_MAX_STREAM_CONTINUATIONS` | `1` | Maximum mid-stream continuation retries permitted per request. |
| `router.health_staleness_threshold` | `GATEWAY_ROUTER_HEALTH_STALENESS_THRESHOLD` | `0s` | Rejects deployments whose last health heartbeat exceeds this age (`0` disables staleness filter). |
| `router.routing_snapshot_ttl` | `GATEWAY_ROUTER_ROUTING_SNAPSHOT_TTL` | `10s` | Maximum age of the revisioned, pre-hydrated routing snapshot. Admin/provisioning mutations and cross-replica invalidation events evict it immediately; `0s` disables snapshot caching so every hop reads PostgreSQL directly. |
| `router.strict_capacity_filtering` | `GATEWAY_ROUTER_STRICT_CAPACITY_FILTERING` | `false` | Enforces strict per-deployment RPM/TPM filtering before load balancer selection. |
| `router.provider_budgets` | — | `{}` | Map of `provider -> max_budget_micros` spending ceiling across deployments. |
| `router.session_affinity_ttl` | `GATEWAY_ROUTER_SESSION_AFFINITY_TTL` | `30m` | TTL for `AffinityStore` session and response deployment pins. |
| `router.session_affinity_repin_on_failover` | `GATEWAY_ROUTER_SESSION_AFFINITY_REPIN_ON_FAILOVER` | `true` | Automatically updates sticky deployment pin when failover succeeds on an alternate node. |
| `router.prompt_cache_affinity` | `GATEWAY_ROUTER_PROMPT_CACHE_AFFINITY` | `false` | Pins requests sharing prefix hashes (`pcache`) to improve upstream prompt cache hit rates. |
| `router.pre_router_mode` | `GATEWAY_ROUTER_PRE_ROUTER_MODE` | `""` | Default Stage 0 pre-router mode (`"heuristic"`, `"semantic"`, `"quality"`, `"adaptive"`). |
| `router.semantic_router.enabled` | — | `false` | Enables embedding cosine-similarity pre-routing (`router/semantic`). |
| `router.semantic_router.embedding_model` | — | `""` | Model alias or ID used to compute semantic centroids and prompt embeddings. |
| `router.semantic_router.similarity_threshold` | — | `0` | Minimum cosine similarity required to match a semantic route. |
| `router.semantic_router.timeout` | — | `0s` | Maximum timeout for semantic embedding calls before falling back. |
| `router.semantic_router.routes[]` | — | `[]` | Intent routes (`name`, `target_model`, `utterances[]`, `description`). |
| `router.bandit.enabled` | — | `false` | Enables Thompson-sampling contextual bandit routing (`router/adaptive`). |
| `router.bandit.default_alpha` / `default_beta` | — | `0` | Prior Beta distribution parameters for new bandit arms. |
| `router.bandit.exploration_rate` | — | `0` | Exploration factor controlling random arm sampling. |
| `router.bandit.decay_half_life` | — | `0s` | Exponential decay window applied to historical bandit observations. |
| `router.bandit.latency_weight` / `cost_weight` | — | `0` | Multi-objective weights penalizing latency and token spend in bandit rewards. |
| `router.bandit.sync_interval` | — | `0s` | Background Redis synchronization interval for cluster bandit state. |
| `router.bandit.candidate_models[]` | — | `[]` | Candidate model aliases eligible for adaptive bandit selection. |
| `router.hedge_delay_ms` | `GATEWAY_ROUTER_HEDGE_DELAY_MS` | `0` | Default stagger delay in milliseconds before firing secondary hedged requests (`fastest-response`). |
| `router.max_hedge_concurrency` | `GATEWAY_ROUTER_MAX_HEDGE_CONCURRENCY` | `2` | Maximum parallel hedged attempts per request. |
| `router.max_model_aliases` | `GATEWAY_ROUTER_MAX_MODEL_ALIASES` | `8` | Maximum distinct aliases accepted in a comma-separated `model` list before any database resolution or credential decryption. Aliases are trimmed and case-insensitively deduplicated first. |
| `router.allow_client_hedge_override` | `GATEWAY_ROUTER_ALLOW_CLIENT_HEDGE_OVERRIDE` | `false` | Opt-in gate before honoring caller `X-Gateway-Hedge-After-Ms` or `goroute_extensions.hedge_after_ms`. |
| `router.min_hedge_delay_ms` | `GATEWAY_ROUTER_MIN_HEDGE_DELAY_MS` | `250` | Minimum hedge stagger applied to caller-supplied delays, preventing `1ms` amplification. |
| `router.timeout_retries` | — | `null` | Explicit timeout retry budget. `0` disables timeout retries instead of inheriting `default_retries`; `null` inherits. Ambiguous timeouts are never retried for non-idempotent chat inference. |
| `router.scheduler.enabled` | — | `false` | Enables bounded `PriorityScheduler` request queueing. |
| `router.scheduler.max_queue_depth` | — | `0` | Maximum queued requests before rejecting overflow with `503`. |
| `router.scheduler.max_wait_time` | — | `0s` | Maximum queue wait timeout before failing a queued request. |
| `router.scheduler.default_priority` | — | `0` | Default scheduling priority assigned when callers omit `X-Gateway-Priority`. |
| `router.scheduler.max_parallel_wait_ms` | — | `0` | Bounded wait in milliseconds when all candidates hit `max_parallel_requests` before failing or failing over. |
| `router.priority_capacity.*` | — | `enabled: false` (`saturation_threshold: 0.80`, `active_caller_ttl: 60s`, `window_duration: 60s`, `default_weight: 1.0`, `default_borrow_multiple: 2.0`) | Dynamic PTU priority-capacity borrowing (`enabled`, `saturation_threshold`, `active_caller_ttl`, `window_duration`, `default_weight`, `default_borrow_multiple`). |
| `router.latency_tolerance_pct` | — | `0.10` | Normalized tolerance fraction above the fastest deployment's EWMA latency included in `latency-based` selection. |
| `router.max_honored_retry_after` | — | `60s` | Maximum upstream `Retry-After` duration honored before failing over or bounding sleep. |
| `router.disable_cooldowns` | — | `false` | Disables circuit-breaker cooldown tripping globally across groups (per-group `disable_cooldowns` overrides to `true`). |
| `router.fallback_on_saturation` | — | `false` | Enables fallback chain traversal (`saturation_fallbacks` or general fallbacks) on capacity/concurrency/priority saturation. |
| `router.drop_unsupported_params` | — | `false` | Strips unsupported parameters (`tools`, `response_format`, `reasoning_effort`, O-series `temperature`/`top_p`, OpenAI-only extra params) and clamps `max_tokens` rather than rejecting requests. |
| `router.fallback_on_unsupported_params` | — | `false` | Treats upstream unsupported-parameter responses as failover-eligible without tripping deployment cooldowns. |
| `router.allow_strategy_override` | — | `false` | Allows callers to override `routing_strategy` per request via `X-Gateway-Routing-Strategy` or `goroute_extensions.routing_strategy`. |
| `router.debug_routing_headers` | — | `false` | Emits redacted `X-Gateway-Fallback-Errors` diagnostic header when requests also send `X-Gateway-Debug-Routing: true`. |
| `rate_limit.enabled` | — | `true` | Enables distributed sliding-window rate limiting via Redis Lua. |
| `rate_limit.fallback_to_local_on_outage` | `GATEWAY_RATE_LIMIT_FALLBACK_TO_LOCAL_ON_OUTAGE` (alias: `GATEWAY_RATELIMIT_FALLBACK_TO_LOCAL_ON_OUTAGE`; SDK: `gateway.WithLocalQuotaFallback(true)`) | `false` | Opt-in in-memory fallback when Redis is unreachable (`false` fails closed with `503`). |
| `rate_limit.quota_recovery_mode` | `GATEWAY_RATE_LIMIT_QUOTA_RECOVERY_MODE` | `"multi_stage"` | Durable quota admission compensation recovery mode (`0052_quota_reservation_recovery`). |
| `rate_limit.window_seconds` | — | `60` | Fixed window duration in seconds for RPM/TPM calculation. |
| `rate_limit.concurrency_ttl_sec` | — | `300` | Lease duration in seconds for concurrent in-flight request locks and distributed `max_parallel_requests` deployment slot leases (`SetDeploymentSlotTTL`). |
| `rate_limit.default_estimated_tpm` | — | `128` | Pre-flight token heuristic estimate when prompt tokens are unmeasured. |
| `rate_limit.redis_timeout` | — | `50ms` | Maximum timeout for Redis Lua rate-limit checks before failing closed. |
| `rate_limit.global_rpm_limit` / `global_tpm_limit` / `global_max_concurrent` | — | `0` | Gateway-wide global rate/concurrency caps (`0` = unlimited). |
| `rate_limit.default_agent_session_max_iterations` / `max_budget_micros` / `ttl_sec` | — | `0` | Default per-agent-session loop, budget, and TTL ceilings (`0` = unlimited). |
| `finops.channel_buffer_size` | — | `16384` | Capacity of asynchronous spend event channel. |
| `finops.batch_size` | — | `250` | Maximum spend events aggregated per database flush. |
| `finops.flush_interval` | `GATEWAY_FINOPS_FLUSH_INTERVAL` | `500ms` | Maximum duration between asynchronous spend ledger flushes. |
| `finops.worker_count` | — | `2` (`4` in `config.example.yaml`) | Number of concurrent background spend processor goroutines. |
| `finops.soft_budget_webhook_url` | `GATEWAY_FINOPS_SOFT_BUDGET_WEBHOOK_URL` | `""` | Webhook URL notified when soft budget thresholds are crossed. |
| `finops.soft_budget_cooldown_sec` | `GATEWAY_FINOPS_SOFT_BUDGET_COOLDOWN_SEC` | `3600` | Cooldown window in seconds between duplicate soft-budget alerts. |
| `finops.budget_exceeded_throttle_pct` | `GATEWAY_FINOPS_BUDGET_EXCEEDED_THROTTLE_PCT` | `0.10` | Throttle probability fraction when soft budget throttling applies. |
| `finops.attested_zero_cost_admission` | `GATEWAY_FINOPS_ATTESTED_ZERO_COST_ADMISSION` | `"allow"` | Controls whether attested `$0` models (all cost rates `0` with non-empty `pricing_provenance_source`) bypass exhausted monetary budgets (`"allow"`) while preserving RPM/TPM/concurrency limits, or are rejected alongside paid models (`"deny"`). |
| `finops.spend_log_retention_days` | `GATEWAY_FINOPS_SPEND_LOG_RETENTION_DAYS` | `90` | Retention window for `spend_logs` pruning (`0` disables pruning for indefinite retention). |
| `finops.max_summary_window_days` | `GATEWAY_FINOPS_MAX_SUMMARY_WINDOW_DAYS` | `90` | Maximum all-time window accepted by `GET /admin/v1/spend/summary` (`start`/`end` ranges are clamped). |
| `audit.retention_days` | `GATEWAY_AUDIT_RETENTION_DAYS` | `365` | Retention window for `audit_logs` pruning (`0` disables pruning for compliance retention). |
| `batch.durable_workers` | `GATEWAY_BATCH_DURABLE_WORKERS` | `true` | Enables leased multi-replica batch workers (`FOR UPDATE SKIP LOCKED` claims, lease renewal, and crash recovery). |
| `batch.worker_count` | `GATEWAY_BATCH_WORKER_COUNT` | `4` | Per-replica batch worker pool size (clamped to `64`). |
| `batch.max_concurrent_per_org` | `GATEWAY_BATCH_MAX_CONCURRENT_PER_ORG` | `2` | Maximum concurrently running batches per organization. |
| `batch.lease_duration` | `GATEWAY_BATCH_LEASE_DURATION` | `60s` | Batch lease duration; workers renew every third of this interval. |
| `batch.max_output_bytes` | `GATEWAY_BATCH_MAX_OUTPUT_BYTES` | `134217728` (128 MiB) | Maximum streamed per-attempt batch output size. |
| `batch.allow_local_storage_multi_replica` | `GATEWAY_BATCH_ALLOW_LOCAL_STORAGE_MULTI_REPLICA` | `false` | Emergency single-replica override that permits local ephemeral batch storage in HA; use shared RWX storage instead. |
| `discovery.enabled` | — | `true` | Enables background upstream model catalogue discovery. |
| `discovery.sync_interval` | — | `6h` | Polling interval for model catalogue synchronization worker. |
| `discovery.auto_approve` | — | `false` | When true, auto-enables newly discovered upstream models. |
| `cache.enabled` | `GATEWAY_CACHE_ENABLED` | `true` | Enables response caching. |
| `cache.type` | `GATEWAY_CACHE_TYPE` | `"local"` | Single-backend cache type: `"local"`, `"redis"`, or `"redis-semantic"` (exact-match and semantic scopes both partition by `OrgID` + `TeamID` + effective allowed-model scope, including custom `WithPreRouterAlias` aliases). |
| `cache.default_ttl` | `GATEWAY_CACHE_DEFAULT_TTL` | `1h` | Default TTL for cached responses. |
| `cache.namespace` | `GATEWAY_CACHE_NAMESPACE` | `"gw:cache"` | Redis key prefix for KV (`:kv:`) and semantic (`:sem:`) entries. |
| `cache.max_entries` | `GATEWAY_CACHE_MAX_ENTRIES` | `4096` | Maximum process-local LRU entries for `local` mode (`max_l1_entries` kept as silent deprecated YAML alias). |
| `cache.max_item_bytes` | `GATEWAY_CACHE_MAX_ITEM_BYTES` | `1048576` | Maximum serialized entry size in bytes (1 MiB default). |
| `cache.excluded_call_types` | `GATEWAY_CACHE_EXCLUDED_CALL_TYPES` | `["embedding"]` | Call types excluded from caching (`chat`, `completion`, `embedding`). Set `[]` to opt into embeddings caching. |
| `cache.redis_addr` / `redis_addrs` / `redis_pass` / `redis_db` / `redis_tls` / `redis_tls_{ca,cert,key}_file` / `redis_tls_server_name` / `allow_insecure_redis_tls` | `GATEWAY_CACHE_REDIS_*`, `GATEWAY_CACHE_REDIS_TLS_*`, `GATEWAY_CACHE_ALLOW_INSECURE_REDIS_TLS` | `""` / `false` (inherits `storage.redis_*`) | Optional dedicated Redis connection (`rediss://` or `redis_tls: true` required outside development/test with optional custom CA/mTLS unless `allow_insecure_redis_tls: true` is set temporarily) for response caching so cache eviction never impacts rate-limit/budget keys. |
| `cache.semantic.embedding_model` | `GATEWAY_CACHE_SEMANTIC_EMBEDDING_MODEL` | `""` | Required when `cache.type=redis-semantic`; configured model alias used to embed prompts. |
| `cache.semantic.similarity_threshold` | `GATEWAY_CACHE_SEMANTIC_SIMILARITY_THRESHOLD` | `0.90` | Minimum cosine similarity `(0, 1]` floor required for a semantic cache hit (`X-Gateway-Cache-Similarity` may only tighten `>=` this floor, never lower it; semantic scope partitions by `OrgID` + `TeamID` + effective allowed-model scope, including custom `WithPreRouterAlias` aliases). |
| `cache.semantic.index_name` | `GATEWAY_CACHE_SEMANTIC_INDEX_NAME` | `"gw_semantic_cache_idx"` | RediSearch index name created lazily on Redis 8+. |
| `cache.semantic.vector_algorithm` | `GATEWAY_CACHE_SEMANTIC_VECTOR_ALGORITHM` | `"HNSW"` | RediSearch vector index algorithm (`"HNSW"` or `"FLAT"`). |
| `cache.semantic.embedding_timeout` | `GATEWAY_CACHE_SEMANTIC_EMBEDDING_TIMEOUT` | `2s` | Timeout for semantic embedding/search before failing open as a cache miss. |
| `cache.semantic.max_messages` | `GATEWAY_CACHE_SEMANTIC_MAX_MESSAGES` | `4` | Maximum non-system message count eligible for semantic lookup/storage (`-1` = unlimited; `0` defaults to `4`). |
| `cache.semantic.max_input_chars` | `GATEWAY_CACHE_SEMANTIC_MAX_INPUT_CHARS` | `8000` | Maximum extracted prompt characters eligible for semantic embedding. |
| `guardrails.definitions[]` | — | `[]` | Declarative external guardrail definitions (`generic_http`, `openai_moderation`) seeded on startup (encrypts `secrets` via Vault). |
| `mcp.enabled` | `GATEWAY_MCP_ENABLED` | `true` | Enables Model Context Protocol (MCP) data plane & control plane. |
| `orchestrator.max_spend_micros` | `GATEWAY_ORCHESTRATOR_MAX_SPEND_MICROS` | `0` | Per-loop spend cap for server-side agentic MCP tool loops in integer micro-dollars (`0` = unlimited). When positive, every LLM turn and MCP tool call is accounted; the loop aborts before dispatching a call that would exceed the cap and fails closed (`orchestrator_pricing_unavailable`) if the winning model has no usable pricing. |
| `mcp.tool_execution_default` | `GATEWAY_MCP_TOOL_EXECUTION_DEFAULT` | `"server"` | Default chat-completion MCP tool execution mode (`"server"` auto-executes via `ToolLoopOrchestrator`; `"client"` returns raw `tool_calls` untouched unless overridden per request by `X-Gateway-Tool-Execution` or `goroute_extensions.tool_execution`). |
| `mcp.default_protocol_version` | — | `"2026-07-28"` | Default active Gateway MCP specification (`2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`, or `2026-07-28`; overridable at runtime via `PUT /admin/v1/mcp/spec` / Web UI). |
| `mcp.strict_schema_validation` | — | `false` | Validates incoming `/mcp` JSON-RPC payloads against the active release's embedded `schema.yaml` via `jsonschema/v6`. |
| `mcp.allow_stdio_servers` | `GATEWAY_MCP_ALLOW_STDIO` | `false` | Enables local stdio subprocess MCP transport (requires explicit opt-in). |
| `mcp.enable_session_compat_2025` | — | `true` | Enables `StatefulStreamableTransport` session translation for `2025-03-26`, `2025-06-18`, and `2025-11-25` MCP servers. |
| `mcp.session_ttl_2025` | — | `15m` | Session expiration TTL for legacy 2025 MCP connections. |
| `mcp.cache_key_secret` | — | Derived via HKDF-SHA256 | HMAC-SHA256 secret for delimiter-collision-proof MCP cache keys (derived via HKDF-SHA256 from `auth.master_encryption_key` with info `goroute/mcp-cache-hmac/v1` when unset). |
| `mcp.max_payload_bytes` | — | `10485760` | Maximum allowed payload size for MCP requests (10 MB). |
| `mcp.default_timeout` | — | `30s` | Default round-trip timeout for upstream MCP tool calls (also applied to the stdio transport policy). |
| `mcp.subscriptions_listen_active` | — | `true` | Enables multiplexed SSE subscriptions endpoint (`/mcp/subscriptions/listen`). |
| `a2a.enabled` | `GATEWAY_A2A_ENABLED` | `true` | Enables Agent-to-Agent (A2A v1.0) protocol service. |
| `a2a.enable_jsonrpc` | — | `true` | Enables JSON-RPC 2.0 transport for A2A message exchange. |
| `a2a.enable_http_json` | — | `true` | Enables REST/HTTP+JSON transport for A2A message exchange. |
| `a2a.enable_subscribe_post_compat` | — | `false` | Allows legacy `POST /tasks/{id}:subscribe` in addition to canonical `GET`. |
| `a2a.allow_legacy_card_discovery` | — | `false` | Opt-in mount of the pre-v1 `/.well-known/agent.json` discovery alias (canonical `/.well-known/agent-card.json` is always served when A2A is enabled). |
| `a2a.max_task_lifespan` | — | `24h` | Maximum age of an existing A2A task before further messages are rejected. |
| `a2a.stream_buffer_capacity` | — | `256` | Per-task SSE event streaming buffer capacity. |
| `a2a.stream_publish_interval` | — | `50ms` | Interval for background task stream publication daemon. |
| `a2a.stream_idle_timeout` | `GATEWAY_A2A_STREAM_IDLE_TIMEOUT` | `120s` | Maximum silence between upstream A2A SSE frames before aborting the stream. |
| `a2a.stream_max_duration` | `GATEWAY_A2A_STREAM_MAX_DURATION` | `15m` | Hard wall-clock duration cap for a single upstream A2A streaming session. |
| `a2a.stream_outbound_guardrails` | `GATEWAY_A2A_STREAM_OUTBOUND_GUARDRAILS` | `"incremental"` | Outbound guardrail evaluation strategy for A2A upstream SSE frames (`"incremental"` per-frame sanitization or `"buffered"` end-of-stream check). |
| `a2a.max_push_retries` | — | `5` | Maximum retry attempts for transactional outbox webhooks before DLQ. |
| `a2a.signing_key_id` | `GATEWAY_A2A_SIGNING_KEY_ID` | `"gw-a2a-signer-v1"` | Key ID for RFC 8785 JCS / JWS Agent Card signing. |
| `a2a.allowed_signing_algs` | — | `["ES256", "RS256", "EdDSA"]` | Allowed cryptographic signature algorithms for inbound Agent Cards. |
| `a2a.trusted_card_jwks` | — | `{}` | Upstream agent slug -> JWKS URL mapping for card verification. |
| `security.vault.allow_legacy_aad_fallback` | `GATEWAY_SECURITY_VAULT_ALLOW_LEGACY_AAD_FALLBACK` | `false` | Strict AAD-bound Vault decryption by default (`false`); enable temporarily only during KEK rotation from pre-AAD databases. |
| `security.network.outbound_ssrf.egress_proxy_url` | — | `""` | Corporate HTTP/HTTPS egress proxy URL for enterprise outbound firewalls. |
| `security.network.outbound_ssrf.allow_private_networks` | `GATEWAY_SECURITY_SSRF_ALLOW_PRIVATE` | `false` | Enables private/internal IP egress (must remain false in production). |
| `security.network.outbound_ssrf.allowed_private_cidrs` | `GATEWAY_SECURITY_SSRF_ALLOWED_PRIVATE_CIDRS` | `[]` | Explicit private VPC CIDR allowlist (e.g. `["10.20.0.0/16"]`); in production, prefix length must be `>= /8` (IPv4) / `>= /7` (IPv6) and must not overlap loopback, link-local, multicast, or cloud IMDS ranges. |
| `security.network.outbound_ssrf.nat64_prefixes` | `GATEWAY_SECURITY_SSRF_NAT64_PREFIXES` | `[]` | Custom IPv6 NAT64 prefixes inspected for embedded IPv4 SSRF/metadata extraction (standard RFC 6052/8215, 6to4, Teredo, IPv4-compatible/translated, and RFC 6666 prefixes are blocked by default). |
| `security.network.outbound_ssrf.allow_insecure_http` | `GATEWAY_SECURITY_SSRF_ALLOW_INSECURE_HTTP` | `false` | Allows plaintext HTTP upstream requests. |
| `security.network.outbound_ssrf.allowed_schemes` | — | `["https", "http"]` (`["https"]` in `config.yaml`; `allow_insecure_http: false` gates HTTP) | Allowed URL schemes for provider endpoints (`https`, `http`). |
| `security.network.outbound_ssrf.blocked_ips` | — | `["169.254.169.254", ...]` | Cloud metadata and sensitive IP addresses blocked from egress. |
| `security.network.outbound_ssrf.dial_timeout` | — | `10s` | Network connect and TLS handshake timeout for provider egress. |
| `security.network.outbound_ssrf.max_redirects` | — | `3` | Maximum HTTP redirect hops permitted on outbound provider calls. |
| `security.network.inbound_caller.expose_on_public_internet` | — | `false` | Network policy flag documenting internet exposure stance. |
| `security.network.inbound_caller.allowed_client_cidrs` | — | `[]` | Client CIDR allowlist for incoming network requests. |
| `model_list[].model_name` | — | — | Virtual model name or alias presented to clients (`"fast"`, `"reasoning"`). |
| `model_list[].routing_strategy` | — | `"weighted-shuffle"` | Routing policy: `"weighted-shuffle"`, `"round-robin"`, `"least-busy"`, `"latency-based"`, `"fastest-response"`, `"usage-based-headroom"`, `"lowest-cost"`. |
| `model_list[].fallbacks` | — | `[]` | Ordered array of fallback model names triggered on upstream outage or rate-limit. |
| `model_list[].context_window_fallbacks` | — | `[]` | Ordered specialized fallback targets (`{target, overrides}`) triggered on `context_length_exceeded`. |
| `model_list[].content_policy_fallbacks` | — | `[]` | Ordered specialized fallback targets triggered on content-policy/safety blocks. |
| `model_list[].fallback_targets` | — | `[]` | Structured generic fallback targets with per-target request parameter `overrides`. |
| `model_list[].saturation_fallbacks` | — | `[]` | Ordered specialized fallback targets triggered on saturation when `router.fallback_on_saturation` is true. |
| `model_list[].drop_unsupported_params` | — | `false` | Group-level parameter stripping toggle overriding `router.drop_unsupported_params`. |
| `model_list[].disable_cooldowns` | — | `false` | Group-level toggle suppressing circuit-breaker cooldown tripping. |
| `model_list[].model_params.model` | — | — | Upstream provider/model identifier (e.g. `"openai/gpt-4o-mini"`, `"groq/llama-3.1-8b-instant"`). |
| `model_list[].model_params.api_key` | — | — | Upstream provider API key (supports `os.environ/VAR`). |
| `model_list[].model_params.api_base` | — | `""` | Custom upstream base URL override. |
| `model_list[].model_params.region` | — | `""` | Region tag for deployment affinity/region filtering. |
| `model_list[].model_params.priority` | — | `0` | Numeric priority tier (`0` is highest priority; lower tiers are exhausted before higher ones). |
| `model_list[].model_params.tags` | — | `[]` | Deployment tags matched by request `&`/`!` tag filter expressions and enforced against team/key `allowed_routing_tags`. |
| `model_list[].model_params.max_budget_micros` | — | `0` | Per-deployment spend cap in integer micro-dollars (`0` = unlimited). |
| `model_list[].model_params.budget_reset_period` | — | `"monthly"` | Deployment spend reset cadence (`"hourly"`, `"daily"`, `"weekly"`, `"monthly"`, `"never"`). |
| `model_list[].model_params.weight` | — | `100` | Integer weight for weighted load balancing. |
| `model_list[].model_params.rpm` | — | `0` | Per-deployment Requests Per Minute capacity limit. |
| `model_list[].model_params.tpm` | — | `0` | Per-deployment Tokens Per Minute capacity limit. |
| `model_list[].model_params.itpm` | — | `0` | Per-deployment Input Tokens Per Minute capacity limit (persisted as `itpm_capacity` in Admin API / OpenAPI / database). |
| `model_list[].model_params.otpm` | — | `0` | Per-deployment Output Tokens Per Minute capacity limit (persisted as `otpm_capacity` in Admin API / OpenAPI / database). |
| `model_list[].model_params.max_parallel_requests` | — | `0` | Distributed per-deployment concurrent in-flight request limit (`0` = unlimited). |
| `model_list[].model_params.headers` | — | `{}` | Custom HTTP headers forwarded to the upstream model provider. |
| `server.file_storage_dir` (alias note) | `GATEWAY_FILE_STORAGE_DIR` / `GOROUTE_FILES_DIR` | `os.TempDir()/goroute-files` | Stateful tenant file and batch JSONL storage directory (see `server.file_storage_dir` above; mount a shared RWX PVC across replicas in HA). |
| `otel.enabled` | `GATEWAY_OTEL_ENABLED` (`OTEL_SDK_DISABLED=true` overrides) | `false` | Master switch for OpenTelemetry OTLP/HTTP telemetry export (traces, metrics, and filtered logs default on when enabled; legacy `tracing:` alias keeps logs off unless opted in). |
| `otel.protocol` | `GATEWAY_OTEL_PROTOCOL` / `OTEL_EXPORTER_OTLP_PROTOCOL` | `"http/protobuf"` | OTLP transport protocol (`http/protobuf` only; `grpc` is rejected clearly at startup). |
| `otel.timeout` | `GATEWAY_OTEL_TIMEOUT` / `OTEL_EXPORTER_OTLP_TIMEOUT` | `10s` | Per-export HTTP timeout enforced directly on the SSRF-protected transport (`OTEL_EXPORTER_OTLP_TIMEOUT` in ms; per-signal `*_TIMEOUT` overrides supported). |
| `otel.compression` | `GATEWAY_OTEL_COMPRESSION` / `OTEL_EXPORTER_OTLP_COMPRESSION` | `""` | Optional OTLP/HTTP payload compression (`"gzip"` or `"none"`; per-signal `*_COMPRESSION` overrides supported). |
| `otel.service_name` | `GATEWAY_OTEL_SERVICE_NAME` / `OTEL_SERVICE_NAME` | `"ai-gateway-go"` | OTel `service.name` resource attribute (additional attributes supported via `OTEL_RESOURCE_ATTRIBUTES`). |
| `otel.service_version` | `GATEWAY_OTEL_SERVICE_VERSION` / `OTEL_SERVICE_VERSION` | build version | OTel `service.version` resource attribute (defaults to binary version). |
| `otel.deployment_environment` | `GATEWAY_OTEL_DEPLOYMENT_ENVIRONMENT` | `server.environment` | OTel `deployment.environment.name` resource attribute. |
| `otel.endpoint` | `GATEWAY_OTEL_ENDPOINT` / `OTEL_EXPORTER_OTLP_ENDPOINT` | `""` | Base OTLP/HTTP collector endpoint (signals append `/v1/traces`, `/v1/metrics`, `/v1/logs`; SSRF-validated). |
| `otel.headers` | `GATEWAY_OTEL_HEADERS` / `OTEL_EXPORTER_OTLP_HEADERS` | `{}` | Collector HTTP auth headers (`os.environ/VAR` supported; RFC 3986 percent-decoded per OTel spec; per-signal `OTEL_EXPORTER_OTLP_{TRACES,METRICS,LOGS}_HEADERS` supported; fails closed if unresolved; redacted in `/admin/v1/config`). |
| `otel.traces.enabled` | `GATEWAY_OTEL_TRACES_ENABLED` / `OTEL_TRACES_EXPORTER` | `true` (when `otel.enabled`) | Enables OTLP/HTTP trace export (`otlptracehttp`; `OTEL_TRACES_EXPORTER=none` disables). |
| `otel.traces.endpoint` | `GATEWAY_OTEL_TRACES_ENDPOINT` / `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | `""` | Optional traces-specific OTLP/HTTP endpoint override. |
| `otel.traces.headers` | `OTEL_EXPORTER_OTLP_TRACES_HEADERS` | `{}` | Optional traces-specific HTTP headers (override base `otel.headers`; `os.environ/VAR` fail-closed; redacted in `/admin/v1/config`). |
| `otel.traces.timeout` | `OTEL_EXPORTER_OTLP_TRACES_TIMEOUT` | `otel.timeout` | Optional traces-specific export timeout override (`ms` in env or Go duration in YAML). |
| `otel.traces.compression` | `OTEL_EXPORTER_OTLP_TRACES_COMPRESSION` | `otel.compression` | Optional traces-specific payload compression (`"gzip"` or `"none"`). |
| `otel.traces.sampler` | `GATEWAY_OTEL_TRACES_SAMPLER` / `OTEL_TRACES_SAMPLER` | `"parentbased_always_on"` | OTel trace sampler (`always_on`, `always_off`, `traceidratio`, `parentbased_*`). |
| `otel.traces.sampler_arg` | `GATEWAY_OTEL_TRACES_SAMPLER_ARG` / `OTEL_TRACES_SAMPLER_ARG` | `1.0` | Sampling ratio (`0.0`–`1.0`) for ratio-based samplers. |
| `otel.traces.capture_content` | `GATEWAY_OTEL_TRACES_CAPTURE_CONTENT` | `false` | Opt-in GenAI prompt/completion content recording on spans (disabled by default for privacy). |
| `otel.metrics.enabled` | `GATEWAY_OTEL_METRICS_ENABLED` / `OTEL_METRICS_EXPORTER` | `true` (when `otel.enabled`) | Enables OTLP/HTTP periodic metric export (`otlpmetrichttp`; `OTEL_METRICS_EXPORTER=none` disables). |
| `otel.metrics.endpoint` | `GATEWAY_OTEL_METRICS_ENDPOINT` / `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` | `""` | Optional metrics-specific OTLP/HTTP endpoint override. |
| `otel.metrics.headers` | `OTEL_EXPORTER_OTLP_METRICS_HEADERS` | `{}` | Optional metrics-specific HTTP headers (override base `otel.headers`; `os.environ/VAR` fail-closed; redacted in `/admin/v1/config`). |
| `otel.metrics.timeout` | `OTEL_EXPORTER_OTLP_METRICS_TIMEOUT` | `otel.timeout` | Optional metrics-specific export timeout override (`ms` in env or Go duration in YAML). |
| `otel.metrics.compression` | `OTEL_EXPORTER_OTLP_METRICS_COMPRESSION` | `otel.compression` | Optional metrics-specific payload compression (`"gzip"` or `"none"`). |
| `otel.metrics.export_interval` | `GATEWAY_OTEL_METRICS_EXPORT_INTERVAL` / `OTEL_METRIC_EXPORT_INTERVAL` | `60s` | Periodic OTLP metrics push interval (`OTEL_METRIC_EXPORT_INTERVAL` in ms). |
| `otel.logs.enabled` | `GATEWAY_OTEL_LOGS_ENABLED` / `OTEL_LOGS_EXPORTER` | `true` (when `otel.enabled`) | OTLP/HTTP structured log export (`otelslog` + `otlploghttp`, strictly downstream of `internal/redaction` scrubbing; `OTEL_LOGS_EXPORTER=none` or `enabled: false` disables). |
| `otel.logs.endpoint` | `GATEWAY_OTEL_LOGS_ENDPOINT` / `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` | `""` | Optional logs-specific OTLP/HTTP endpoint override. |
| `otel.logs.headers` | `OTEL_EXPORTER_OTLP_LOGS_HEADERS` | `{}` | Optional logs-specific HTTP headers (override base `otel.headers`; `os.environ/VAR` fail-closed; redacted in `/admin/v1/config`). |
| `otel.logs.timeout` | `OTEL_EXPORTER_OTLP_LOGS_TIMEOUT` | `otel.timeout` | Optional logs-specific export timeout override (`ms` in env or Go duration in YAML). |
| `otel.logs.compression` | `OTEL_EXPORTER_OTLP_LOGS_COMPRESSION` | `otel.compression` | Optional logs-specific payload compression (`"gzip"` or `"none"`). |
| `otel.logs.min_level` | `GATEWAY_OTEL_LOGS_MIN_LEVEL` | `"info"` | Minimum severity exported to OTLP (`"debug"`, `"info"`, `"warn"`, `"error"`); prevents `DEBUG` and `/healthz`/`/readyz` probe floods. |
| `otel.logs.sample_ratio` | `GATEWAY_OTEL_LOGS_SAMPLE_RATIO` | `1.0` | Deterministic sampling ratio (`0.0`–`1.0`) applied to sub-`WARN` OTLP log records (`WARN`/`ERROR` are never sampled out). |
| `health.probe_enabled` | `GATEWAY_HEALTH_PROBE_ENABLED` | `true` | Enables background active upstream deployment health probing. |
| `health.probe_interval` | `GATEWAY_HEALTH_PROBE_INTERVAL` | `60s` | Interval between active upstream deployment health probes. |
| `health.probe_timeout` | `GATEWAY_HEALTH_PROBE_TIMEOUT` | `5s` | Per-deployment HTTP timeout for active health probes. |
| `audit.siem_webhook.*` | `GATEWAY_AUDIT_SIEM_*` | disabled | Durable leased (`0055` `audit_siem_outbox`) HMAC-SHA256 signed SIEM audit webhook sink (`ENABLED`, `URL`, `SECRET`, `AUTH_HEADER`, `BATCH_SIZE`, `FLUSH_INTERVAL`, `TIMEOUT`, `MAX_QUEUE_SIZE`). |

### Provider Options
- All supported upstream providers (`openai`, `anthropic`, `groq`, `openrouter`, `ollama`, `gemini`) are OpenAPI-backed with explicit per-adapter capabilities and operation sets.
- **Google Gemini 2.5 Small `max_tokens` Guidance**: Because `gemini-2.5-flash` enables dynamic thinking by default when neither `thinking_budget` nor `reasoning_effort` is set, latency-sensitive or small-`max_tokens` (e.g., `64`–`256`) calls should pass `gateway.WithThinkingBudget(0)` or `gateway.WithReasoningEffort("none")` so internal thought tokens do not starve the visible answer budget. On mandatory-thinking `gemini-2.5-pro`, both options clamp cleanly to Google's minimum `128`-token floor (`includeThoughts: false`).
- **Ollama Local & Production Guidance**:
  - For local development (`http://127.0.0.1:11434`), set `security.network.outbound_ssrf.allow_loopback_http: true` (`api_key` is optional for `ollama`; opt-in env vars `OLLAMA_HOST`/`OLLAMA_BASE_URL`, `OLLAMA_API_KEY`, and `OLLAMA_DEFAULT_MODEL` are supported).
  - In production (`GATEWAY_ENV=production`), keep `allow_loopback_http: false`, front network-exposed Ollama servers with TLS 1.3 + Bearer/mTLS auth, enforce RPM/TPM/`max_parallel_requests` quotas to protect GPU/VRAM capacity on `$0` self-hosted models, and promote dynamically discovered Ollama models via `/admin/v1/catalogue/{id}/pricing` before serving strictly budgeted virtual keys.
- Imported catalog pricing defaults to `PricingStatusUnknown` (non-zero rates) or `PricingStatusUnrecorded` (zero rates); budgeted traffic requires `PricingStatusVerified` or `PricingStatusCustom` plus a deterministic pre-dispatch bound.

### Federated identity, key delivery, and upstream IAM

Link an existing user with the `oidc_issuer` and `oidc_subject` fields on the admin user API. The issuer must match the verified provider issuer, and the subject must match the configured subject claim. The gateway searches for this pair within the resolved organization. Legacy subject-only JWT links are accepted only with one enabled verifier and an unambiguous match. Browser SSO requires an issuer-bound link or explicit JIT provisioning.

Operator authentication uses OpenID Connect Authorization Code + PKCE (`S256`) configured under `auth.sso_providers` (with emergency break-glass access via `GATEWAY_MASTER_ADMIN_KEY`), plus developer CLI login via `cmd/goroute` (`goroute login` driving `/auth/cli/start` → `/ui/cli` → `/auth/cli/poll`). Browser SSO login sets a browser-bound `HttpOnly; SameSite=Lax` `goroute_sso_state` cookie verified in constant time on `/callback` to block login CSRF, and gateway startup logs a warning whenever SSO providers are configured without `server.public_base_url`. In production (`GATEWAY_ENV=production`), configure `server.public_base_url` (or explicit HTTPS `redirect_url`), a `>= 32`-byte `auth.session_secret` (`GATEWAY_SESSION_SECRET`), and per-issuer `audience` on all `auth.oidc_issuers[]`; global `allow_private_networks`, `allow_insecure_http`, and `allow_loopback_http` are rejected at startup (use targeted `allowed_private_cidrs` for internal VPC endpoints). Email-domain restrictions enforce `email_verified: true` unless `allow_unverified_email: true` is explicitly set, and JIT or group-mapped `platform_admin` role claims require `allow_privileged_role_claims: true`. Enable `sync_roles_on_login: true` with `group_role_mappings` / `group_team_mappings` and `claim_mapping.groups` to synchronize IdP group role/team changes on every login and immediately revoke prior operator sessions and caches on demotion.

For fine-grained data-plane and control-plane authorization, configure `allowed_deployments`, mandatory `allowed_routing_tags` (pruning candidate deployments even when callers omit routing tag headers), positive 3-state `allowed_mcp_servers` / `allowed_mcp_tools` / `allowed_mcp_toolsets` enforcement on direct `/mcp` routes, Unified Access Groups (`/admin/v1/access-groups` covering models, MCP servers, MCP tools, and A2A agents), and optional `auth.external_authorizer` (`webhook` or OPA REST API with `X-GoRoute-Signature-256` HMAC signing) plus `audit.siem_webhook` over GoRoute's SSRF-protected outbound transport.

Scheduled key rotation requires either an in-process Go SDK `KeySecretSink`, `auth.key_rotation_delivery_url` + `auth.key_rotation_delivery_token`, or a declarative `auth.key_rotation_sink` (`webhook` or `vault_kv2`). Both `Deliver` webhooks and `SecretSink` pushes execute transactionally inside scheduled rotation sweeps with strict SSRF controls (`https://` only, redirects disabled, private IP checks) and reuse the same AES-GCM-encrypted staged replacement across transient delivery failures until a `2xx` response promotes the key and begins the old key's grace window. Delivery success/failure counters are exported as OTLP metrics `gateway.key_rotation.deliveries` and `gateway.key_rotation.delivery_failures`. Manual rotations return the replacement directly to the authorized caller.

For zero-downtime master KEK rotation (`POST /admin/v1/security/rotate-kek`), `RotateKEKsTransactionally` atomically re-wraps all provider credentials, MCP servers, A2A agents, guardrail definitions, and `virtual_keys.staged_key_dek` rows before promoting the new KEK locally. During rolling multi-pod restarts, keep the retired key in `auth.previous_master_encryption_keys` (or `GATEWAY_PREVIOUS_MASTER_ENCRYPTION_KEYS`) until all replicas have rolled onto the new primary KEK.

For RDS IAM, enable `storage.rds_iam.enabled`, set the region, and use the actual RDS endpoint and database user in a PostgreSQL DSN with `sslmode=verify-full`. Both startup and migration-only mode refresh IAM tokens on new connections. Use explicit credentials or configure the role and web identity token file. Set `auth.allow_ambient_cloud_iam` to opt in to RDS ambient credential resolution. Gateway replicas sharing a Redis upstream cache must use the same master encryption key.

### PostgreSQL High-Throughput Tuning

Under sustained multi-replica inference traffic, GoRoute writes every billable spend event and SIEM audit record to transactional outbox tables (`spend_event_outbox`, `audit_siem_outbox`) and tracks cluster-wide admission capacity across 16 sharded rows per outbox in `outbox_capacity_gauges` (migration `0058`). Tuning PostgreSQL 16+ WAL, checkpoint, and per-table autovacuum parameters keeps p95 write latency flat during traffic spikes:

```ini
# postgresql.conf — WAL and checkpoint sizing for bursty outbox writes
wal_compression = lz4          # Reduces full-page-write WAL volume and disk I/O with minimal CPU overhead
checkpoint_timeout = 15min     # Spreads dirty-buffer flushes to avoid periodic write stalls
max_wal_size = 4GB             # Prevents premature forced checkpoints under burst traffic (increase to 8GB–16GB on busy clusters)
checkpoint_completion_target = 0.9
```

Because `spend_event_outbox` and `audit_siem_outbox` experience rapid `INSERT` → `UPDATE` (`processing` → `delivered`) → `DELETE` churn, configure aggressive per-table `autovacuum` so dead tuples and partial indexes (`idx_spend_event_outbox_pending`, `idx_audit_siem_outbox_claimable`) stay compact:

```sql
ALTER TABLE spend_event_outbox SET (
    autovacuum_vacuum_scale_factor = 0.01,
    autovacuum_vacuum_threshold = 500,
    autovacuum_analyze_scale_factor = 0.01,
    autovacuum_vacuum_cost_delay = 2
);

ALTER TABLE audit_siem_outbox SET (
    autovacuum_vacuum_scale_factor = 0.01,
    autovacuum_vacuum_threshold = 500,
    autovacuum_analyze_scale_factor = 0.01,
    autovacuum_vacuum_cost_delay = 2
);

-- Keep the 32-row sharded gauge table HOT-update friendly and bloat-free.
ALTER TABLE outbox_capacity_gauges SET (
    fillfactor = 50,
    autovacuum_vacuum_scale_factor = 0.0,
    autovacuum_vacuum_threshold = 200,
    autovacuum_vacuum_cost_delay = 2
);
```

#### `synchronous_commit` Trade-Offs

| Setting | Latency Impact | Durability & FinOps Semantics | Recommendation |
| :--- | :--- | :--- | :--- |
| `on` (default) | Waits for local WAL flush (and synchronous standby flush if configured) on every commit. | **Strict zero-loss durability**: once a gateway response returns `200 OK`, its `spend_event_outbox` and `audit_logs` rows survive a PostgreSQL crash or failover. | **Recommended default** for regulated, billing-authoritative, and hard-budget production deployments. |
| `local` | Flushes WAL to local primary disk without waiting for synchronous standbys. | Survives primary process crash; most recent committed rows may be lost on ungraceful primary hardware failover. | Acceptable when low cross-AZ latency is prioritized over synchronous replica RPO=0. |
| `off` | Returns immediately after writing WAL to memory buffers (flushed asynchronously every `wal_writer_delay`, typically `200ms`). | **Non-zero RPO window** (up to `3 * wal_writer_delay`, ~600ms of committed spend/audit events can be lost on an ungraceful database crash; database remains consistent). | Use **only** when latency budgets require asynchronous WAL flush and operators explicitly accept losing up to ~600ms of tail spend/audit records on hard DB crash. |
