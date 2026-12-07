---
id: routing-prerouter-and-aliases
title: Stage 0 Pre-Router & Smart Aliases
kind: architecture
hub: routing-and-providers
summary: Stage 0 PreRouterRegistry modes (heuristic, semantic centroids, quality tiers, Thompson-sampling bandit), smart aliases (auto/fast/reasoning/coding), and Stage 1 target re-authorization.
code_paths:
  - internal/router/prerouter.go
  - internal/router/prerouter_semantic.go
  - internal/router/prerouter_quality.go
  - internal/router/prerouter_bandit.go
  - internal/router/intelligent_router.go
  - internal/router/routing_snapshot.go
  - internal/domain/smart_aliases.go
tests:
  - internal/router/prerouter_test.go
  - internal/router/prerouter_bandit_test.go
  - internal/router/intelligent_router_prerouting_test.go
  - internal/domain/aliases_and_provider_test.go
depends_on:
  - platform-request-lifecycle
  - security-rbac-and-capabilities
related:
  - routing-filters-and-load-balancing
  - routing-reliability-and-fallbacks
  - finops-redis-keyspace
  - operations-config-runtime-reference
rules:
  - .agents/rules/10-go-architecture.md
  - .agents/rules/20-security-and-auth.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/router/prerouter.go
  - internal/domain/smart_aliases.go
---

# Stage 0 Pre-Router & Smart Aliases

Stage 0 resolves virtual routing aliases into concrete `ModelGroup` targets before Stage 2 candidate filtering. Built-in smart aliases (`auto`, `fast`, `reasoning`, `coding` in `internal/domain/smart_aliases.go`) bypass initial literal model-name rejection, then re-authorize their resolved concrete model fail-closed.

## Pre-Router Modes (`PreRouterRegistry`)

| Alias / Mode | Implementation | Mechanics |
| --- | --- | --- |
| `auto` / `router/heuristic` | `prerouter.go` | Pure-Go `< 0.1 ms` complexity classifier (no secondary LLM call). |
| `router/semantic` | `prerouter_semantic.go` | Cosine similarity between prompt embedding and pre-warmed centroids (`gw:router:semantic:{org:<org_id>}:centroids`), routing matches `>= similarity_threshold` to `target_model`. |
| `router/quality` | `prerouter_quality.go` | Selects targets across `GlobalModel.QualityTier` levels from request hints, tool requirements, and prompt signals. |
| `router/adaptive` | `prerouter_bandit.go` | Contextual Thompson-sampling bandit sampling `Beta(alpha, beta)` posteriors per arm in Redis (`gw:router:bandit:{org:<org_id>}:{bucket}`), updated by success, `latency_weight`, `cost_weight`, and `decay_half_life`. |
| `"model-a,model-b"` | `intelligent_router.go` | Expands comma-separated targets into concurrent hedged execution candidates. |

Custom Go `PreRouter` implementations can also be registered via `PreRouterRegistry` or embedded SDK options.

## Heuristic Complexity Classifier (`auto` / `router/heuristic`)

1. **Deterministic Tier 1 Rules:** If estimated context exceeds `32,000` tokens or the request sets explicit `reasoning_effort`, route immediately to `default_reasoning_alias` (`"reasoning"`).
2. **Multi-Feature Score (`S in [0.0, 1.0]`):**
   ```text
   Score = min(1.0, LengthScore + ReasoningScore + CodeScore + TurnScore)
   LengthScore    = min(EstimatedTokens / 1000, 1.0) * 0.25
   ReasoningScore = min(MatchCount * 0.22, 0.55)   # analytical keywords ("step by step", "prove", "architect", etc.)
   CodeScore      = 0.30 if fenced code or syntax markers ("func ", "select ", "class ", "def "), else 0.0
   TurnScore      = min(len(Messages) * 0.03, 0.15) + (0.15 if len(Tools) > 0 else 0.0)
   ```
3. **Threshold Decision:** `Score >= ComplexityThreshold` (default `0.40`) selects `default_reasoning_alias` (`"reasoning"`); otherwise selects `default_fast_alias` (`"fast"`).

## Stage 1 Resolution & Fail-Closed Re-Authorization

- `IntelligentRouter` (`intelligent_router.go`) reads lock-free org routing snapshots (`routing_snapshot.go`) to resolve concrete `ModelGroup`s and dynamic provider models (`resolveDynamicProviderModel`).
- Reading Layer 2 Provider Subscriptions and Layer 3 Model Policies is mandatory: any storage error aborts dynamic resolution fail-closed; unknown or unauthorized explicit models return `HTTP 404 model_group_not_found` without leaking cross-tenant groups.
- **Target Re-Authorization:** Whenever Stage 0 resolves `auto` or `router/<name>` to a concrete `ModelGroup`, GoRoute re-authorizes the resolved alias against caller `allowed_models`, `CustomAuthorizer` (`inference:invoke`), and model quota policies at hop depth `0` (sync and streaming) before dispatch, failing closed without traversing fallback chains of unauthorized groups.

## Neighbors

- **Depends on:** [Request Lifecycle](../platform/request-lifecycle.md), [RBAC & Capabilities](../security/rbac-and-capabilities.md)
- **Related:** [Filters & Load Balancing](./filters-and-load-balancing.md), [Reliability & Fallbacks](./reliability-and-fallbacks.md), [Redis Keyspace](../finops/redis-keyspace.md), [Runtime Config Reference](../operations/config-runtime-reference.md)
