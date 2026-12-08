---
id: routing-reliability-and-fallbacks
title: Reliability Manager, Circuit Breakers & Fallback Chains
kind: architecture
hub: routing-and-providers
summary: Per-exception RetryPolicy, distributed 3-state adaptive circuit breakers, lone-deployment safety net, priority tier step-downs, and specialized fallback chains.
code_paths:
  - internal/router/reliability.go
  - internal/router/eviction.go
  - internal/router/retry_policy.go
  - internal/router/circuit_breaker_scripts.go
  - internal/router/fallback_chains.go
  - internal/router/chat_execution.go
  - internal/router/nonchat_execution.go
  - internal/router/provider_dispatch.go
tests:
  - internal/router/reliability_circuit_breaker_test.go
  - internal/router/reliability_fallback_test.go
  - internal/router/retry_policy_test.go
  - internal/router/fallback_chains_test.go
  - internal/router/fallback_auth_test.go
  - internal/router/nonidempotent_dispatch_test.go
  - internal/router/nonchat_execution_test.go
depends_on:
  - platform-error-taxonomy
  - routing-filters-and-load-balancing
  - routing-providers-matrix
related:
  - routing-reasoning-and-sanitization
  - finops-redis-keyspace
  - operations-config-runtime-reference
rules:
  - .agents/rules/10-go-architecture.md
  - .agents/rules/20-security-and-auth.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/router/reliability.go
  - internal/router/fallback_chains.go
---

# Reliability Manager, Circuit Breakers & Fallback Chains

`ReliabilityManager` (`internal/router/reliability.go`) wraps provider dispatch with exception-specific retries, distributed circuit breaking, tier step-downs, and specialized fallbacks.

## Error Classification & Per-Exception `RetryPolicy` (`retry_policy.go`)

| Upstream Status / Condition | Budget Key | Behavior |
| --- | --- | --- |
| `429 Too Many Requests` | `rate_limit_retries` | Full-jitter backoff; honors `Retry-After` up to `max_retry_delay`. |
| Upstream timeout | `timeout_retries` | Records failure; retries alternate tier/deployment. |
| `500`, `502`, `503`, `504`, `529` | `server_error_retries` | Records failure; retries alternate deployment. |
| `401`, `403` | `auth_error_retries` | Immediately trips circuit to `OPEN` to stop burning attempts on invalid credentials. |
| `404 Not Found` | `not_found_retries` | Fails fast (`0` retries default) or advances to fallbacks. |
| `400` (`context_length_exceeded` / content policy) | Specialized fallback | Uses `GatewayError.UpstreamCode` to jump to `context_window_fallbacks` or `content_policy_fallbacks`. |
| Other `400` / org policy `403` | `bad_request_retries` (`0`) | Non-retryable; returns normalized error immediately. |

Non-idempotent endpoints (`images`, `audio`) avoid blind retries unless `DefinitelyNotAccepted` is set or the adapter declares `SupportsIdempotencyKey`.

## 3-State Adaptive Circuit Breaker (`circuit_breaker_scripts.go`)

```mermaid
stateDiagram-v2
    [*] --> CLOSED
    CLOSED --> OPEN: Consecutive failures >= threshold OR 1m failure rate >= threshold OR AuthFailure
    OPEN --> HALF_OPEN: cooldown_ms expires (capped at max_cooldown_seconds)
    HALF_OPEN --> CLOSED: Single leased probe succeeds
    HALF_OPEN --> OPEN: Single leased probe fails
```

- **Distributed Redis State:** Cluster-tagged keys `gw:router:{dep:<dep_id>}:{circuit,cooldown,probe,failures,reqs_1m,fails_1m}` trip on `failure_threshold` (`3`), `CooldownPolicy.allowed_fails`, or 1m ratio `fails_1m / reqs_1m >= failure_rate_threshold` at `>= min_requests_per_minute`.
- **Lone-Deployment Safety Net:** Sole eligible deployments do not open a hard circuit on transient non-auth errors so brief jitter recovers immediately.
- **Single-Probe `HALF_OPEN` Lease:** Atomic Lua grants one 5m probe lease across replicas (`circuit_breaker_scripts.go`), degrading locally on Redis outage.

## 3-Level Failover Hierarchy (`fallback_chains.go`)

1. **Intra-Tier Retry:** Retries alternate healthy deployments in the current `Deployment.Priority` tier within the matching retry budget.
2. **Priority Tier Step-Down:** Exhausting tier `0` steps to tier `1`, `2`, etc. (`X-Gateway-Tier-Stepdowns`, `X-Gateway-Route-Reason: priority_tier_stepdown`).
3. **Specialized & Generic Fallbacks:** Routes to `context_window_fallbacks`, `content_policy_fallbacks`, `fallback_targets` (with per-target `overrides`), `fallback_group_ids`, or `router.default_fallbacks` (`max_fallback_depth` default `16`, cycle-safe, re-checks RBAC/`CustomAuthorizer`/quotas, re-translates wire schemas, optional `session_affinity_repin_on_failover`, `X-Gateway-Fallback-Attempted: true`).

## Panic Isolation, Lifecycle & Test Clock

- **Panic Isolation:** Hedged workers (single-send `defer`) and per-item late-loser drains (`hedged.go`) recover panics, log scrubbed values via `redaction.ScrubString`, and increment `ReliabilityManager.HedgePanicCount()`; `relayCompletionStream` and OpenAI/Groq/Ollama `StreamTextCompletion` goroutines likewise recover/scrub panics and deliver terminal error chunks non-blockingly so streams and drains never deadlock.
- **Lifecycle (`Close`):** Idempotent `ReliabilityManager.Close()` stops map eviction (`eviction.go`) and drains `LoadBalancer.Close()`.
- **Lock-Free Clock (`SetNowFunc`):** Overrides cooldown/eviction time via `atomic.Pointer` for sleep-free deterministic tests; `rm.now()` is never invoked while holding `rm.mu`.

## Neighbors

- **Depends on:** [Error Taxonomy](../platform/error-taxonomy.md), [Filters & Load Balancing](./filters-and-load-balancing.md), [Providers Matrix](./providers-matrix.md)
- **Related:** [Reasoning & Sanitization](./reasoning-and-sanitization.md), [Redis Keyspace](../finops/redis-keyspace.md), [Runtime Config Reference](../operations/config-runtime-reference.md)
