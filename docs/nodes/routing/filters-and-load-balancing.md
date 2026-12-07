---
id: routing-filters-and-load-balancing
title: Stages 2-5 Candidate Filters, Priority Tiers, Load Balancing & Scheduling
kind: architecture
hub: routing-and-providers
summary: DeploymentFilterChain gates, priority tiers, 7 load-balancing strategies, Redis shared routing signals, PTU capacity borrowing, hedged racing, and PriorityScheduler.
code_paths:
  - internal/router/filters.go
  - internal/router/priority_tiers.go
  - internal/router/priority_capacity.go
  - internal/router/load_balancer.go
  - internal/router/routing_signals.go
  - internal/router/deployment_budgets.go
  - internal/router/affinity.go
  - internal/router/hedged.go
  - internal/router/scheduler.go
tests:
  - internal/router/filters_test.go
  - internal/router/priority_tiers_test.go
  - internal/router/priority_capacity_test.go
  - internal/router/load_balancer_test.go
  - internal/router/hedged_test.go
  - internal/router/scheduler_test.go
  - internal/router/affinity_test.go
depends_on:
  - platform-request-lifecycle
  - routing-prerouter-and-aliases
  - security-rbac-and-capabilities
related:
  - routing-reliability-and-fallbacks
  - routing-reasoning-and-sanitization
  - finops-rate-limits-and-quotas
  - finops-redis-keyspace
rules:
  - .agents/rules/10-go-architecture.md
  - .agents/rules/20-security-and-auth.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/router/filters.go
  - internal/router/load_balancer.go
---

# Stages 2–5: Candidate Filters, Priority Tiers, Load Balancing & Scheduling

After Stage 1 resolves a `ModelGroup`, Stages 2–5 narrow healthy deployments, partition by priority tier, select a winning target, and optionally queue under overload. Hot-path routing targets zero unnecessary allocations (`< 500 µs` P99 budget).

## Stage 2: `DeploymentFilterChain` (`filters.go`)

1. **Health & Staleness Gate:** Drops disabled deployments, open circuit breakers, and probes older than `router.health_staleness_threshold`.
2. **RBAC & Access Policy Gate:** Runs fail-closed `RBACEngine.AuthorizeDeployment` (returns `500 auth_repository_error` on DB failure), intersects `allowed_deployments` (`Key ∩ Project ∩ Team` → `403 deployment_restricted`), and enforces `allowed_routing_tags` unconditionally even when `X-Gateway-Tags` is omitted (`403 routing_tag_not_allowed`).
3. **Context Window Gate:** Excludes deployments whose `max_input_tokens` cannot fit estimated prompt + requested completion tokens, wrapping `ContextWindowExceededError` to trigger `context_window_fallbacks`.
4. **Region & Boolean Tags:** Enforces `allowed_region` and evaluates comma-separated `&` (AND) / `!` (NOT) expressions against `Deployment.Tags`.
5. **Capacity, Budgets & Affinity (`deployment_budgets.go`, `affinity.go`):** Enforces `rpm_capacity`, `tpm_capacity` (`strict_capacity_filtering`), per-deployment `max_budget_micros`, and `router.provider_budgets`; boosts sticky deployments matched by `session_id`, `previous_response_id`, or `prompt_cache_affinity` prefix hashes.
6. **Custom `RoutingPlugin` Hooks:** Invokes ordered Go plugins registered via `gateway.WithRoutingPlugin`.

## Stage 3: Priority Tiers & PTU Borrowing

- `partitionByPriority` (`priority_tiers.go`) groups surviving deployments by ascending `Deployment.Priority` (`0` = highest), using a zero-allocation fast path when all deployments share one tier.
- **PTU Capacity Sharing (`priority_capacity.go`):** Below `router.priority_capacity.saturation_threshold`, idle Provisioned Throughput Unit capacity is borrowed across teams up to each priority class's `max_borrow_multiple` weighted by `weight` / `priority_rank`; under saturation, each team retains its reserved `reserved_rpm` / `reserved_tpm` (`deployment_ptu_shares`).

## Stage 4: 7 Load-Balancing Strategies (`load_balancer.go`)

| Strategy | Selection Rule | Primary Use Case |
| --- | --- | --- |
| `weighted-shuffle` | Probability `w_i / sum(w_j)` | Traffic splits across providers/accounts |
| `round-robin` | Atomic modular counter per tier | Even spread across homogeneous targets |
| `least-busy` | Minimum shared in-flight requests | Long streaming / reasoning workloads |
| `latency-based` | Lowest shared TTFT EWMA (`alpha = 0.3`, `250 ms` cold default) | Interactive low-latency chat |
| `fastest-response` | `HedgedExecutor` (`hedged.go`) staggered parallel race (`hedge_delay_ms`, `max_hedge_concurrency`) | P99 tail-latency shielding |
| `usage-based-headroom` | Highest `1 - (TPM_1m / TPM_cap)` remaining capacity | Avoiding provider TPM ceilings |
| `lowest-cost` | Lowest combined `int64` micro-dollar input + output rate | Batch and background workloads |

Adaptive strategies (`least-busy`, `latency-based`, `usage-based-headroom`) share atomic Lua counters in Redis hashes (`gw:routing:signals:<sha256(dep_id)>`, 10-minute TTL). On Redis failure, the load balancer degrades to process-local signals, increments `gateway.routing.signal_degraded`, and logs `routing_signal_store_unavailable` (`LoadBalancer.SharedSignalsAvailable()` reports health).

## Stage 5: `PriorityScheduler` (`scheduler.go`)

When `router.scheduler.enabled` is `true`, requests enter a bounded priority queue ordered by `X-Gateway-Priority` / `goroute_extensions.priority`, shedding overload cleanly via `max_queue_depth` and `max_wait_time`.

## Neighbors

- **Depends on:** [Request Lifecycle](../platform/request-lifecycle.md), [Pre-Router & Smart Aliases](./prerouter-and-aliases.md), [RBAC & Capabilities](../security/rbac-and-capabilities.md)
- **Related:** [Reliability & Fallbacks](./reliability-and-fallbacks.md), [Reasoning & Sanitization](./reasoning-and-sanitization.md), [Rate Limits & Quotas](../finops/rate-limits-and-quotas.md), [Redis Keyspace](../finops/redis-keyspace.md)
