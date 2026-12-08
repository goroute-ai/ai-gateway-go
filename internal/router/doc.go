// Package router implements the GoRoute Stage 0–5 routing pipeline and reliability engine.
//
// Stage 0–1 (Pre-Routing & Target Resolution):
//   - PreRouterRegistry: Supports heuristic prompt-complexity classification, semantic
//     centroid routing, quality-tier selection, and Thompson-sampling bandit strategies.
//   - Logical Smart Aliases & Wildcards: Resolves aliases such as "auto", "fast",
//     "reasoning", and "coding", explicit model names, and provider wildcards
//     (e.g., "anthropic/*") into authorized physical model groups.
//
// Stage 2–5 (Filtering, Priority Tiers, Load Balancing & Scheduling):
//   - FilterPipeline: Applies health/staleness, fail-closed RBAC and tag/deployment
//     allowlists, context-window, region, capacity/budget, affinity, and plugin gates.
//   - Priority Tiers & PTU Capacity Sharing: Partitions surviving deployments by priority
//     with a zero-allocation single-tier fast path and cross-priority PTU borrowing.
//   - 7 Production Load-Balancing Strategies:
//     1. weighted-shuffle: Probabilistic distribution based on deployment weights.
//     2. least-busy: Selects healthy deployments with lowest active concurrent requests.
//     3. latency-based: Directs traffic to the lowest EWMA latency/TTFT within a tolerance band.
//     4. fastest-response: Runs hedged concurrent or staggered races with first-valid-response cancellation.
//     5. usage-based-headroom: Optimizes for remaining organization/deployment rate limit capacity.
//     6. lowest-cost: Prioritizes active deployments with lowest token pricing per 1M tokens.
//     7. round-robin: Cycles deterministically across healthy deployments per model group.
//   - PriorityScheduler: Bounds overload queuing with priority-aware admission control.
//
// Reliability, Panic Isolation & Lifecycle:
//   - ReliabilityManager: Manages adaptive 3-state circuit breakers (CLOSED -> OPEN -> HALF-OPEN),
//     specialized fallback chains (context window, content policy, and general fallbacks),
//     and cross-provider failover.
//   - Panic Isolation: Recovers panics in hedged workers, per-item late-loser drains, and
//     streaming relay goroutines, scrubs panic values, and tracks them via HedgePanicCount.
//   - Deterministic Clock & Shutdown: Exposes a lock-free atomic SetNowFunc test clock
//     (never invoked while holding rm.mu) and an idempotent Close method that stops map
//     eviction and drains LoadBalancer.Close().
package router
