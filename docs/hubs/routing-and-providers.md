---
id: routing-and-providers
title: Routing, Load Balancing, Providers & Caching
kind: hub
summary: Stage 0–5 intelligent routing, smart aliases, candidate filters, priority tiers, 7 LB strategies, reliability/fallbacks, 6 provider adapters, reasoning sanitization, and response caching.
children:
  - routing-prerouter-and-aliases
  - routing-filters-and-load-balancing
  - routing-reliability-and-fallbacks
  - routing-providers-matrix
  - routing-reasoning-and-sanitization
  - routing-response-caching
---

# Routing & Providers Hub

End-to-end model selection, traffic distribution, failover, upstream provider translation, parameter sanitization, and response caching.

## Nodes

| Node | Kind | Covers |
| --- | --- | --- |
| [Pre-Router & Smart Aliases](../nodes/routing/prerouter-and-aliases.md) | architecture | Stage 0 heuristic, semantic, quality, and Thompson-sampling bandit modes; `auto`/`fast`/`reasoning`/`coding` |
| [Filters & Load Balancing](../nodes/routing/filters-and-load-balancing.md) | architecture | Stages 2–5 filter chain, priority tiers, 7 LB strategies, PTU borrowing, `PriorityScheduler`, hedged racing |
| [Reliability & Fallbacks](../nodes/routing/reliability-and-fallbacks.md) | architecture | Per-exception `RetryPolicy`, adaptive circuit breakers, lone-deployment safety net, specialized fallback chains |
| [Providers Matrix](../nodes/routing/providers-matrix.md) | reference | 6 first-class OpenAPI-first adapters, modality matrix, embedded 235-model catalog, discovery worker |
| [Reasoning & Sanitization](../nodes/routing/reasoning-and-sanitization.md) | reference | `IsOpenAIReasoningModel`, `X-Gateway-Dropped-Params`, capability stripping, mid-stream SSE continuation |
| [Response Caching](../nodes/routing/response-caching.md) | architecture | Single-backend `local`, `redis`, and `redis-semantic` (HNSW/FLAT), tenant isolation, `$0` spend audit |

## Cross-Hub Links

- Back to [Knowledge Graph Root](../README.md)
- Related hubs: [Platform](./platform.md) · [Security & Identity](./security-and-identity.md) · [FinOps & Storage](./finops-and-storage.md)
