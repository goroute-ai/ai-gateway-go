---
id: routing-response-caching
title: Single-Backend Response & Semantic Vector Caching
kind: architecture
hub: routing-and-providers
summary: Single-backend local LRU, Redis KV, and Redis 8 RediSearch semantic vector caching with strict tenant/parameter scope isolation, singleflight coalescing, and $0 spend audit.
code_paths:
  - internal/cache/backend.go
  - internal/cache/response_cache.go
  - internal/cache/local_backend.go
  - internal/cache/redis_backend.go
  - internal/cache/redis_semantic_backend.go
tests:
  - internal/cache/response_cache_test.go
  - internal/cache/local_backend_test.go
  - internal/cache/redis_backend_test.go
  - internal/cache/redis_semantic_backend_test.go
  - internal/cache/scope_isolation_and_threshold_test.go
  - internal/cache/semantic_cache_security_test.go
  - internal/cache/singleflight_test.go
  - tests/e2e/cache_semantic_test.go
depends_on:
  - platform-request-lifecycle
  - security-rbac-and-capabilities
related:
  - finops-spend-outbox
  - finops-redis-keyspace
  - operations-config-runtime-reference
rules:
  - AGENTS.md
  - .agents/rules/20-security-and-auth.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/cache/response_cache.go
  - internal/cache/redis_semantic_backend.go
---

# Single-Backend Response & Semantic Vector Caching

GoRoute uses a **single-backend** response cache (`internal/cache/`) chosen by `cache.type`, avoiding multi-tier L1+L2 coherence races and epoch lookups.

## Backends (`cache.type`)

| Backend | Implementation | Storage & Invalidation |
| --- | --- | --- |
| `local` *(default)* | `LocalBackend` | Process-local bounded LRU (`cache.max_entries`, `cache.max_item_bytes`, `cache.max_bytes` `64 MiB` default) with TTL expiration, strict AND-semantics invalidation (`orgID` + `model`), and cross-pod eviction via Redis Pub/Sub (`EntityType: "response_cache"`). |
| `redis` | `RedisBackend` | Direct Redis KV (`{namespace}:kv:{org_tag}:{sha256}`) using `GET` / `SET EX` and cursor `SCAN` + batched `MGET`/pipeline + `UNLINK` invalidation. |
| `redis-semantic` | `RedisSemanticBackend` | Redis 8+ RediSearch vector index over Hash documents (`{namespace}:sem:{org_tag}:{sha256}`, atomic `TxPipeline` `HSET` + `EXPIRE`) indexed via `FT.CREATE ... VECTOR HNSW|FLAT FLOAT32 DISTANCE_METRIC COSINE`. |

## Eligibility, Controls & Telemetry Headers

A **non-streaming** request (`stream: false`) is cache-eligible when all 3 hold:
1. Call type (`chat`, `completion`, `embedding`) is not in `cache.excluded_call_types` (defaults to `["embedding"]` so bulk embeddings do not evict shared Redis rate-limit keys).
2. `temperature == 0.0` OR `seed != nil` OR `Cache-Control` / `X-Gateway-Cache-Control` contains `enabled` or `force` (case-insensitive).
3. Neither `Cache-Control` nor `X-Gateway-Cache-Control` contains `no-cache`, `no-store`, or `bypass`.

On cache hit, GoRoute returns immediately without upstream dispatch and sets:
- `X-Gateway-Cache: HIT`
- `X-Gateway-Cache-Type: exact` or `semantic`
- `X-Gateway-Cache-Similarity: <score>` (semantic hits only)
- `X-Gateway-Cost-Micros: 0` (logged to `spend_logs` with `$0` cost)

Streaming SSE responses are never cached.

## Security, Isolation & Durability Invariants

- **Strict Multi-Tenant Scope Partitioning:** Exact and semantic cache keys bind `OrgID`, `TeamID`, `ProjectID`, `UserID`, `VirtualKeyID`, and `allowedModelScope`. Semantic `scope`, `org_id`, and `model` TAG fields are stored as hex-encoded SHA-256 prefixes to block RediSearch tokenizer/punctuation injection; `scope` also binds `virtual_alias`, `model`, `system_prompt`, `prior_turns`, `response_format`, `tool_definitions`, `reasoning_effort`, `temperature`, `top_p`, `user`, and `extra_params`.
- **Safe Semantic Bypass & Floor Clamping:** Requests with non-text multimodal parts (`image_url`, `document`) or tool calls skip semantic caching. Caller `X-Gateway-Cache-Similarity` overrides are clamped to the configured `cache.semantic.similarity_threshold` floor (callers may tighten matching, never relax it).
- **Single-Embed-Per-Miss & FinOps Attribution:** `LookupChat` returns the computed vector in `LookupResult.Embedding` so `StoreChat` reuses it without a second embedding call; internal embedding calls log to `spend_logs` under `endpoint: "_internal/semantic_cache"`.
- **Durability Ordering & Singleflight:** Cold misses coalesce via singleflight, and cache writes publish strictly **after** durable spend outbox persistence succeeds (`cache_after_spend_test.go`).
- **Fail-Open Cache Degradation:** `ensureIndex` checks RediSearch vector dimensions via `FT.INFO`. Missing RediSearch or embedding timeouts degrade fail-open to a cache miss (`gateway.cache.errors`), and `/readyz` stays `200 OK` with `"cache_status": "degraded"` if a dedicated cache Redis is down.

## Neighbors

- **Depends on:** [Request Lifecycle](../platform/request-lifecycle.md), [RBAC & Capabilities](../security/rbac-and-capabilities.md)
- **Related:** [Spend Outbox](../finops/spend-outbox.md), [Redis Keyspace](../finops/redis-keyspace.md), [Runtime Config Reference](../operations/config-runtime-reference.md)
