---
id: finops-redis-keyspace
title: Redis 8+ Keyspace, Hash Tags, TTLs & Verified TLS
kind: reference
hub: finops-and-storage
summary: Authoritative Redis key prefix, hash-tag slot pinning, TTL, auth invalidation epoch (gw:auth:key:v3:*), Pub/Sub channel, and TLS 1.2+ configuration reference.
code_paths:
  - internal/storage/redis.go
  - internal/storage/redis_tls.go
  - internal/storage/postgres_auth_invalidation.go
  - internal/storage/memory_auth_invalidation.go
tests:
  - internal/storage/redis_test.go
  - internal/storage/redis_cb_test.go
  - internal/storage/redis_tls_config_test.go
  - internal/ratelimit/redis_cluster_slot_test.go
depends_on:
  - platform-system-topology
related:
  - finops-rate-limits-and-quotas
  - routing-filters-and-load-balancing
  - routing-prerouter-and-aliases
  - routing-reliability-and-fallbacks
  - routing-response-caching
  - security-oidc-and-sessions
  - security-upstream-auth
rules:
  - .agents/rules/00-core-invariants.md
  - .agents/rules/30-contracts-and-storage.md
skills:
  - goroute-navigate
  - goroute-db-migration
source_of_truth:
  - internal/storage/redis.go
  - internal/storage/redis_tls.go
---

# Redis 8+ Keyspace, Hash Tags, TTLs & Verified TLS

`storage.RedisFabric` wraps `go-redis/v9` (`UniversalClient` for standalone, Sentinel, and Redis Cluster topologies) with a built-in client circuit breaker (`gateway.redis.circuit_breaker.state`). Every multi-key Lua operation pins keys with explicit `{org:<org_id>}` or `{dep:<dep_id>}` hash tags so Cluster slot validation succeeds atomically.

## Authoritative Redis Keyspace Matrix

| Key Pattern | Type | TTL | Purpose |
| --- | --- | --- | --- |
| `goroute:kek:heartbeats` | `HASH` | Pruned `30s` / `HDEL` on Stop | Multi-replica KEK fingerprint heartbeats (`KEKCoordinator`). |
| `gw:auth:key:v3:{epoch}:{sha256}` | `STRING` | `300s` | Cached `VirtualKeyContext` bound to transactional invalidation epoch. |
| `gw:auth:{org_epoch,team_epoch}:{id}` | `STRING` | Persistent | Tenant/team auth cache invalidation epochs. |
| `gw:auth:session:{active,revoked}:{jti}` | `STRING` | Session TTL | Signed `goroute_session` active & revocation markers. |
| `gw:auth:introspect:{sha256}` | `STRING` | Configured | Cached RFC 7662 token introspection / UserInfo payloads. |
| `gw:sso:state:{state}`, `gw:cli:{login,poll}:{id}` | `STRING` | Short TTL | OIDC PKCE state correlation and CLI device login state. |
| `gw:rbac:{subs,policies,access_rules}:{org}` | `STRING` | Cached | Tenant subscriptions, model policies, and ABAC access rules. |
| `gw:lock:{key_rotation,discovery}` | `STRING` | Lease / `60s` | Distributed mutexes for key rotation and model discovery. |
| `gw:upstream_token:{hash}` | `STRING` | Token TTL | Shared Cloud IAM / OAuth2 upstream token cache. |
| `gw:rl:{org:<id>}:{rpm,tpm}:{scope}:{id}:{min}` | `STRING` | `120s` | Per-minute sliding-window RPM / TPM counters. |
| `gw:rl:{org:<id>}:conc:{id}` | `STRING` | `300s` | In-flight concurrency counter (Key, Team, Org scopes). |
| `gw:spend:{org:<id>}:{scope}:{id}` | `STRING` | `3600s` | Real-time micro-dollar spend accumulator. |
| `gw:budget:soft_alert:{org:<id>}:{scope}:{id}:{p}` | `STRING` | Cooldown | Soft-budget webhook notification cooldown lock. |
| `gw:dq:{org:<id>}:{rpm..res}:<entity>` | Mixed | Window / TTL | Multi-descriptor quotas and in-flight budget reservations. |
| `gw:dq:{org:<id>}:roll24h:v2:<entity>:buckets` | `HASH` | `90000s` | 288-bucket trailing 24h settled spend + migration holds. |
| `gw:budget:{org:<id>}:{dep,prov}:{id}:{period}` | `STRING` | Period | Per-deployment and per-provider spend window counters. |
| `gw:router:{dep:<id>}:{circuit,cooldown,probe,failures,reqs_1m,fails_1m}` | `STRING` | `30s–300s` | Distributed circuit breaker, cooldown, recovery probe, and error counters. |
| `gw:routing:signals:<sha256>` | `HASH` | `600s` | Adaptive LB signals (`in_flight`, `used_rpm/tpm`, `ewma_latency/ttft`). |
| `gw:affinity:{org:<id>}:{session,resp,pcache}:*` | `STRING` | `1800s` | Sticky deployment affinity pins (sessions, Responses API, prompt prefixes). |
| `gw:router:{semantic,bandit}:{org:<id>}:*` | `HASH` | Cached / Pers. | Semantic PreRouter centroids and Thompson-sampling Beta parameters. |
| `gw:cache:{kv,sem}:{org_tag}:{sha256}` | `STRING` / `HASH` | `3600s` | Direct KV (`redis`) and RediSearch KNN vector (`redis-semantic`) caches. |
| `gw:mcp25:sess:{id}`, `gw:mcp:{mrtr:jti,cache}:*` | `STRING` | `15m` / `300s` | MCP 2025 sessions, single-use MRTR anti-replay JTIs, HMAC tool cache. |
| `gw:events:invalidation`, `gw:a2a:events:{taskID}` | `PUBSUB` | — | Cross-pod L1 cache eviction and A2A Subscribe-First SSE event fanout. |

## Verified TLS 1.2+ & mTLS (`internal/storage/redis_tls.go`)

`BuildRedisTLSConfig` and `BuildRedisUniversalOptions` enforce a minimum of **TLS 1.2** (`tls.VersionTLS12`), honor `rediss://` URLs and explicit `tls_enabled: true`, support custom root CA bundles (`ca_file`) and SNI overrides (`server_name`), and require both client certificate and key (`cert_file` + `key_file`) when mTLS is enabled. Unverified certificate skipping is not offered.

## Neighbors

- **Depends on:** [System Topology](../platform/system-topology.md)
- **Related:** [Rate Limits & Quotas](./rate-limits-and-quotas.md), [Filters & Load Balancing](../routing/filters-and-load-balancing.md), [PreRouter & Aliases](../routing/prerouter-and-aliases.md), [Reliability & Fallbacks](../routing/reliability-and-fallbacks.md), [Response Caching](../routing/response-caching.md), [OIDC & Sessions](../security/oidc-and-sessions.md), [Upstream Auth](../security/upstream-auth.md)
