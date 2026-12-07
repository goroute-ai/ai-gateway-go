---
id: operations-config-runtime-reference
title: Runtime Configuration Reference (router, finops, rate_limit, cache, protocols)
kind: reference
hub: operations
summary: Curated YAML and environment reference for router, providers, rate_limit, finops, cache, guardrails, mcp, a2a, orchestrator, realtime, and batch sections; see configs/config.example.yaml for the complete annotated template.
code_paths:
  - configs/config.example.yaml
  - internal/config/types_router.go
  - internal/config/types_finops.go
  - internal/config/types_protocols.go
tests:
  - internal/config/orchestrator_config_test.go
  - internal/config/batch_storage_validation_test.go
  - internal/config/config_test.go
depends_on:
  - operations-configuration-overview
related:
  - operations-config-core-reference
  - routing-prerouter-and-aliases
  - routing-reliability-and-fallbacks
  - routing-response-caching
  - finops-rate-limits-and-quotas
  - protocols-tool-orchestrator
rules:
  - AGENTS.md
  - .agents/rules/10-go-architecture.md
skills:
  - goroute-navigate
source_of_truth:
  - configs/config.example.yaml
  - internal/config/types_router.go
  - internal/config/types_finops.go
  - internal/config/types_protocols.go
---

# Runtime Configuration Reference (`router`, `finops`, `rate_limit`, `cache`, Protocols)

See [configs/config.example.yaml](../../../configs/config.example.yaml) for full inline examples and `model_list` declarations.

## `router` & `providers`

| YAML Path | Default / Options | Purpose |
| --- | --- | --- |
| `router.pre_router_mode`, `default_{fast,reasoning,coding}_alias` | `""` (`heuristic`/`semantic`/`quality`/`adaptive`) | Stage 0 intent routing & smart alias targets |
| `router.default_max_retries`, `{base,max}_retry_delay`, `retry_policy` | `2`, `50ms`–`2s` | Error-class retry budgets and backoff |
| `router.default_cooldown`, `failure_{window,threshold}`, `cooldown_policy` | `60s`, `30s`, `3` | Adaptive circuit-breaker cooldowns |
| `router.max_fallback_depth`, `default_fallbacks`, `fallback_on_*` | `16`, `[]`, `false` | Bounded inter-group fallbacks (saturation/unsupported) |
| `router.hedge_delay_ms`, `max_hedge_concurrency`, `min_hedge_delay_ms` | `0`, `2`, `250` | Staggered hedged racing (`allow_client_hedge_override: false`) |
| `router.scheduler.*`, `router.priority_capacity.*` | `enabled: false`, `max_queue_depth: 256`, `saturation_threshold: 0.85` | Priority queueing & PTU capacity borrowing |
| `router.routing_snapshot_ttl`, `provider_budgets`, `session_affinity_ttl` | `10s`, `{}`, `30m` | Snapshot TTL, provider caps, sticky & `prompt_cache_affinity` |
| `router.enable_mid_stream_continuation`, `max_stream_continuations` | `false`, `1` | Mid-stream SSE continuation recovery |
| `providers.{request,response_header,stream_first_token,stream_idle,stream_total}_timeout` | `2m`, `2m`, `0s`, `2m`, `0s` | Non-streaming and streaming upstream timeouts |
| `providers.require_stream_done`, `max_idle_conns{,_per_host}`, `max_conns_per_host` | `false`, `256`/`64`, `256` | Strict `[DONE]` enforcement & HTTP pool caps |

## `rate_limit`, `finops` & `cache`

| YAML Path | Default / Options | Purpose |
| --- | --- | --- |
| `rate_limit.{enabled,fallback_to_local_on_outage,quota_recovery_mode}` | `true`, `false`, `"multi_stage"` | Fail-closed Redis quotas & journal (`off`/`multi_stage`/`all`) |
| `rate_limit.{window_seconds,concurrency_ttl_sec,redis_timeout}` | `60`, `300`, `50ms` | Sliding window, lease TTL, Redis Lua timeout |
| `rate_limit.global_{rpm_limit,tpm_limit,max_concurrent}` | `0` (unlimited) | Cluster-wide global ingress ceilings |
| `finops.{channel_buffer_size,batch_size,flush_interval,worker_count}` | `16384`, `250`, `500ms`, `4` | Spend outbox capacity & async batch flushing |
| `finops.{spend_log_retention_days,max_summary_window_days}` | `90`, `90` | Batched pruning (`0` = keep forever) & summary clamp |
| `finops.{soft_budget_webhook_url,budget_exceeded_throttle_pct,attested_zero_cost_admission}` | `""`, `0.10`, `"allow"` | Soft alerts, probabilistic throttling, `$0` attested models |
| `cache.{enabled,type,default_ttl,max_entries,max_item_bytes}` | `true`, `"local"` (`redis`/`redis-semantic`), `1h`, `4096`, `1 MiB` | Single-backend cache (`excluded_call_types: ["embedding"]`) |
| `cache.semantic.{embedding_model,similarity_threshold,vector_algorithm,max_messages}` | `0.90`, `"HNSW"`/`"FLAT"`, `4` | RediSearch cosine vector cache (optional `cache.redis_*`) |

## `guardrails`, `mcp`, `a2a`, `orchestrator`, `realtime`, `batch`, `discovery`

| YAML Path | Default / Options | Purpose |
| --- | --- | --- |
| `guardrails.definitions` | `[]` | `generic_http` / `openai_moderation` drivers (`timeout_ms`, `fail_open`, `precedence`) |
| `mcp.{enabled,allow_stdio_servers,enable_session_compat_2025,max_payload_bytes,max_batch_size}` | `true`, `false`, `true`, `10 MiB`, `50` | Multi-release MCP Hub limits (`session_ttl_2025: 15m`) |
| `a2a.{enabled,max_task_lifespan,stream_buffer_capacity,stream_idle_timeout,max_push_retries}` | `true`, `24h`, `256`, `120s`, `5` | A2A v1.0 task lifecycle, SSE bounds & JWS signing |
| `orchestrator.max_spend_micros` | `0` (`GATEWAY_ORCHESTRATOR_MAX_SPEND_MICROS`) | Per-loop integer micro-dollar spend cap |
| `realtime.{max_session_duration,idle_timeout,write_timeout,ping_interval}` | `30m`, `5m`, `10s`, `30s` | `/v1/realtime` WebSocket lifecycle bounds |
| `batch.{durable_workers,worker_count,max_concurrent_per_org,lease_duration,max_output_bytes}` | `true`, `4`, `2`, `60s`, `128 MiB` | Leased multi-replica batch worker pool |
| `discovery.{enabled,sync_interval,auto_approve}` | `true`, `6h`, `false` | Background provider model discovery |

## Neighbors

- **Depends on:** [Configuration Overview](./configuration-overview.md)
- **Related:** [Core Config Reference](./config-core-reference.md), [PreRouter & Aliases](../routing/prerouter-and-aliases.md), [Reliability & Fallbacks](../routing/reliability-and-fallbacks.md), [Response Caching](../routing/response-caching.md), [Rate Limits & Quotas](../finops/rate-limits-and-quotas.md), [Tool Orchestrator](../protocols/tool-orchestrator.md)
