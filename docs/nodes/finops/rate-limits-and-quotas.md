---
id: finops-rate-limits-and-quotas
title: Distributed Rate Limiting, Descriptor Quotas & PTU Sharing
kind: architecture
hub: finops-and-storage
summary: Single-roundtrip Redis Cluster Lua scripts pinned to {org:<id>} hash slots, multi-window rolling_24h 288-bucket cold recovery, pre-flight tokenizer, and PTU borrowing.
code_paths:
  - internal/ratelimit/limiter.go
  - internal/ratelimit/descriptors.go
  - internal/ratelimit/recovery.go
  - internal/ratelimit/tokenizer.go
  - internal/ratelimit/batch_enqueued.go
  - internal/ratelimit/scripts/check_descriptors.lua
  - internal/ratelimit/scripts/reconcile_descriptors.lua
  - internal/ratelimit/scripts/renew_descriptors.lua
  - internal/ratelimit/scripts/rollback_descriptors.lua
  - internal/router/priority_capacity.go
tests:
  - internal/ratelimit/limiter_test.go
  - internal/ratelimit/descriptors_test.go
  - internal/ratelimit/redis_cluster_slot_test.go
  - internal/ratelimit/rolling24h_bucket_scale_test.go
  - internal/ratelimit/quota_recovery_lifecycle_test.go
  - internal/ratelimit/limiter_budget_concurrency_test.go
depends_on:
  - platform-request-lifecycle
  - finops-microdollar-accounting
  - finops-redis-keyspace
related:
  - finops-spend-outbox
  - finops-siem-and-batch-outboxes
  - routing-filters-and-load-balancing
  - security-rbac-and-capabilities
rules:
  - .agents/rules/00-core-invariants.md
  - .agents/rules/30-contracts-and-storage.md
skills:
  - goroute-db-migration
  - goroute-go-review
source_of_truth:
  - internal/ratelimit/limiter.go
  - internal/ratelimit/descriptors.go
  - internal/ratelimit/scripts/check_descriptors.lua
---

# Distributed Rate Limiting, Descriptor Quotas & PTU Sharing

`internal/ratelimit.Limiter` enforces RPM, TPM, ITPM, OTPM, TPD, max concurrent in-flight connections, agent-session iterations, and exact `int64` micro-dollar budgets atomically across **Virtual Key**, **Team**, **User**, **Organization**, **End User**, **Tag**, **Model Access Group**, and **Agent Session** scopes, plus per-model `quota_policies` patterns and simultaneous `budget_window_limits`.

## Single-Roundtrip Redis Cluster Lua Scripts

All tenant quota keys embed the `{org:<org_id>}` hash tag so multi-key Lua scripts execute inside a single Redis Cluster hash slot (`redis_cluster_slot_test.go`):

1. **Admission (`check_descriptors.lua`, `check_and_increment.lua`):** Checks an admission receipt key for idempotency on retry; Phase 1 validates cumulative spend plus active in-flight reservations (`res_zset` + `res_sum`) across every descriptor and budget window (`hourly`, `daily`, `weekly`, `monthly`, `rolling_24h`, `never`) including active temporary budget boosts (`temp_budget_increase_micros`); Phase 2 applies increments and reservations atomically only when all descriptors pass.
2. **Streaming Lease Renewal (`renew_descriptors.lua`, `renew_reservation.lua`):** Refreshes concurrency and reservation TTLs during long-running SSE streams.
3. **Post-Response Reconciliation (`reconcile_descriptors.lua`, `reconcile.lua`):** Adjusts TPM/ITPM/OTPM/TPD counters by `ActualTokens - EstimatedTokens`, releases reservation entries, decrements concurrency, and settles integer micro-dollar spend.
4. **Rollback & Batch Enqueue (`rollback_descriptors.lua`, `batch_enqueued_{acquire,release}.lua`):** Reverts reservations cleanly when dispatch fails before upstream invocation or tracks queued batch-job token caps.

## Fail-Closed Availability & `rolling_24h` Cold Recovery

- **Fail-Closed Default (`fallback_to_local_on_outage: false`):** Requests with configured RPM, TPM, concurrency, or budget limits reject with `HTTP 503` (`rate_limiter_unavailable`) if Redis is unreachable so replica-local counters cannot bypass tenant caps. Requests with no configured limits proceed without Redis.
- **`roll24h:v2` 288-Bucket Hash (`rolling24h_bucket_scale_test.go`):** Trailing 24-hour spend aggregates into at most **288 five-minute Redis Hash buckets** (`gw:dq:{org:<org_id>}:roll24h:v2:<entity>:buckets`). On `ROLLING_WINDOW_COLD`, `AcquireDescriptors` loads trailing 24-hour settled spend grouped into 5-minute buckets (plus any unexpired migration `rolling_hold_micros`) from PostgreSQL `spend_logs` and initializes Redis idempotently without disturbing active reservations; repository failures fail closed with `HTTP 503 quota_policy_unavailable`.
- **Recovery Boundary:** PostgreSQL restores persisted settled spend after full Redis state loss; in-flight reservations that existed solely in Redis cannot be reconstructed from historical `spend_logs`.

## Pre-Flight Tokenizer & PTU Capacity Borrowing

- **Pre-Flight Estimation (`tokenizer.go`):** Uses a model-family text heuristic with message/tool framing for chat, embeddings, moderations, TTS, completions, and image prompts; adds a fixed per-image allowance for image generation and `ceil(bytes / 512)` plus prompt framing for audio STT. Returned provider usage is reconciled post-response.
- **PTU Sharing (`internal/router/priority_capacity.go`):** Below `router.priority_capacity.saturation_threshold`, idle Provisioned Throughput Unit capacity is borrowed across teams up to each priority class's `max_borrow_multiple` weighted by `weight` / `priority_rank`; under saturation, each team retains its reserved `reserved_rpm` / `reserved_tpm` floor from `deployment_ptu_shares`.

## Neighbors

- **Depends on:** [Request Lifecycle](../platform/request-lifecycle.md), [Micro-Dollar Accounting](./microdollar-accounting.md), [Redis Keyspace](./redis-keyspace.md)
- **Related:** [Spend Outbox](./spend-outbox.md), [SIEM & Batch Outboxes](./siem-and-batch-outboxes.md), [Filters & Load Balancing](../routing/filters-and-load-balancing.md), [RBAC & Capabilities](../security/rbac-and-capabilities.md)
