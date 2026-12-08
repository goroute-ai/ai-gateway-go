---
id: finops-spend-outbox
title: Durable Spend Outbox & 16-Shard Capacity Gauges
kind: architecture
hub: finops-and-storage
summary: Transactional spend_event_outbox persistence, 16-shard outbox_capacity_gauges, EvalPlanQual reservation, atomic CTE shard releases, reconciliation, and poison DLQ quarantine.
code_paths:
  - internal/finops/spend_worker.go
  - internal/storage/postgres_spend_audit.go
  - internal/storage/memory_spend_audit.go
  - migrations/0001_initial_schema.up.sql
tests:
  - internal/finops/spend_outbox_bounds_test.go
  - internal/finops/spend_worker_backpressure_test.go
  - internal/finops/spend_worker_shutdown_test.go
  - internal/server/semantic_cache_spend_test.go
  - internal/storage/outbox_shard_test.go
  - internal/storage/postgres_spend_outbox_live_test.go
  - tests/prod-docker/verification_crash_outbox_test.go
depends_on:
  - finops-postgres-schema
  - finops-microdollar-accounting
related:
  - finops-siem-and-batch-outboxes
  - finops-rate-limits-and-quotas
  - platform-request-lifecycle
  - routing-response-caching
  - operations-postgresql-tuning
rules:
  - AGENTS.md
  - .agents/rules/30-contracts-and-storage.md
skills:
  - goroute-db-migration
  - goroute-go-review
source_of_truth:
  - internal/storage/postgres_spend_audit.go
  - internal/finops/spend_worker.go
---

# Durable Spend Outbox & 16-Shard Capacity Gauges

`finops.SpendWorker` decouples `/v1/*` request latency from batched PostgreSQL ledger writes without losing billing events on process crashes. Every inference response commits its `SpendEvent` to `spend_event_outbox` before response cache publication, and background workers drain batches into `spend_logs` and Redis spend accumulators (`250` events or `500 ms` default flush).

## 16-Shard `outbox_capacity_gauges` & EPQ Reservation

Under high concurrency, updating a single capacity counter row creates severe lock contention across PostgreSQL transactions. GoRoute shards cluster-wide capacity accounting across **16 deterministic rows** in `outbox_capacity_gauges` (`PRIMARY KEY (outbox_name, shard_id)` for `'spend'` and `'audit_siem'`, `shard_id` `0..15`):

- **Shard Routing (`outboxShardForEvent`):** Computes `FNV-1a(event_id) % 16` and stores `gauge_shard SMALLINT` directly on each `spend_event_outbox` row. When a strict low bound (`0 < limit < 16`) is configured, routing pins to shard `0` so exact low-capacity tests serialize with zero overshoot.
- **Bounded Enqueue (`EnqueueSpendEventBounded`):** Inside one transaction:
  1. `INSERT INTO spend_event_outbox (id, payload_json, gauge_shard) ... ON CONFLICT (id) DO NOTHING` (so already-durable duplicate IDs succeed idempotently even at capacity).
  2. Executes `reserveSpendOutboxCapacitySQL`, updating only `shard_id = $1` while checking `pending_count + SUM(other 15 shards) < $2`. PostgreSQL's `READ COMMITTED` EvalPlanQual (EPQ) re-evaluates the single locked shard row without serializing unrelated shards.
  3. On `pgx.ErrNoRows`, rolls back the insert and returns `ErrSpendOutboxCapacity` (surfaced by `SpendWorker.Record` as `ErrOutboxBackpressure`).

## Atomic CTE Shard Releases & Deadlock Avoidance

Workers claim rows via `FOR UPDATE SKIP LOCKED` (`ClaimSpendEvents`, lease-based retry recovery). Every terminal state transition (`MarkSpendEventsDelivered`, `RetrySpendEvent` exhaustion, or poison quarantine) releases capacity in a single atomic statement:

```sql
WITH released AS (
    UPDATE spend_event_outbox SET status = 'delivered', locked_at = NULL, updated_at = NOW()
    WHERE id = ANY($1) AND status IN ('pending', 'processing')
    RETURNING gauge_shard
),
agg AS (
    SELECT gauge_shard, COUNT(*) AS cnt FROM released
    GROUP BY gauge_shard ORDER BY gauge_shard
)
UPDATE outbox_capacity_gauges g
SET pending_count = GREATEST(g.pending_count - agg.cnt, 0), updated_at = NOW()
FROM agg WHERE g.outbox_name = 'spend' AND g.shard_id = agg.gauge_shard;
```

Sorting `agg` by `ORDER BY gauge_shard` enforces a strict ascending lock order across concurrent workers, preventing deadlocks while keeping `pending_count` exact.

## Reconciliation, Poison Quarantine & Graceful Shutdown

- **Drift Reconciliation (`ReconcileSpendOutboxCapacity`):** Recomputes all 16 shard rows atomically from `spend_event_outbox WHERE status IN ('pending', 'processing')` so unbounded writes or restarts never leave admission permanently skewed.
- **Poison Row DLQ:** Undecodable `payload_json` rows discovered during `ClaimSpendEvents` are quarantined individually to `status = 'dead_letter'` (decrementing their `gauge_shard` and invoking `SetSpendOutboxPoisonObserver`) so healthy co-claimed rows still drain.
- **Bounded Detached Enqueues:** Synchronous post-response spend enqueues (semantic cache embeddings `5s`, audio TTS `2s`, realtime turns `5s`, and late hedged losers) wrap `context.WithoutCancel(ctx)` with `context.WithTimeout` + `defer cancel()` so client disconnects do not drop billing or hang indefinitely.
- **Ordered Shutdown & Retention:** `GatewayServer.Shutdown` drains hedge losers (`WaitHedgeDrains`) and joins background workers (`waitWorkers`) before calling `SpendWorker.Stop` (which flips `stopping` → `ErrSpendWorkerStopping` and flushes queued rows) and `SoftBudgetNotifier.Wait`. Periodic pruning removes delivered rows past retention (`defaultOutboxRetention = 24h`, batch `1000`).

## Neighbors

- **Depends on:** [PostgreSQL Schema](./postgres-schema.md), [Micro-Dollar Accounting](./microdollar-accounting.md)
- **Related:** [SIEM & Batch Outboxes](./siem-and-batch-outboxes.md), [Rate Limits & Quotas](./rate-limits-and-quotas.md), [Request Lifecycle](../platform/request-lifecycle.md), [Response Caching](../routing/response-caching.md), [PostgreSQL Tuning](../operations/postgresql-tuning.md)
