---
id: operations-postgresql-tuning
title: PostgreSQL 16+ High-Throughput WAL, Autovacuum & Durability Tuning
kind: operation
hub: operations
summary: Production PostgreSQL 16+ WAL compression (lz4), checkpoint sizing, per-table autovacuum and HOT fillfactor for outbox tables, and synchronous_commit durability trade-offs.
code_paths:
  - migrations/0001_initial_schema.up.sql
  - internal/storage/postgres.go
  - internal/storage/postgres_spend_audit.go
  - internal/storage/postgres_audit_siem_outbox.go
tests:
  - internal/storage/postgres_spend_outbox_live_test.go
  - internal/storage/postgres_heap_live_test.go
depends_on:
  - finops-postgres-schema
  - finops-spend-outbox
related:
  - finops-siem-and-batch-outboxes
  - operations-deployment-compose-k8s
  - operations-verification-chaos-dr
rules:
  - .agents/rules/00-core-invariants.md
  - .agents/rules/30-contracts-and-storage.md
skills:
  - goroute-db-migration
source_of_truth:
  - internal/storage/postgres_spend_audit.go
  - migrations/0001_initial_schema.up.sql
---

# PostgreSQL 16+ High-Throughput WAL, Autovacuum & Durability Tuning

Under sustained multi-replica inference traffic, GoRoute writes billable spend and SIEM audit records into `spend_event_outbox` and `audit_siem_outbox` while updating 16 sharded rows per outbox in `outbox_capacity_gauges`. Tuning PostgreSQL 16+ WAL, checkpoints, and per-table autovacuum keeps p95 write latency flat during traffic bursts.

## WAL & Checkpoint Sizing (`postgresql.conf`)

```ini
wal_compression = lz4             # Cuts full-page-write WAL volume and disk I/O with minimal CPU overhead
checkpoint_timeout = 15min        # Spreads dirty-buffer flushes to avoid periodic write stalls
max_wal_size = 4GB                # Prevents premature forced checkpoints (raise to 8GB-16GB on busy clusters)
checkpoint_completion_target = 0.9
```

## Per-Table `autovacuum` & HOT `fillfactor`

Because `spend_event_outbox` and `audit_siem_outbox` undergo rapid `INSERT` -> `UPDATE` (`processing` -> `delivered`) -> `DELETE` churn, aggressive per-table autovacuum keeps dead tuples and partial claim indexes (`idx_spend_event_outbox_pending`, `idx_audit_siem_outbox_claimable`) compact. Setting `fillfactor = 50` on the 32-row `outbox_capacity_gauges` table keeps shard counter increments HOT-update friendly:

```sql
ALTER TABLE spend_event_outbox SET (
    autovacuum_vacuum_scale_factor = 0.01,
    autovacuum_vacuum_threshold = 500,
    autovacuum_analyze_scale_factor = 0.01,
    autovacuum_vacuum_cost_delay = 2
);

ALTER TABLE audit_siem_outbox SET (
    autovacuum_vacuum_scale_factor = 0.01,
    autovacuum_vacuum_threshold = 500,
    autovacuum_analyze_scale_factor = 0.01,
    autovacuum_vacuum_cost_delay = 2
);

ALTER TABLE outbox_capacity_gauges SET (
    fillfactor = 50,
    autovacuum_vacuum_scale_factor = 0.0,
    autovacuum_vacuum_threshold = 200,
    autovacuum_vacuum_cost_delay = 2
);
```

## `synchronous_commit` Durability Trade-Offs

| Setting | Commit Latency | Durability & FinOps RPO | Recommendation |
| --- | --- | --- | --- |
| `on` (default) | Waits for local WAL flush (and sync standby if configured). | **Zero-loss durability:** once `200 OK` returns, `spend_event_outbox` and `audit_logs` survive crash or failover. | **Default** for billing-authoritative and regulated production clusters. |
| `local` | Flushes local primary WAL without waiting for sync standbys. | Survives primary process crash; tail rows may be lost on ungraceful primary hardware failover. | Acceptable when low cross-AZ latency outweighs sync replica RPO=0. |
| `off` | Returns after writing WAL to memory buffers (flushed every `wal_writer_delay`, ~`200ms`). | **Non-zero RPO window:** up to `3 * wal_writer_delay` (~`600ms`) of tail spend/audit rows can be lost on hard DB crash (DB stays consistent). | Use only when latency budgets explicitly permit losing ~`600ms` of tail spend/audit events on crash. |

## Ledger Retention & Optional Partitioning

Batched pruning (`finops.spend_log_retention_days: 90`, `audit.retention_days: 365`, max `5,000` rows per source per tick under an advisory lock) runs automatically by default (`0` disables pruning). Very high-volume clusters needing instant partition drops may adopt declarative monthly range partitioning on `spend_logs(created_at)` and `audit_logs(created_at)` during a maintenance window.

## Neighbors

- **Depends on:** [PostgreSQL Schema](../finops/postgres-schema.md), [Spend Outbox](../finops/spend-outbox.md)
- **Related:** [SIEM & Batch Outboxes](../finops/siem-and-batch-outboxes.md), [Deployment (Compose & K8s)](./deployment-compose-k8s.md), [Verification, Chaos & DR](./verification-chaos-dr.md)
