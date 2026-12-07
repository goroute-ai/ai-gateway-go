---
id: finops-and-storage
title: FinOps Accounting, Quotas & Storage Engines
kind: hub
summary: Exact 64-bit integer micro-dollar accounting, Redis Cluster Lua rate limits and rolling budgets, durable spend/SIEM/batch outboxes, consolidated PostgreSQL schema, and Redis keyspace.
children:
  - finops-microdollar-accounting
  - finops-rate-limits-and-quotas
  - finops-spend-outbox
  - finops-siem-and-batch-outboxes
  - finops-postgres-schema
  - finops-redis-keyspace
---

# FinOps & Storage Hub

Exact micro-dollar cost accounting, distributed quota enforcement, transactional outbox pipelines, PostgreSQL schema, and Redis keyspace layout.

## Nodes

| Node | Kind | Covers |
| --- | --- | --- |
| [Micro-Dollar Accounting](../nodes/finops/microdollar-accounting.md) | architecture | `int64` micro-dollars (`$1 = 1,000,000 µ$`), pico-dollar math, modality estimators, append-only pricing history |
| [Rate Limits & Quotas](../nodes/finops/rate-limits-and-quotas.md) | architecture | Redis Cluster `{org:<id>}` Lua slots, descriptor quotas, `roll24h:v2` 288-bucket recovery, pre-flight tokenizer |
| [Spend Outbox](../nodes/finops/spend-outbox.md) | architecture | `spend_event_outbox`, 16-shard `outbox_capacity_gauges`, atomic CTE releases, EPQ reservation, DLQ |
| [SIEM & Batch Outboxes](../nodes/finops/siem-and-batch-outboxes.md) | architecture | `audit_siem_outbox`, `stream_accounting_sessions` crash recovery, `quota_recovery_operations`, batch leases |
| [PostgreSQL Schema](../nodes/finops/postgres-schema.md) | reference | Consolidated `0001_initial_schema` baseline, SHA-256 verification, legacy schema guard, 51 domain tables |
| [Redis Keyspace](../nodes/finops/redis-keyspace.md) | reference | Key prefixes, TTLs, hash tags, auth invalidation epochs, and verified TLS settings |

## Cross-Hub Links

- Back to [Knowledge Graph Root](../README.md)
- Related hubs: [Platform](./platform.md) · [Routing & Providers](./routing-and-providers.md) · [Operations](./operations.md)
