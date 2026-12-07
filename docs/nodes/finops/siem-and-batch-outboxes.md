---
id: finops-siem-and-batch-outboxes
title: SIEM Outbox, Stream Crash Recovery, Quota Journal & Batch/Files
kind: architecture
hub: finops-and-storage
summary: Durable audit_siem_outbox with HMAC webhooks, stream_accounting_sessions crash recovery, quota_recovery_operations compensation, leased batch workers, and tenant file quotas.
code_paths:
  - internal/audit/siem_sink.go
  - internal/audit/retention.go
  - internal/audit/key_rotation_sinks.go
  - internal/storage/postgres_audit_siem_outbox.go
  - internal/storage/memory_audit_siem_outbox.go
  - internal/storage/postgres_stream_accounting.go
  - internal/storage/postgres_quota_recovery.go
  - internal/storage/postgres_batch_jobs.go
  - internal/batches/service.go
  - internal/batches/processor.go
  - internal/batches/worker_pool.go
  - internal/files/service.go
tests:
  - internal/audit/audit_test.go
  - internal/storage/audit_siem_outbox_test.go
  - internal/storage/postgres_audit_siem_outbox_live_test.go
  - internal/storage/postgres_stream_accounting_live_test.go
  - internal/storage/postgres_quota_recovery_live_test.go
  - internal/batches/service_test.go
  - internal/files/service_test.go
depends_on:
  - finops-postgres-schema
  - finops-spend-outbox
related:
  - finops-rate-limits-and-quotas
  - security-rbac-and-capabilities
  - security-ssrf-and-redaction
rules:
  - .agents/rules/00-core-invariants.md
  - .agents/rules/30-contracts-and-storage.md
skills:
  - goroute-db-migration
  - goroute-go-review
source_of_truth:
  - internal/audit/siem_sink.go
  - internal/storage/postgres_audit_siem_outbox.go
  - internal/batches/worker_pool.go
  - internal/files/service.go
---

# SIEM Outbox, Stream Crash Recovery, Quota Journal & Batch/Files

Alongside the spend outbox, GoRoute uses four durable PostgreSQL transactional journals and worker subsystems to preserve auditability, streaming billing, quota consistency, and asynchronous batch execution across pod restarts.

## Durable Audit SIEM Outbox (`internal/audit/siem_sink.go`, `audit_siem_outbox`)

- **Shared 16-Shard Capacity Gauges:** Enqueues redacted copies of administrative `audit_logs` into `audit_siem_outbox` keyed by `idempotency_key`, reserving capacity on `outbox_capacity_gauges` (`outbox_name = 'audit_siem'`, `shard_id 0..15`) and returning `ErrAuditSIEMOutboxCapacity` when full.
- **SSRF-Protected HMAC Delivery:** `SIEMSink` claims leased batches (`ClaimAuditSIEMOutboxBatch`, default batch `50`, flush `5s`) and posts JSON payloads through `internal/security/network` with optional HMAC-SHA256 signing and exponential backoff with jitter.
- **Retention (`internal/audit/retention.go`):** Periodic pruning purges expired `audit_logs`, delivered SIEM rows, and ledger rows according to retention policies.

## Streaming Crash Recovery (`stream_accounting_sessions`)

Long-running SSE streams cannot rely solely on in-memory defer blocks if a pod crashes mid-response:
- **Lifecycle:** `StartStreamAccounting` inserts a `request_started` row capturing `(request_id, org_id, team_id, user_id, virtual_key_id, endpoint, candidate_deployment_ids, reservation_tokens)`. `UpdateStreamAccounting` updates winning deployment and streaming usage; settlement marks `settled_at`, `cost_micros`, and `settlement_id`.
- **Crash Sweep:** Background recovery identifies stale `request_started` rows whose pods vanished, settles conservative `recovered_estimated_micros` into the spend pipeline, and releases leaked Redis reservations.

## Durable Quota Compensation Journal (`quota_recovery_operations`)

Configured via `quota_recovery_mode` (`off`, `multi_stage`, `all` in `internal/ratelimit/recovery.go`):
- Journals multi-stage Redis quota admissions before dispatch so failed rollbacks or partial Redis outages are replayed asynchronously by the background recovery worker until compensated cleanly.
- Periodic pruning deletes completed operations after retention to bound table growth.

## Leased Batch Workers & Tenant File Quotas (`internal/batches/`, `internal/files/`)

- **Asynchronous Batches (`batches` table, `WorkerPool`):** `WorkerPool` runs bounded leased workers per replica polling every `500ms`. Replicas that accepted the HTTP request attach local `JobOverride` state; failover replicas reconstruct tenant identity and input files directly from durable storage and lease records, enforcing batch token limits via `batch_enqueued_{acquire,release}.lua`.
- **Tenant File Assets (`files` table, `files.Service`):** Stores tenant-scoped uploads on local disk (`0700` dir / `0600` files) with path-containment validation (`ErrInvalidStoragePath`), `512 MiB` single-file cap (`MaxUploadBytes`), `32 MiB` multipart memory buffer, per-org persisted + in-flight byte quotas (`ErrStorageQuotaExceeded`), upload concurrency semaphores, and active-batch deletion guards.

## Neighbors

- **Depends on:** [PostgreSQL Schema](./postgres-schema.md), [Spend Outbox](./spend-outbox.md)
- **Related:** [Rate Limits & Quotas](./rate-limits-and-quotas.md), [RBAC & Capabilities](../security/rbac-and-capabilities.md), [SSRF & Redaction](../security/ssrf-and-redaction.md)
