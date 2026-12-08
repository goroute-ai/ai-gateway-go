---
id: finops-postgres-schema
title: Consolidated PostgreSQL 16 Schema & Migration Guard
kind: reference
hub: finops-and-storage
summary: Reversible 0001_initial_schema.{up,down}.sql baseline across 51 application tables, advisory-locked SHA-256 checksum verification, and ErrLegacyPreConsolidationSchema guard.
code_paths:
  - migrations/0001_initial_schema.up.sql
  - migrations/0001_initial_schema.down.sql
  - migrations/embed.go
  - internal/storage/postgres.go
  - internal/storage/postgres_adopt_baseline.go
  - internal/storage/repository.go
  - internal/storage/dsn.go
  - internal/storage/rds_iam.go
  - internal/storage/pg_errors.go
tests:
  - internal/storage/migrations_parity_test.go
  - internal/storage/postgres_migrations_test.go
  - internal/storage/postgres_migrations_live_test.go
  - internal/storage/postgres_adopt_baseline_live_test.go
  - internal/storage/postgres_migration_checksum_live_test.go
  - internal/storage/conformance_test.go
  - internal/storage/rds_iam_test.go
depends_on:
  - platform-system-topology
related:
  - finops-spend-outbox
  - finops-siem-and-batch-outboxes
  - operations-postgresql-tuning
  - operations-upgrading
  - security-vault-and-kek-rotation
  - security-allowlists-and-scim
rules:
  - AGENTS.md
  - .agents/rules/30-contracts-and-storage.md
skills:
  - goroute-db-migration
  - goroute-navigate
source_of_truth:
  - migrations/0001_initial_schema.up.sql
  - internal/storage/postgres.go
---

# Consolidated PostgreSQL 16 Schema & Migration Guard

GoRoute persists all durable control-plane entities, ledgers, and transactional outboxes in PostgreSQL 16+ via `jackc/pgx/v5` (`internal/storage/postgres.go`), maintaining strict interface parity with `MemoryRepository` (`conformance_test.go`).

## Consolidated `0001_initial_schema` Baseline & Checksums

- **Immutable Baseline:** `migrations/0001_initial_schema.up.sql` and its paired reversible `0001_initial_schema.down.sql` establish all **51** application tables in one deterministic transaction (embedded via `migrations/embed.go`). All future schema changes begin at `0002_<slug>.{up,down}.sql`.
- **Advisory Lock, Dry-Run & SHA-256 Drift Detection (`postgres.go`):** `RunMigrationsDir` acquires a PostgreSQL advisory lock (`schemaMigrationsAdvisoryLockID`), ensures `schema_migrations (filename TEXT PRIMARY KEY, applied_at TIMESTAMPTZ, checksum TEXT)`, and validates the SHA-256 digest of every applied migration against the embedded SQL bytes. Any checksum mismatch halts startup with a migration drift error. Under `MigrationOptions{DryRun: true}`, the runner inspects `to_regclass('schema_migrations')` without executing `CREATE TABLE` or `ALTER TABLE` DDL.
- **Legacy Pre-Consolidation Guard & Verified Adoption (`postgres.go`, `postgres_adopt_baseline.go`):** Before applying `0001_initial_schema.up.sql`, `checkLegacyPreConsolidationSchema` scans `schema_migrations` and fails closed with `storage.ErrLegacyPreConsolidationSchema` if unrecognized pre-consolidation rows exist without `0001_initial_schema.up.sql`. Operators run `ai-gateway migrate --adopt-baseline [--dry-run]` (`AdoptBaselineDirOrFS`), which requires `0057_pricing_uniqueness_and_ledger_indexes.up.sql` (`ErrBaselineAdoptUnsupportedLegacyVersion` / `ErrBaselineAdoptRequiresLegacySchema`), atomically applies the 16-shard `outbox_capacity_gauges` / `gauge_shard` bridge if absent while preserving `shard_id = 0` counts, verifies 51-table structural and seed equivalence against `0001_initial_schema.up.sql` via an isolated savepoint schema (or static-manifest fallback on SQLSTATE `42501`, failing closed with `ErrBaselineSchemaMismatch`), and rewrites `schema_migrations` in one transaction. See [Upgrading](../operations/upgrading.md).
- **Cloud Auth & TLS (`dsn.go`, `rds_iam.go`):** Both runtime startup and `ai-gateway migrate` enforce verified `sslmode=verify-full` / `verify-ca` DSNs via `ValidatePostgresDSN` in non-dev environments and support short-lived AWS RDS IAM authentication tokens.

## 51 Application Tables by Domain

| Domain | Count | Tables |
| --- | --: | --- |
| **Identity, Tenancy & Auth** | 15 | `organizations`, `teams`, `users`, `projects`, `team_memberships`, `virtual_keys`, `virtual_key_deprecated_hashes`, `jwt_key_mappings`, `access_group_rules`, `end_users`, `tags`, `operator_sessions`, `auth_invalidation_events`, `auth_invalidation_cursors`, `kek_state` |
| **Catalog, Credentials & Routing** | 11 | `global_models`, `model_pricing_history`, `org_provider_subscriptions`, `org_model_policies`, `provider_credentials`, `model_groups`, `model_deployments`, `model_access_groups`, `model_access_group_members`, `deployment_ptu_shares`, `priority_classes` |
| **FinOps, Quotas & Recovery** | 7 | `quota_policies`, `budget_window_limits`, `spend_logs`, `stream_accounting_sessions`, `quota_recovery_operations`, `budget_reset_outbox`, `spend_event_outbox` |
| **Guardrails & Audit** | 5 | `guardrail_policies`, `guardrail_definitions`, `audit_logs`, `audit_siem_outbox`, `outbox_capacity_gauges` |
| **MCP Hub** | 5 | `mcp_runtime_settings`, `mcp_servers`, `mcp_tools`, `mcp_toolsets`, `mcp_user_credentials` |
| **A2A v1.0 Protocol** | 6 | `a2a_agents`, `a2a_tasks`, `a2a_task_events`, `a2a_push_notification_configs`, `a2a_outbox_events`, `a2a_stream_publications` |
| **Files & Batches** | 2 | `files`, `batches` |

*(Plus the migration runner's own `schema_migrations` tracking table.)*

## Neighbors

- **Depends on:** [System Topology](../platform/system-topology.md)
- **Related:** [Spend Outbox](./spend-outbox.md), [SIEM & Batch Outboxes](./siem-and-batch-outboxes.md), [PostgreSQL Tuning](../operations/postgresql-tuning.md), [Upgrading](../operations/upgrading.md), [Vault & KEK Rotation](../security/vault-and-kek-rotation.md), [Allowlists & SCIM](../security/allowlists-and-scim.md)
