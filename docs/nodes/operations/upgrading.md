---
id: operations-upgrading
title: Upgrade Checklist, Baseline Cutover, Rolling Budgets & KEK Rotation
kind: operation
hub: operations
summary: Zero-downtime upgrade procedures for the consolidated 0001_initial_schema baseline cutover, rolling_24h bucket cold recovery, multi-replica KEK rotation, and production security invariants.
code_paths:
  - migrations/0001_initial_schema.up.sql
  - migrations/0001_initial_schema.down.sql
  - internal/storage/postgres.go
  - internal/storage/postgres_adopt_baseline.go
  - internal/auth/vault/vault.go
  - internal/ratelimit/limiter.go
tests:
  - internal/storage/postgres_migrations_live_test.go
  - internal/storage/postgres_adopt_baseline_live_test.go
  - internal/storage/postgres_migration_checksum_live_test.go
  - tests/e2e/rolling_budget_recovery_test.go
depends_on:
  - finops-postgres-schema
  - finops-rate-limits-and-quotas
  - security-vault-and-kek-rotation
related:
  - operations-deployment-compose-k8s
  - operations-configuration-overview
  - finops-spend-outbox
rules:
  - AGENTS.md
  - .agents/rules/30-contracts-and-storage.md
skills:
  - goroute-db-migration
  - goroute-verification-gate
source_of_truth:
  - internal/storage/postgres.go
  - CHANGELOG.md
---

# Upgrade Checklist, Baseline Cutover, Rolling Budgets & KEK Rotation

Always back up PostgreSQL before migrations and roll replicas in lockstep with schema updates. For pre-consolidation release history, see [CHANGELOG.md](../../../CHANGELOG.md).

## 1. Consolidated `0001_initial_schema` Baseline Cutover

Pre-consolidation migrations were collapsed into one schema- and seed-equivalent reversible baseline (`migrations/0001_initial_schema.{up,down}.sql`, 51 tables):

- **Fresh DBs:** `ai-gateway migrate` applies `0001_initial_schema.up.sql` and records its SHA-256 checksum.
- **Consolidated DBs:** Checksums verify cleanly and `0002+` migrations apply normally.
- **Legacy DBs:** Startup fails fast with `storage.ErrLegacyPreConsolidationSchema` so unverified schemas are never mutated.

### Cutting Over a Pre-Consolidation Database

1. Apply all migrations through `v0.4.0` (`0057_pricing_uniqueness_and_ledger_indexes.up.sql`) with the prior binary.
2. Take a verified `pg_dump` or storage snapshot.
3. Run a non-mutating dry-run with the new binary:
   ```bash
   ai-gateway migrate --adopt-baseline --dry-run -config /etc/goroute/config.yaml
   ```
   Verifies `v0.4.0`, simulates the 16-shard `outbox_capacity_gauges` / `gauge_shard` bridge (preserving `pending_count` on `shard_id = 0`), checks table/column/PK/index/seed equivalence against `0001_initial_schema.up.sql` inside a rolled-back savepoint (falling back to the static manifest if the role lacks `CREATE SCHEMA`), and rolls back with zero writes.
4. Execute the atomic advisory-locked cutover:
   ```bash
   ai-gateway migrate --adopt-baseline -config /etc/goroute/config.yaml
   ```
   Re-runs are idempotent (`already_consolidated=true`).
5. Confirm `ai-gateway migrate --dry-run -config /etc/goroute/config.yaml` exits `0` before rolling replicas. Both `migrate` and `--adopt-baseline` enforce non-dev PostgreSQL TLS (`sslmode=verify-full` or `verify-ca`) unless `storage.allow_insecure_postgres_tls: true`.

## 2. Rolling-24h Budget Recovery & Multi-Replica Behavior

- `rolling_24h` aggregates settled spend across at most **288 five-minute Hash buckets** (`gw:dq:{org:<id>}:roll24h:v2:<entity>:buckets`); legacy ZSET keys expire naturally.
- On cold Redis (`ROLLING_WINDOW_COLD`), `AcquireDescriptors` hydrates trailing 24h settled spend from `spend_logs` (5-min buckets) and fails closed with `503 quota_policy_unavailable` on error.
- Multi-replica Postgres clusters running `/v1/files` or `/v1/batches` require shared `ReadWriteMany` storage at `server.file_storage_dir` (Helm `filesStorage.enabled: true`).

## 3. Zero-Downtime Master KEK Rotation Runbook

1. Stage the new primary KEK with the retiring key in `auth.previous_master_encryption_keys` (`GATEWAY_PREVIOUS_MASTER_ENCRYPTION_KEYS`) until all replicas publish heartbeats in `goroute:kek:heartbeats`.
2. Call `POST /admin/v1/security/rotate-kek`: `RotateKEKsTransactionally` atomically re-wraps provider credentials, MCP static headers, A2A agents, guardrail secrets, and `virtual_keys.staged_key_dek`, updating `kek_state`.
3. Roll pods onto the new primary `auth.master_encryption_key`, verify `gateway.vault.decrypt_failures == 0` and `gateway.vault.legacy_aad_fallback == 0`, then remove the retired key from `previous_master_encryption_keys`.

## 4. Production Verification Checklist & Release Notes

- **Upgrading from `v0.6.0` to `v0.7.0`:** Drop-in upgrade with zero new SQL migrations (`migrations/0001_initial_schema.{up,down}.sql` is unchanged). Containers auto-tune `GOMEMLIMIT` to `85%` of cgroup limits, `LocalBackend` caps resident memory at `cache.max_bytes` (`64 MiB` default), and remote Go SDK consumers can switch to standalone `pkg/gateway/client@v0.7.0`. Operators upgrading from `v0.4.0` use `ai-gateway migrate --adopt-baseline [--dry-run]` (Section 1).
- **Embedded Go SDK (`pkg/gateway`):** `WithDemoMocksIfEnvMissing()` and `ModelEntry.SimulateStatus` were removed in `v0.5.0` so production binaries never import `net/http/httptest`; point test `ModelEntry.APIBase` fields at test-only `httptest.NewServer` instances.
- Confirm `ai-gateway -validate-config` passes (verified PG/Redis TLS, no `prompt_injection_action: "redact"`, explicit `auth_type: "none"` for unauthenticated MCP servers, scoped Helm `NetworkPolicy`).
- Verify `GET /healthz`, `GET /readyz`, `GET /admin/v1/observability/metrics` (OTLP export health + outbox depths `0`), and `gateway.audit.siem.outbox.dead_letter == 0`.

## Neighbors

- **Depends on:** [PostgreSQL Schema](../finops/postgres-schema.md), [Rate Limits & Quotas](../finops/rate-limits-and-quotas.md), [Vault & KEK Rotation](../security/vault-and-kek-rotation.md)
- **Related:** [Deployment (Compose & K8s)](./deployment-compose-k8s.md), [Configuration Overview](./configuration-overview.md), [Spend Outbox](../finops/spend-outbox.md)
