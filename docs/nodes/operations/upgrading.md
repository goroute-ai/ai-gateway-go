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
  - internal/auth/vault/vault.go
  - internal/ratelimit/limiter.go
tests:
  - internal/storage/postgres_migrations_live_test.go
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

Always back up PostgreSQL before running migrations and roll gateway replicas in lockstep with schema updates. For full historical release notes prior to schema consolidation, see [CHANGELOG.md](../../../CHANGELOG.md).

## 1. Consolidated `0001_initial_schema` Baseline Cutover

Historical pre-consolidation migrations were collapsed into one schema- and seed-equivalent reversible baseline pair (`migrations/0001_initial_schema.{up,down}.sql`, 51 tables):

- **Fresh databases:** `ai-gateway migrate` applies `0001_initial_schema.up.sql` and records its SHA-256 checksum automatically.
- **Already-consolidated databases:** Checksums are verified and subsequent `0002+` migrations apply normally.
- **Legacy pre-consolidation databases:** Startup fails fast with `storage.ErrLegacyPreConsolidationSchema` so an unverified schema is never mutated.

### Cutting Over a Pre-Consolidation Database

1. Apply all pre-consolidation migrations up to the final pre-consolidation release using the previous binary.
2. Take a verified `pg_dump` or storage snapshot.
3. Compute the baseline digest: `sha256sum migrations/0001_initial_schema.up.sql`.
4. Atomically update `schema_migrations` in one transaction:
   ```sql
   BEGIN;
   DELETE FROM schema_migrations WHERE filename <> '0001_initial_schema.up.sql';
   INSERT INTO schema_migrations (filename, checksum)
   VALUES ('0001_initial_schema.up.sql', '<sha256-of-0001_initial_schema.up.sql>')
   ON CONFLICT (filename) DO UPDATE SET checksum = EXCLUDED.checksum;
   COMMIT;
   ```
5. Verify with `ai-gateway migrate --dry-run -config /etc/goroute/config.yaml` before rolling replicas.

## 2. Rolling-24h Budget Recovery & Multi-Replica Behavior

- `rolling_24h` budgets aggregate settled spend across at most **288 five-minute Hash buckets** (`gw:dq:{org:<id>}:roll24h:v2:<entity>:buckets`). Legacy ZSET keys are no longer read and expire naturally.
- On a cold Redis restart (`ROLLING_WINDOW_COLD`), `AcquireDescriptors` hydrates trailing 24-hour settled spend directly from PostgreSQL `spend_logs` (grouped by 5-minute bucket) and fails closed with `503 quota_policy_unavailable` if hydration fails.
- Multi-replica Postgres clusters running `/v1/files` or `/v1/batches` must mount shared `ReadWriteMany` storage at `server.file_storage_dir` (Helm `filesStorage.enabled: true`).

## 3. Zero-Downtime Master KEK Rotation Runbook

1. Stage the new primary KEK alongside the retiring key in `auth.previous_master_encryption_keys` (`GATEWAY_PREVIOUS_MASTER_ENCRYPTION_KEYS`) and wait for all replicas to publish heartbeats in `goroute:kek:heartbeats`.
2. Call `POST /admin/v1/security/rotate-kek`: `RotateKEKsTransactionally` atomically re-wraps provider credentials, MCP static headers, A2A agents, guardrail secrets, and `virtual_keys.staged_key_dek` inside PostgreSQL and updates `kek_state`.
3. Roll all pods onto the new primary `auth.master_encryption_key`, verify `gateway.vault.decrypt_failures == 0` and `gateway.vault.legacy_aad_fallback == 0`, then remove the retired key from `previous_master_encryption_keys`.

## 4. Production Verification Checklist & `v0.5.0` SDK Note

- **Embedded Go SDK (`pkg/gateway`):** `WithDemoMocksIfEnvMissing()` and `ModelEntry.SimulateStatus` were removed in `v0.5.0` so production binaries never import `net/http/httptest`; point test `ModelEntry.APIBase` fields at test-only `httptest.NewServer` instances instead.
- Confirm `ai-gateway -validate-config` passes (verified PG/Redis TLS, no `prompt_injection_action: "redact"`, explicit `auth_type: "none"` for unauthenticated MCP servers, scoped Helm `NetworkPolicy`).
- Verify `GET /healthz`, `GET /readyz`, `GET /admin/v1/observability/metrics` (OTLP export health + outbox depths `0`), and `gateway.audit.siem.outbox.dead_letter == 0`.

## Neighbors

- **Depends on:** [PostgreSQL Schema](../finops/postgres-schema.md), [Rate Limits & Quotas](../finops/rate-limits-and-quotas.md), [Vault & KEK Rotation](../security/vault-and-kek-rotation.md)
- **Related:** [Deployment (Compose & K8s)](./deployment-compose-k8s.md), [Configuration Overview](./configuration-overview.md), [Spend Outbox](../finops/spend-outbox.md)
