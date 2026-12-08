---
trigger: glob
globs: "docs/openapi/**, docs/specs/**, migrations/**, internal/storage/**, internal/ratelimit/**"
description: "OpenAPI 3.1 parity, 5-release MCP codegen, 0001_initial_schema baseline, Memory/Postgres parity, Redis Cluster Lua slots, and TLS."
---

# Contracts, Migrations & Storage

- **OpenAPI & Protocol Parity (`make specgen`)**:
  - `docs/openapi/gateway.openapi.yaml` (`124` paths: `27` `/v1`, `84` `/admin/v1`, `9` `/auth`, `4` provider aliases), provider specs (`docs/openapi/*.openapi.yaml`), and `docs/specs/mcp/*/schema.yaml` (`2024-11-05`..`2026-07-28`) are authoritative contracts.
  - Run `make specgen` after contract/route edits so `internal/openapi/` and `internal/mcp/spec/` stay in sync.
  - Keep `/v1` routes inline inside `r.Route("/v1", ...)` in `internal/server/server.go` so `cmd/specgen/routes.go` AST parity checks resolve all `/v1`, `/admin/v1`, `/auth`, `/openai/v1`, and `/anthropic/v1` endpoints.
  - Never expose `storage_path` on `/v1/files` or leak raw PostgreSQL/Redis driver errors in HTTP responses.
- **PostgreSQL Baseline (`migrations/0001_initial_schema.{up,down}.sql`)**:
  - Never modify/renumber applied migrations; add paired `0002_<name>.{up,down}.sql` upward (`TestMigrationPairParity`), with zero `BEGIN;`/`COMMIT;`, idempotent DDL where safe, and `BIGINT` (`*_micros`) monetary columns.
  - Preserve `users` uniqueness indexes (`idx_users_org_lower_email`, `idx_users_org_issuer_subject`, `idx_users_org_scim_external_id`) and pre-consolidation guard (`ErrLegacyPreConsolidationSchema`).
  - Preserve verified `AdoptBaselineDirOrFS` (`gateway migrate --adopt-baseline [--dry-run]`), its atomic `0057` → `0058` gauge-shard bridge, savepoint `reference_schema_diff` (SQLSTATE `42501` `static_manifest` fallback), and non-mutating `--dry-run`.
- **Memory & Postgres Parity**:
  - Keep `internal/storage/memory*.go` and `internal/storage/postgres*.go` (including `access_entities_*`) behaviorally identical across every `Repository` method; use parameterized SQL only and check every `pgx.Batch` result.
- **Redis Cluster Lua Slots & Outboxes**:
  - Keep all multi-key Redis Lua scripts (`internal/ratelimit/scripts/*.lua`) scoped to `{org:<orgID>}` hash slots.
  - Preserve durable spend delivery (`spend_event_outbox` + 16-shard `outbox_capacity_gauges` + `gauge_shard`), `stream_accounting_sessions`, `quota_recovery_operations`, `audit_siem_outbox`, batch worker leases, idempotent reconciliation, and 288-bucket `roll24h:v2` cold recovery (`503 quota_policy_unavailable` on load failure).
- **Database & Redis TLS**: Enforce certificate-verifying Postgres TLS (`storage.ValidatePostgresDSN`: `verify-full`/`verify-ca`) on **both** server startup and `gateway migrate` in non-dev (unless `storage.allow_insecure_postgres_tls: true`) and unconditionally with `rds_iam.enabled`; require TLS (`rediss://` or `redis_tls.enabled`) for storage and cache Redis in non-dev (unless `allow_insecure_redis_tls: true`).
