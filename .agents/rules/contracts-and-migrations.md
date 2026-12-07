---
trigger: glob
globs: "docs/openapi/**, docs/specs/**, migrations/**, internal/storage/**, internal/ratelimit/**"
description: "OpenAPI 3.1 contract parity, 5-release MCP YAML codegen, SQL migration safety, and Redis Cluster slot rules."
---

# Contracts, Migrations & Storage Rules

- **OpenAPI & Protocol Contract Parity**:
  - Treat `docs/openapi/gateway.openapi.yaml` (`124` paths: `27` `/v1`, `84` `/admin/v1`, `9` `/auth`, `4` provider aliases), provider specs (`docs/openapi/*.openapi.yaml`), and `docs/specs/mcp/*/schema.yaml` (`2024-11-05`..`2026-07-28`) as authoritative contracts.
  - Always run `make specgen` after contract or route changes and verify `git diff --exit-code -- internal/openapi/ internal/mcp/spec/` once regenerated artifacts are committed.
  - Keep `/v1` routes inline inside `r.Route("/v1", ...)` in `internal/server/server.go` so `cmd/specgen/routes.go` AST parity checks continue to resolve `/v1` (incl. `/v1/self`, `/v1/goroute/mcp`), `/admin/v1`, `/auth`, `/openai/v1`, and `/anthropic/v1`.
  - Never expose internal server `storage_path` on `/v1/files` (`FileObject`) or return raw PostgreSQL/Redis driver errors in HTTP responses.
- **PostgreSQL Migrations (consolidated baseline `migrations/0001_initial_schema.{up,down}.sql`)**:
  - Every new schema change requires paired forward (`NNNN_name.up.sql`) and rollback (`NNNN_name.down.sql`) files using idempotent DDL (`IF NOT EXISTS` / `IF EXISTS`) where safe, with zero explicit `BEGIN;`/`COMMIT;` wrappers.
  - Never modify or renumber existing applied migrations (including `0001_initial_schema`); add `0002_<name>.{up,down}.sql` and upward.
  - Preserve `users` uniqueness guarantees (`idx_users_org_lower_email`, `idx_users_org_issuer_subject`, `idx_users_org_scim_external_id`) and pre-consolidation safety (`ErrLegacyPreConsolidationSchema`).
  - Keep `internal/storage/memory*.go` (`memory.go`, `memory_*.go`, `quota_scopes_memory.go`) and `internal/storage/postgres*.go` (`postgres.go`, `postgres_*.go`, `quota_scopes_postgres.go`, `redis_tls.go`) behavior aligned across every `Repository` method change, using parameterized queries exclusively.
- **Redis Cluster Hash Slots, Outboxes & Rolling Budgets**:
  - Preserve `{org:<orgID>}` hash tags on all Redis keys accessed together inside multi-key Lua scripts (`internal/ratelimit/scripts/*.lua`).
  - Preserve durable spend delivery (`spend_event_outbox` + 16-shard `outbox_capacity_gauges`), durable stream accounting (`stream_accounting_sessions`), quota reservation recovery (`quota_recovery_operations`), durable leased SIEM audit outbox (`audit_siem_outbox`) and batch workers, idempotent reconciliation, upper-bound budget reservations, lease renewal, and 288-bucket 5-minute `rolling_24h` Redis Hash (`roll24h:v2`) cold recovery from PostgreSQL (`503 quota_policy_unavailable` on history load failure).
- **Database & Redis TLS**: Require certificate-verifying TLS (`sslmode=verify-full` or `verify-ca`) for non-dev PostgreSQL (unless `storage.allow_insecure_postgres_tls: true`) and unconditionally when `storage.rds_iam.enabled` is true; require TLS (`rediss://` or `redis_tls.enabled: true`) for both `storage` and dedicated `cache` Redis in non-dev environments (unless `allow_insecure_redis_tls: true`).
