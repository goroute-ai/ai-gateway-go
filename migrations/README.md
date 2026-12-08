# PostgreSQL Migrations

This directory contains the ordered, embedded PostgreSQL schema migrations for
GoRoute AI Gateway. The gateway applies `*.up.sql` files in lexical order and
records each applied filename (along with its SHA-256 checksum) in
`schema_migrations`.

## Consolidated Baseline

Historical migrations `0001` through `0058` have been consolidated into a single
reversible baseline pair:

- `0001_initial_schema.up.sql` — creates all 51 PostgreSQL 16 application tables,
  constraints, indexes, and idempotent baseline seed rows (`mcp_runtime_settings`,
  16-shard `outbox_capacity_gauges`, and 10 baseline `global_models` rows).
- `0001_initial_schema.down.sql` — drops all 51 application tables in reverse
  dependency order.

If `schema_migrations` already contains pre-consolidation filenames (such as
`0001_init_schema.up.sql`) without `0001_initial_schema.up.sql`, the migration
runner fails fast with `storage.ErrLegacyPreConsolidationSchema`. Cut over a
`v0.4.0` (`0057`) database with `ai-gateway migrate --adopt-baseline --dry-run`
followed by `ai-gateway migrate --adopt-baseline`, which atomically bridges the
16-shard `outbox_capacity_gauges` delta if needed, verifies full schema and seed
equivalence against `0001_initial_schema.up.sql`, and rewrites `schema_migrations`.
See [`docs/nodes/operations/upgrading.md`](../docs/nodes/operations/upgrading.md)
for the complete cutover runbook.

## Numbering rules

- Migration numbers are monotonically increasing four-digit prefixes starting
  from the consolidated baseline (`0001_initial_schema`, next new migration
  `0002_<descriptive_snake_case_name>.up.sql`).
- Never renumber, rewrite, or delete a migration that has shipped on `main`.
  Add a new migration instead.
- **100% of migrations** must include a paired `.down.sql` rollback file.
  `TestMigrationPairParity` (`internal/storage/migrations_parity_test.go`)
  enforces strict `.up.sql` / `.down.sql` pairing with zero exceptions.

## Transaction conventions

- Neither `.up.sql` nor `.down.sql` files may contain `BEGIN;` or `COMMIT;`.
  The migration runner (`RunMigrationsDir` / `RunMigrationsFS`) opens a
  transaction around each forward migration, and callers control rollback
  transaction boundaries. Wrapping again creates nested transaction semantics
  that behave differently across drivers.
- Use idempotent DDL where safe (`CREATE ... IF NOT EXISTS`,
  `ADD COLUMN IF NOT EXISTS`, `DROP ... IF EXISTS`).
- Financial columns **must** use `BIGINT` micro-dollars (`*_micros`), never
  floating-point or `NUMERIC` types.
- When a rollback tightens a constraint or could lose data, add a
  table-locked preflight check that fails with diagnostic detail instead of
  silently discarding rows.

## Verification

- Unit parity and transaction-convention checks:
  `go test -race -count=1 ./internal/storage -run TestMigrationPairParity`
- Full forward/rollback lifecycle and legacy-guard checks against PostgreSQL:
  `make test-postgres` (auto-provisions Docker PostgreSQL 16 + Redis 8 via
  `scripts/with-live-deps.sh` if not already running, or reuses
  `GATEWAY_POSTGRES_DSN`; see [`docs/nodes/operations/testing-tiers.md`](../docs/nodes/operations/testing-tiers.md)).
