# PostgreSQL Migrations

This directory contains the ordered, embedded PostgreSQL schema migrations for
GoRoute AI Gateway. The gateway applies `*.up.sql` files in lexical order and
records each applied filename in `schema_migrations`.

## Numbering rules

- Migration numbers are monotonically increasing four-digit prefixes:
  `NNNN_<descriptive_snake_case_name>.up.sql`.
- Never renumber, rewrite, or delete a migration that has shipped on `main`.
  Add a new migration instead.
- Every new migration must include a paired `.down.sql` rollback file.
- `0009` is intentionally unused. Do not create `0009_*` migrations; continue
  from the next free number.
- `0002_add_platform_modules.up.sql` is the sole legacy irreversible exception:
  it shipped before paired down migrations were required and has no `.down.sql`.
  `TestMigrationPairParity` (`internal/storage/migrations_parity_test.go`)
  whitelists exactly this file.

## Transaction conventions

- `.up.sql` files must **not** contain `BEGIN;` or `COMMIT;`. The migration
  runner (`RunMigrationsDir`) already opens a transaction around each forward
  migration. Wrapping again creates nested transaction semantics that behave
  differently across drivers.
- `.down.sql` files must wrap their statements in `BEGIN; ... COMMIT;` so a
  failed rollback leaves the schema untouched.
- Use idempotent DDL where safe (`CREATE ... IF NOT EXISTS`,
  `ADD COLUMN IF NOT EXISTS`, `DROP ... IF EXISTS`).
- When a rollback tightens a constraint or could lose data, add a
  transaction-locked preflight check that fails with diagnostic detail instead
  of silently discarding rows. See `0034_auth_quota_reconciliation.down.sql`.

## Verification

- Unit parity and transaction-convention checks:
  `go test -race -count=1 ./internal/storage -run TestMigrationPairParity`
- Full forward/rollback lifecycle against PostgreSQL:
  `make test-postgres` (auto-provisions Docker PostgreSQL 16 + Redis 8 via
  `scripts/with-live-deps.sh` if not already running, or reuses
  `GATEWAY_POSTGRES_DSN`; see [`docs/TESTING.md`](../docs/TESTING.md)).
