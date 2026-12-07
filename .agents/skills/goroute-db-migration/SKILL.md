---
name: goroute-db-migration
description: >-
  Author paired PostgreSQL forward/down SQL migrations, maintain memory and Postgres repository parity, and update Redis Cluster Lua quota scripts safely.
  Use when adding tables or columns, altering internal/storage/ repositories, or changing internal/ratelimit/scripts/*.lua.
  Do not use for HTTP-only or frontend-only tasks.
---

# GoRoute Database Migration & Storage Workflow

## Step 1: Determine Next Migration Number

Inspect existing migrations before creating a new one:

```bash
ls -1 migrations/ | tail -n 10
```

GoRoute uses a single consolidated reversible baseline (`0001_initial_schema.{up,down}.sql`, consolidating historical `0001`–`0058`). Future schema changes start at `0002_<descriptive_name>.{up,down}.sql`. Never edit or renumber already-shipped migrations.

## Step 2: Author Paired Forward & Rollback SQL Files

Create both:
- `migrations/<NNNN>_<descriptive_name>.up.sql`
- `migrations/<NNNN>_<descriptive_name>.down.sql`

Rules:
- **100% pairing**: Every `.up.sql` must have a matching `.down.sql` with zero exceptions (enforced by `TestMigrationPairParity`).
- **Zero explicit `BEGIN;` / `COMMIT;`**: Neither `.up.sql` nor `.down.sql` may contain `BEGIN;` or `COMMIT;` statements; the migration runner manages forward transactions and callers control rollback transactions.
- Use idempotent DDL (`CREATE TABLE IF NOT EXISTS`, `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`, `DROP COLUMN IF EXISTS`) where safe.
- Financial columns **must** use `BIGINT` micro-dollars (`*_micros`), never `DOUBLE PRECISION` or `NUMERIC` floats.
- If a down-migration tightens a unique constraint or could lose data on rollback, add a table-locked preflight check that aborts with diagnostic detail.

## Step 3: Maintain Storage & Redis Parity

1. Update domain structs in `internal/domain/` and repository interfaces in `internal/storage/repository.go`.
2. Update **both** domain-split implementations:
   - `internal/storage/memory.go`, `internal/storage/memory_*.go`, and `internal/storage/quota_scopes_memory.go`
   - `internal/storage/postgres.go`, `internal/storage/postgres_*.go`, and `internal/storage/quota_scopes_postgres.go` (parameterized SQL queries only; batch flushes via `pgx.Batch` with per-statement error checks).
3. If modifying `internal/ratelimit/scripts/*.lua`, keep all multi-key operations scoped inside `{org:<orgID>}` Redis Cluster hash slots.

## Step 4: Verify Migrations & Repositories

Run in-memory tests first:

```bash
go test -race -count=1 ./internal/storage/... ./internal/ratelimit/... ./internal/finops/...
```

When Docker is available, verify the full forward + rollback lifecycle and legacy pre-consolidation guard against live PostgreSQL 16 and Redis 8 (`make test-postgres` auto-provisions and tears down `deployments/docker-compose.test.yml` via `scripts/with-live-deps.sh`, or reuses explicit `GATEWAY_POSTGRES_DSN`/`GATEWAY_REDIS_ADDR` or an active `make test-live-up` stack):

```bash
make test-postgres
```

*(For repeated runs, you can optionally keep containers warm with `make test-live-up` and stop them afterwards with `make test-live-down`.)*

Update `docs/UPGRADING.md` and `docs/CODEBASE_MAP.md` with the new migration entry.
