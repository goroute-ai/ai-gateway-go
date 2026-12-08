---
name: goroute-db-migration
description: >-
  Author paired PostgreSQL forward/down SQL migrations, maintain memory and Postgres repository parity, and update Redis Cluster Lua quota scripts safely.
  Use when adding tables or columns, altering internal/storage/ repositories, or changing internal/ratelimit/scripts/*.lua.
  Do not use for HTTP-only or frontend-only tasks.
---
<!-- Generated from .agents/skills/goroute-db-migration/SKILL.md by make specgen; DO NOT EDIT. -->
# GoRoute Database Migration & Storage Workflow

Follow [`.agents/rules/30-contracts-and-storage.md`](../../rules/30-contracts-and-storage.md) for baseline, micro-dollar, and Redis Cluster hash-slot invariants.

## Step 1: Determine Next Migration Number

```bash
ls -1 migrations/ | tail -n 10
```

`0001_initial_schema.{up,down}.sql` is the immutable consolidated baseline; start new schema changes at `0002_<descriptive_name>.{up,down}.sql`.

## Step 2: Author Paired Forward & Rollback SQL Files

Create both `migrations/<NNNN>_<descriptive_name>.up.sql` and `migrations/<NNNN>_<descriptive_name>.down.sql`:
- Zero explicit `BEGIN;` / `COMMIT;` statements (runner manages transactions).
- Use idempotent DDL (`IF NOT EXISTS` / `IF EXISTS`) where safe.
- Store monetary columns as `BIGINT` micro-dollars (`*_micros`).
- Add a table-locked preflight check in `.down.sql` whenever rollback tightens constraints or could drop data.

## Step 3: Maintain Memory, Postgres & Redis Parity

1. Update domain types in `internal/domain/` and interfaces in `internal/storage/repository.go`.
2. Implement identical behavior across both `internal/storage/memory*.go` and `internal/storage/postgres*.go` (parameterized SQL only; check every `pgx.Batch` result).
3. If editing `internal/ratelimit/scripts/*.lua`, keep all multi-key operations within `{org:<orgID>}` hash slots.

## Step 4: Legacy `v0.4.0` Baseline Cutover

For pre-consolidation `v0.4.0` (`0057`) databases, run verified cutover before standard migrations:

```bash
ai-gateway migrate --adopt-baseline --dry-run
ai-gateway migrate --adopt-baseline
```

`AdoptBaselineDirOrFS` applies the atomic `0057` → `0058` 16-shard gauge bridge, verifies equivalence via savepoint `reference_schema_diff` (with SQLSTATE `42501` `static_manifest` fallback), and rewrites `schema_migrations` to `0001_initial_schema.up.sql`. Keep `static_manifest` aligned with `0001_initial_schema.up.sql`; `TestPostgres_AdoptBaseline_*` in `make test-postgres` enforces parity.

## Step 5: Verify & Update Knowledge Graph

```bash
go test -race -count=1 ./internal/storage/... ./internal/ratelimit/... ./internal/finops/...
```

When Docker is available, verify forward + rollback + legacy-schema guard + `TestPostgres_AdoptBaseline_*` against live PostgreSQL 16 and Redis 8 (auto-provisioned via `scripts/with-live-deps.sh`):

```bash
make test-postgres
```

*(Optionally keep containers warm across iterations with `make test-live-up` / `make test-live-down`.)*

Update `docs/nodes/operations/upgrading.md`, `docs/nodes/finops/postgres-schema.md`, and `docs/nodes/platform/codebase-map.md`, then run `make specgen`.
