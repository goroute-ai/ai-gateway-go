# PostgreSQL Migrations (`migrations/`)

`0001_initial_schema.{up,down}.sql` is the immutable baseline. Start new migrations at `0002_<name>.{up,down}.sql`.

- **Pairing & DDL:** 100% `.up.sql`/`.down.sql` parity; zero `BEGIN;`/`COMMIT;`; use idempotent DDL where safe.
- **Accounting:** Store all monetary columns as `BIGINT` micro-dollars (`*_micros`), never floats.
- **Verification:** Keep Memory/Postgres repos aligned; run `make test-postgres`.
- **Refs:** [`.agents/rules/30-contracts-and-storage.md`](../.agents/rules/30-contracts-and-storage.md) | [`goroute-db-migration`](../.agents/skills/goroute-db-migration/SKILL.md)
