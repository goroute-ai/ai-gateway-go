# ADR-0002: PostgreSQL Repository Independence & Focused Store Interfaces

- **Status:** Accepted
- **Date:** 2026-12-06
- **Deciders:** GoRoute AI Gateway Engineering

## Context

`internal/storage.PostgresRepository` previously embedded a shadow `*MemoryRepository` (`p.mem`) and silently fell back to in-memory state for partial method sets or `pool == nil` construction. This created two critical hazards:
1. Unbounded memory growth in long-running multi-replica deployments as mutations mirrored into `p.mem` without eviction.
2. Silent split-brain persistence where a misconfigured or partially migrated Postgres store appeared healthy while storing state only in process RAM.

Additionally, `storage.Repository` had grown into a monolithic interface that forced callers across `auth`, `router`, `finops`, and `server` to depend on over 100 unrelated methods and rely on runtime type assertions to reach optional storage capabilities.

## Decision

1. **Remove Shadow `MemoryRepository` from `PostgresRepository`:**
   - `PostgresRepository` owns PostgreSQL persistence exclusively (`p.mem` removed).
   - `NewPostgresRepository(ctx, pool)` fails closed if `pool == nil` instead of falling back to memory.
2. **Atomic `pgx.Batch` Catalogue Seeding:**
   - `SeedGlobalCatalogue` executes via an atomic PostgreSQL transaction/batch (`pgx.Batch`), ensuring consistent multi-model catalogue seeding without round-trip amplification.
3. **Compile-Time Parity & Shared Conformance Suite:**
   - Both `*MemoryRepository` and `*PostgresRepository` are verified at compile time against narrow domain-focused repository interfaces (`internal/storage/*_store.go`, `internal/storage/repository.go`).
   - A shared storage conformance test suite validates behavioral parity between `MemoryRepository` and live PostgreSQL 16 (`make test-postgres`).
4. **Domain-Scoped Storage Consumers:**
   - Application services and subsystems accept narrow repository interfaces instead of the full god-repository wherever practical, reducing coupling and runtime type assertions.

## Consequences

- **Positive:** Eliminates silent RAM fallback and heap leaks in production Postgres deployments, guarantees durability parity across replicas, and makes missing Postgres implementations a compile-time error.
- **Trade-off:** Any new storage method must be implemented in both `MemoryRepository` and `PostgresRepository` (with paired `migrations/*.{up,down}.sql`) before the repository compiles and passes conformance tests.
