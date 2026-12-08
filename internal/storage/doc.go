// Package storage implements the gateway persistence boundary through independent
// PostgresRepository, MemoryRepository, and RedisFabric implementations.
//
// PostgreSQL schema management is anchored on the immutable consolidated
// migrations/0001_initial_schema.{up,down}.sql baseline with advisory-locked
// execution, read-only dry-run planning, SHA-256 checksum verification, and
// verified legacy baseline cutover via AdoptBaselineDirOrFS. Non-development
// PostgreSQL DSNs enforce certificate-verifying TLS via ValidatePostgresDSN.
// Keep repository interface changes aligned across every implementation and
// with paired migrations under migrations/. Persistence ownership and related
// tests are mapped in docs/nodes/platform/codebase-map.md.
package storage
