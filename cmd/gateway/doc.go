// Command gateway runs the GoRoute AI Gateway HTTP and gRPC server.
//
// It loads configuration, validates production security and PostgreSQL TLS settings,
// wires storage, Redis, provider adapters, routing, guardrails, MCP, and A2A
// subsystems, and coordinates graceful ordered shutdown.
//
// Supported CLI subcommands and flags:
//   - migrate [-config path] [-dry-run] [-adopt-baseline]: Runs advisory-locked
//     PostgreSQL migrations with non-dev TLS DSN validation, read-only dry-run
//     checksum/pending checks, and verified v0.4.0 baseline adoption.
//   - -validate-config: Validates configuration and PostgreSQL DSN rules without
//     connecting to backing services.
//   - -migrate-only: Executes pending PostgreSQL migrations and exits.
//   - -skip-migrations: Skips startup migrations even when storage.auto_migrate is enabled.
//   - -healthcheck: Probes the local /readyz endpoint and exits.
//   - -version: Prints build version metadata and exits.
package main
