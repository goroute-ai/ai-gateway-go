---
id: operations
title: Operations, Configuration, Telemetry & Verification
kind: hub
summary: Quickstart, YAML/env config, pure OTLP/HTTP telemetry, Compose/Helm/K8s deployment, PostgreSQL tuning, testing tiers, chaos/DR verification, upgrading, and standards.
children:
  - operations-quickstart
  - operations-configuration-overview
  - operations-config-core-reference
  - operations-config-runtime-reference
  - operations-telemetry-otlp
  - operations-deployment-compose-k8s
  - operations-postgresql-tuning
  - operations-testing-tiers
  - operations-verification-chaos-dr
  - operations-upgrading
  - operations-development-standards
---

# Operations Hub

Day-0 setup, runtime configuration, OpenTelemetry observability, deployment manifests, database tuning, verification suites, and contributor standards.

## Nodes

| Node | Kind | Covers |
| --- | --- | --- |
| [Quickstart](../nodes/operations/quickstart.md) | guide | Local Compose/binary boot, first `/v1/chat/completions`, Operator UI |
| [Configuration Overview](../nodes/operations/configuration-overview.md) | guide | Memory vs Postgres, YAML/env precedence, `-validate-config`, fail-closed checks |
| [Core Config Reference](../nodes/operations/config-core-reference.md) | reference | `server`, `auth`, `security`, `storage`, `redis`, and `otel` keys |
| [Runtime Config Reference](../nodes/operations/config-runtime-reference.md) | reference | `router`, `finops`, `ratelimit`, `cache`, `guardrails`, `mcp`, `a2a`, `orchestrator`, `files`, `batches` |
| [Telemetry (OTLP/HTTP)](../nodes/operations/telemetry-otlp.md) | architecture | Pure OTLP/HTTP traces, `gen_ai.*`/`gateway.*` metrics, scrubbed logs, export health |
| [Deployment (Compose & K8s)](../nodes/operations/deployment-compose-k8s.md) | operation | Compose, Helm chart, raw K8s, migration Job, PDB, `NetworkPolicy`, release safety |
| [PostgreSQL Tuning](../nodes/operations/postgresql-tuning.md) | operation | `wal_compression = lz4`, checkpoints, per-table `autovacuum`, `fillfactor` |
| [Testing Tiers](../nodes/operations/testing-tiers.md) | guide | Tier 0 static/lint/specgen/UI, Tier 1 `-race`/Postgres/E2E, Tier 2 Playwright |
| [Verification, Chaos & DR](../nodes/operations/verification-chaos-dr.md) | operation | Tier 3 Docker stacks, live providers, chaos, `k6`, DR failover, `kind` |
| [Upgrading](../nodes/operations/upgrading.md) | operation | `0001_initial_schema` cutover, `rolling_24h` cold recovery, KEK rotation runbook |
| [Development Standards](../nodes/operations/development-standards.md) | standard | Go conventions, generic comments, `slog`, error wrapping, Conventional Commits |

## Cross-Hub Links

- Back to [Knowledge Graph Root](../README.md)
- Related hubs: [Platform](./platform.md) · [FinOps & Storage](./finops-and-storage.md) · [Protocols & SDK](./protocols-and-sdk.md)
