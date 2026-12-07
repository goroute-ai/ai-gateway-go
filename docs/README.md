---
id: docs-root
title: GoRoute AI Gateway — Knowledge Graph Root
kind: root
summary: Minimal-token entrypoint to GoRoute's 6 domain hubs, 42 atomic leaf nodes, ADRs, and OpenAPI/protocol contracts.
children:
  - platform
  - routing-and-providers
  - security-and-identity
  - finops-and-storage
  - protocols-and-sdk
  - operations
---

# GoRoute AI Gateway — Knowledge Graph

Start with [AGENTS.md](../AGENTS.md) for agent boot rules, then pick **one** domain hub below or query `docs/graph.json` directly.

## Instant Lookup (`docs/graph.json`)

```bash
# Find exact doc nodes, 1-hop neighbors, tests, rules, and skills for a file:
python3 .agents/skills/goroute-navigate/scripts/query_graph.py --file internal/router/reliability.go --hops 1
# Search by topic or inspect Go package blast radius:
python3 .agents/skills/goroute-navigate/scripts/query_graph.py --topic "circuit breaker"
python3 .agents/skills/goroute-navigate/scripts/query_graph.py --pkg internal/domain --rdeps
```

Run `make specgen` to regenerate `docs/graph.json` and `docs/graph.md` after doc or package updates.

## Domain Hubs

| Hub | Domain Scope | Nodes |
| --- | --- | :-: |
| [Platform](./hubs/platform.md) | Modular monolith topology, 4-layer DAG, request lifecycle, 55-package map, ADRs, error taxonomy | 5 |
| [Routing & Providers](./hubs/routing-and-providers.md) | Stage 0–5 routing, smart aliases, filters, 7 LB strategies, retries/circuit breakers, 6 providers, caching | 6 |
| [Security & Identity](./hubs/security-and-identity.md) | OIDC PKCE/sessions, 7-role RBAC, tri-state allowlists, SCIM, upstream auth, Vault/KEK, SSRF, guardrails | 7 |
| [FinOps & Storage](./hubs/finops-and-storage.md) | `int64` micro-dollars, Redis Lua quotas, spend/SIEM/batch outboxes, PostgreSQL schema, Redis keyspace | 6 |
| [Protocols & SDK](./hubs/protocols-and-sdk.md) | HTTP APIs, MCP Hub, A2A v1.0, tool orchestrator, `pkg/gateway` & `pkg/gateway/client`, Operator Web UI | 7 |
| [Operations](./hubs/operations.md) | Quickstart, YAML/env config, OTLP telemetry, Compose/Helm/K8s, PostgreSQL tuning, testing, upgrading | 11 |

## Contracts & Architectural Decisions

- **ADRs (`docs/adr/`):** [0001 OpenAPI](./adr/0001-openapi-contract-strategy.md) · [0002 Postgres Independence](./adr/0002-postgres-repository-independence.md) · [0003 Service Extraction](./adr/0003-server-application-service-extraction.md) · [0004 Import Boundaries](./adr/0004-inward-import-boundaries.md) · [0005 Quality Gate Ratchet](./adr/0005-quality-gate-ratchet.md)
- **OpenAPI Specs:** [OpenAPI Index](./openapi/README.md) (`10` contracts: gateway, SCIM, MCP, A2A, and 6 providers)
- **Pinned Protocol Specs:** `docs/specs/mcp/<2024-11-05..2026-07-28>/schema.yaml` and `docs/specs/a2a/v1.0/a2a.proto`
