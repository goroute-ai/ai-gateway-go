---
id: platform
title: Platform Architecture & Core Topology
kind: hub
summary: Core system topology, 4-layer dependency hierarchy, data/control-plane lifecycles, 55-package codebase map, architecture status matrix, and unified error taxonomy.
children:
  - platform-system-topology
  - platform-request-lifecycle
  - platform-codebase-map
  - platform-architecture-status
  - platform-error-taxonomy
---

# Platform Hub

Foundational system layout, package ownership, architectural guardrails, and wire error semantics for GoRoute AI Gateway.

## Nodes

| Node | Kind | Covers |
| --- | --- | --- |
| [System Topology](../nodes/platform/system-topology.md) | architecture | Single-binary pure-Go modular monolith, concentric layers `0–3`, core invariants |
| [Request Lifecycle](../nodes/platform/request-lifecycle.md) | architecture | Synchronous `/v1/*` data plane, real-time SSE streaming, and `/admin/v1/*` control plane |
| [Codebase Map](../nodes/platform/codebase-map.md) | reference | Authoritative map of all 55 Go packages, `web/`, `migrations/`, and `tests/` |
| [Architecture Status](../nodes/platform/architecture-status.md) | standard | Verified Architecture Status Matrix and links to ADR-0001 through ADR-0005 |
| [Error Taxonomy](../nodes/platform/error-taxonomy.md) | reference | `GatewayError`, internal `UpstreamCode`, JSON unwrapping, OpenAI & Anthropic envelopes |

## Cross-Hub Links

- Back to [Knowledge Graph Root](../README.md)
- Related hubs: [Routing & Providers](./routing-and-providers.md) · [Security & Identity](./security-and-identity.md) · [FinOps & Storage](./finops-and-storage.md)
