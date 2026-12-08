<p align="center">
  <img src="./assets/logo-dark.png" width="140" alt="GoRoute AI Gateway Logo" style="border-radius: 20px;" />
</p>

# GoRoute AI Gateway

**One simple, secure hub for all your AI models, safety checks, and spending controls.**

[![Release](https://img.shields.io/badge/Release-v0.6.0-success)](https://github.com/goroute-ai/ai-gateway-go/releases/tag/v0.6.0)
[![Docker Hub](https://img.shields.io/badge/Docker%20Hub-qaadir%2Fai--gateway-2496ED?logo=docker&logoColor=white)](https://hub.docker.com/r/qaadir/ai-gateway)
[![GHCR](https://img.shields.io/badge/GHCR-ghcr.io%2Fgoroute--ai%2Fai--gateway--go-2496ED?logo=docker&logoColor=white)](https://github.com/goroute-ai/ai-gateway-go/pkgs/container/ai-gateway-go)
[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go)](https://go.dev/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

---

## What Is GoRoute?

GoRoute sits between your apps and major AI providers (**OpenAI**, **Anthropic**, **Groq**, **OpenRouter**, **Ollama**, and **Google Gemini**). Instead of managing separate API keys, billing dashboards, and safety rules for every provider, your team connects to GoRoute once and manages everything from one place.

---

## Why Teams Use GoRoute

- **One Connection for Every AI Model** — Switch or combine OpenAI, Anthropic, Groq, OpenRouter, local or cloud Ollama, and Google Gemini models without rewriting your apps.
- **Automatic Backup & Reliability** — If one AI provider slows down or goes offline, GoRoute automatically routes requests to a healthy backup.
- **Built-In Spending & Usage Limits** — Set clear daily, weekly, or monthly budgets per team, project, or user so AI bills never surprise you.
- **Built-In Exact & Semantic Response Caching** — Cut latency and LLM spend to `$0` on repeated or paraphrased prompts using in-memory `local` LRU, shared `redis` KV, or Redis 8 `redis-semantic` vector similarity search.
- **Pure OpenTelemetry (OTLP/HTTP) Observability** — Exports GenAI semantic convention traces (`gen_ai.*`), pure dot-separated OTel metrics (`gen_ai.*`, `gateway.*`), and level-filtered post-scrub logs exclusively over standard OTLP/HTTP, letting you connect any OpenTelemetry Collector or OTLP-compatible backend on top without vendor lock-in.
- **Company Login & Safety Guardrails** — Works with your organization's Single Sign-On (SSO) and automatically blocks sensitive data leaks or unsafe prompts.
- **Built-In Web Dashboard** — Includes a WCAG 2.1 AA dark/light admin console with CSP-safe telemetry, FinOps, guardrail, and routing visualizations, a guided onboarding quickstart, searchable configuration explorer, and streaming chat playground right out of the box—no extra tools required.

---

## Quick Start

### Option A: Local Quick Start with Docker (Loopback Only)

```bash
export GATEWAY_MASTER_ADMIN_KEY="sk-gw-$(openssl rand -hex 24)"
export GATEWAY_MASTER_ENCRYPTION_KEY="$(openssl rand -hex 32)"
export GATEWAY_SESSION_SECRET="$(openssl rand -hex 32)"
export GATEWAY_DEFAULT_KEY="sk-gw-dev-$(openssl rand -hex 24)"

docker run --rm -p 127.0.0.1:8080:8080 \
  -e GATEWAY_ENV="development" \
  -e GATEWAY_STORAGE_MODE="memory" \
  -e GATEWAY_MASTER_ADMIN_KEY \
  -e GATEWAY_MASTER_ENCRYPTION_KEY \
  -e GATEWAY_SESSION_SECRET \
  -e GATEWAY_DEFAULT_KEY \
  -e OPENAI_API_KEY="sk-..." \
  qaadir/ai-gateway:0.6.0
```

> For production Docker Compose deployments with PostgreSQL 16 and Redis 8 (no host-exposed DB/Redis ports, mandatory generated secrets, `GATEWAY_ENV=production`), use [`deployments/docker-compose.prod.yml`](./deployments/docker-compose.prod.yml) or the Helm chart in [`deployments/helm/goroute`](./deployments/helm/goroute).

### Option B: Install the Standalone Binary

```bash
curl -fsSL https://raw.githubusercontent.com/goroute-ai/ai-gateway-go/main/install.sh | bash

export GATEWAY_ENV="development"
export GATEWAY_STORAGE_MODE="memory"
export GATEWAY_MASTER_ADMIN_KEY="sk-gw-$(openssl rand -hex 24)"
export GATEWAY_MASTER_ENCRYPTION_KEY="$(openssl rand -hex 32)"
export GATEWAY_SESSION_SECRET="$(openssl rand -hex 32)"
export GATEWAY_DEFAULT_KEY="sk-gw-dev-$(openssl rand -hex 24)"
export OPENAI_API_KEY="sk-..."

ai-gateway -config configs/config.yaml
```

Once running, open the **Operator Web Dashboard** in your browser at **`http://localhost:8080/ui/`**.

### Send Your First Request

```bash
curl http://localhost:8080/v1/chat/completions \
  -H "Authorization: Bearer $GATEWAY_DEFAULT_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model": "auto", "messages": [{"role": "user", "content": "Hello!"}]}'
```

---

## Documentation

Looking for technical setup, API details, or architecture guides? Everything lives in GoRoute's Atomic Knowledge Graph at [`docs/`](./docs/README.md) (plus the machine-generated index in [`docs/graph.md`](./docs/graph.md)):

| Guide / Domain Hub | What It Covers |
| :--- | :--- |
| **[Knowledge Graph Root](./docs/README.md)** | Entrypoint to all 6 domain hubs, 42 atomic nodes, ADRs, and OpenAPI/protocol contracts. |
| **[Platform Hub](./docs/hubs/platform.md)** | [System Topology](./docs/nodes/platform/system-topology.md), [Request Lifecycle](./docs/nodes/platform/request-lifecycle.md), [Codebase Map](./docs/nodes/platform/codebase-map.md), [ADRs](./docs/nodes/platform/architecture-status.md), and errors. |
| **[Routing & Providers Hub](./docs/hubs/routing-and-providers.md)** | Stage 0–5 routing, smart aliases, 7 LB strategies, reliability/fallbacks, 6 provider adapters, and response caching. |
| **[Security & Identity Hub](./docs/hubs/security-and-identity.md)** | OIDC PKCE/sessions, [RBAC & Capabilities](./docs/nodes/security/rbac-and-capabilities.md), tri-state allowlists, SCIM, Vault/KEK, SSRF, and guardrails. |
| **[FinOps & Storage Hub](./docs/hubs/finops-and-storage.md)** | `int64` micro-dollar accounting, Redis Cluster Lua quotas, spend/SIEM/batch outboxes, and PostgreSQL schema. |
| **[Protocols & SDK Hub](./docs/hubs/protocols-and-sdk.md)** | [HTTP API Reference](./docs/nodes/protocols/http-api-overview.md), MCP Hub, A2A v1.0, Go SDKs, and Operator Web UI. |
| **[Operations Hub](./docs/hubs/operations.md)** | [Quickstart](./docs/nodes/operations/quickstart.md), [Configuration](./docs/nodes/operations/configuration-overview.md), [Deployment](./docs/nodes/operations/deployment-compose-k8s.md), [Upgrading](./docs/nodes/operations/upgrading.md), [Development Standards](./docs/nodes/operations/development-standards.md), and [Testing Tiers](./docs/nodes/operations/testing-tiers.md). |
| **[Security Policy](./SECURITY.md)** | Vulnerability reporting and security architecture guarantees. |
| **[Contributing Guide](./CONTRIBUTING.md)** | How to build, test, and submit pull requests. |

---

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
