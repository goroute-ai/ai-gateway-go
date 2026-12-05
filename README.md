<p align="center">
  <img src="./assets/logo-dark.png" width="140" alt="GoRoute AI Gateway Logo" style="border-radius: 20px;" />
</p>

# GoRoute AI Gateway

**One simple, secure hub for all your AI models, safety checks, and spending controls.**

[![Release](https://img.shields.io/badge/Release-v0.4.0-success)](https://github.com/goroute-ai/ai-gateway-go/releases/tag/v0.4.0)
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
- **Built-In Web Dashboard** — Includes an easy-to-use admin console and chat playground (with streaming SSE and cacheable JSON modes) right out of the box—no extra tools required.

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
  qaadir/ai-gateway:0.4.0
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

Looking for technical setup, API details, or architecture guides? Everything lives in [`docs/`](./docs/README.md):

| Guide | What It Covers |
| :--- | :--- |
| **[Documentation Index](./docs/README.md)** | Full map of all technical guides and protocol specifications. |
| **[Configuration Guide](./docs/CONFIGURATION_GUIDE.md)** | YAML setup, environment variables, SSO login, and Go SDK examples. |
| **[API Reference](./docs/API_REFERENCE.md)** | REST endpoints, team keys, MCP tools, A2A agents, and metrics. |
| **[Authorization & Access Control](./docs/AUTHORIZATION_AND_ACCESS_CONTROL.md)** | 19-capability RBAC, tri-state allowlists, SSO/JWT, quotas, and audit guide. |
| **[System Architecture](./docs/ARCHITECTURE.md)** | System design, database schema, and scaling model. |
| **[Deployment Guide](./docs/DEPLOYMENT.md)** | Kubernetes, Helm `NetworkPolicy`, migration Jobs, and production rollout. |
| **[Upgrade & Rollback Guide](./docs/UPGRADING.md)** | Zero-downtime migrations, KEK rotation, and release compatibility notes. |
| **[Development Standards](./docs/DEVELOPMENT_STANDARDS.md)** | Go conventions, structured logging, naming, and verification gates. |
| **[Testing Guide](./docs/TESTING.md)** | Unit, database, browser UI, and Docker verification suites. |
| **[Security Policy](./SECURITY.md)** | Vulnerability reporting and security architecture guarantees. |
| **[Contributing Guide](./CONTRIBUTING.md)** | How to build, test, and submit pull requests. |

---

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
