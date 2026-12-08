---
id: operations-quickstart
title: 5-Minute Quickstart (Docker Compose & Standalone Binary)
kind: guide
hub: operations
summary: Boot GoRoute locally with Docker Compose or a pure-Go binary, run your first /v1/chat/completions request, and open the embedded Operator Web UI.
code_paths:
  - cmd/gateway/main.go
  - cmd/goroute/main.go
  - deployments/docker-compose.yml
  - configs/config.example.yaml
tests:
  - internal/server/server_bootstrap_lifecycle_test.go
  - tests/e2e/core_gateway_test.go
depends_on:
  - platform-system-topology
related:
  - operations-configuration-overview
  - protocols-http-api-overview
  - protocols-operator-web-ui
  - operations-deployment-compose-k8s
rules:
  - AGENTS.md
skills:
  - goroute-navigate
source_of_truth:
  - deployments/docker-compose.yml
  - cmd/gateway/main.go
---

# 5-Minute Quickstart (Docker Compose & Standalone Binary)

GoRoute runs either via Docker Compose (PostgreSQL 16 + Redis 8 + gateway) or as a single pure-Go (`CGO_ENABLED=0`) binary with an embedded Operator Web UI and 235-model catalog.

## Option 1: Docker Compose (Local Full Stack)

```bash
# 1. Start PostgreSQL 16, Redis 8, and GoRoute AI Gateway
docker compose -f deployments/docker-compose.yml up -d

# 2. Verify health & readiness
curl -sf http://localhost:8080/healthz
curl -sf http://localhost:8080/readyz
```

Open the embedded Operator Web UI at **`http://localhost:8080/ui/`** (sign in via configured OIDC SSO or the emergency break-glass key from `GATEWAY_MASTER_ADMIN_KEY`; when no SSO providers are configured, the Break-Glass tab opens automatically and Overview displays a guided 4-step Quickstart checklist with a ready-to-copy `curl` command).

## Option 2: Standalone Pure-Go Binary (Development Memory Mode)

```bash
# Build pure-Go binary and CLI (zero Cgo)
CGO_ENABLED=0 go build -o bin/ai-gateway ./cmd/gateway
CGO_ENABLED=0 go build -o bin/goroute ./cmd/goroute

# Validate config before launch
cp configs/config.example.yaml configs/local.yaml
./bin/ai-gateway -validate-config -config configs/local.yaml

# Run locally (set server.environment: development and storage.mode: memory for zero external deps)
export GATEWAY_MASTER_ADMIN_KEY="$(openssl rand -hex 32)"
export GATEWAY_MASTER_ENCRYPTION_KEY="$(openssl rand -hex 32)"
export OPENAI_API_KEY="<your-provider-key>"
./bin/ai-gateway -config configs/local.yaml
```

## First `/v1/chat/completions` Request

```bash
curl -s http://localhost:8080/v1/chat/completions \
  -H "Authorization: Bearer <your-virtual-key>" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "fast",
    "messages": [{"role": "user", "content": "Reply with OK."}]
  }'
```

Inspect response headers (`X-Gateway-Provider`, `X-Gateway-Model`, `X-Gateway-Cost-Micros`, `X-Gateway-Routing-Micros`, `X-Trace-Id`) to verify routing, integer micro-dollar accounting, and W3C tracing.

## Useful CLI & Subcommands

- `ai-gateway migrate -config <path>` — run PostgreSQL `0001_initial_schema` (+ `0002+`) migrations under an advisory lock, enforcing non-dev PostgreSQL TLS verification (`--dry-run` checks checksums without mutating; `--adopt-baseline [--dry-run]` verifies and cuts over pre-consolidation `v0.4.0` databases to the consolidated baseline).
- `ai-gateway -validate-config -config <path>` — validate YAML + environment overrides and fail-closed production invariants before starting traffic.
- `goroute` (`cmd/goroute`) — operator CLI supporting OIDC device login (`/auth/cli/*`) and virtual key workflows.

## Neighbors

- **Depends on:** [System Topology](../platform/system-topology.md)
- **Related:** [Configuration Overview](./configuration-overview.md), [HTTP API Overview](../protocols/http-api-overview.md), [Operator Web UI](../protocols/operator-web-ui.md), [Deployment (Compose & K8s)](./deployment-compose-k8s.md)
