# GoRoute AI Gateway

Ultra-fast, lightweight AI Gateway, MCP Virtual Hub, and Agent-to-Agent (A2A) Router in 100% Pure Go with an embedded Operator Web UI.

GoRoute sits between your applications and major AI providers (OpenAI, Anthropic, Groq, OpenRouter, Ollama, and Google Gemini), exposing one unified OpenAI-compatible API (`/v1/*`) with intelligent routing, circuit breakers, distributed Redis rate limits, single-backend response & semantic caching, pure OpenTelemetry OTLP/HTTP observability, integer micro-dollar FinOps, vendor-neutral OIDC SSO, built-in and external security guardrails (prompt injection, PII/secret masking, toxicity packs, regex policies, `generic_http` webhooks, and OpenAI Moderation), and a zero-dependency React Operator Console embedded directly in the Go binary.

- **GitHub Repository**: https://github.com/goroute-ai/ai-gateway-go
- **Go SDK (`pkg/gateway`)**: https://pkg.go.dev/github.com/goroute-ai/ai-gateway-go/pkg/gateway
- **GHCR Mirror**: `ghcr.io/goroute-ai/ai-gateway-go`
- **Helm Chart (OCI)**: `oci://ghcr.io/goroute-ai/charts/goroute`
- **License**: Apache-2.0

---

## Supported Architectures & Tags

Multi-arch Distroless non-root images (`gcr.io/distroless/static-debian12:nonroot`, `linux/amd64` + `linux/arm64`) are published to Docker Hub (`docker.io/qaadir/ai-gateway`) and GitHub Container Registry (`ghcr.io/goroute-ai/ai-gateway-go`).

- `latest` — Latest stable release
- `0.5.0` / `v0.5.0` — Pinned release (both bare and `v`-prefixed tags supported)
- `0.5` — Minor rolling release channel

```bash
docker pull qaadir/ai-gateway:0.5.0
# or
docker pull qaadir/ai-gateway:latest
```

---

## Quick Start

### 1. Docker Run (Local Evaluation — Loopback Only)

Generate fresh local secrets first (never use hardcoded sample keys on a reachable host):

```bash
export GATEWAY_MASTER_ADMIN_KEY="sk-gw-$(openssl rand -hex 24)"
export GATEWAY_MASTER_ENCRYPTION_KEY="$(openssl rand -hex 32)"
export GATEWAY_SESSION_SECRET="$(openssl rand -hex 32)"

docker run --rm -p 127.0.0.1:8080:8080 \
  -e GATEWAY_ENV="development" \
  -e GATEWAY_STORAGE_MODE="memory" \
  -e GATEWAY_MASTER_ADMIN_KEY \
  -e GATEWAY_MASTER_ENCRYPTION_KEY \
  -e GATEWAY_SESSION_SECRET \
  -e OPENAI_API_KEY="sk-..." \
  qaadir/ai-gateway:0.5.0
```

Open the embedded Operator Web UI at `http://127.0.0.1:8080/ui/`.

### 2. Production Stack (Standalone Docker Compose + PostgreSQL 16 TLS + Redis 8 TLS)

Download `deployments/docker-compose.prod.yml` (which runs `GATEWAY_ENV=production`, keeps PostgreSQL and Redis internal-only over verified TLS, hardens gateway containers with `read_only: true` and `cap_drop: ["ALL"]`, binds the gateway to `127.0.0.1:8080` for TLS reverse-proxy termination, and requires generated secrets and TLS certificates):

```bash
curl -fsSLO https://raw.githubusercontent.com/goroute-ai/ai-gateway-go/main/deployments/docker-compose.prod.yml
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export REDIS_PASSWORD="$(openssl rand -hex 24)"
export POSTGRES_TLS_CERT_FILE="/path/to/postgres-server.crt"
export POSTGRES_TLS_KEY_FILE="/path/to/postgres-server.key"
export POSTGRES_SSLROOTCERT="/path/to/postgres-ca.crt"
export REDIS_TLS_CERT_FILE="/path/to/redis-server.crt"
export REDIS_TLS_KEY_FILE="/path/to/redis-server.key"
export REDIS_TLS_CA_FILE="/path/to/redis-ca.crt"
export GATEWAY_MASTER_ADMIN_KEY="sk-gw-$(openssl rand -hex 24)"
export GATEWAY_MASTER_ENCRYPTION_KEY="$(openssl rand -hex 32)"
export GATEWAY_SESSION_SECRET="$(openssl rand -hex 32)"
docker compose -f docker-compose.prod.yml up -d
```

> For local contributor development from a cloned repository (building from source), use `deployments/docker-compose.yml` instead; it binds all ports to `127.0.0.1` and still requires explicit environment credentials.

### 3. Kubernetes (Helm OCI)

Supply explicit production secrets (or a pre-provisioned Secret via `--set secrets.create=false --set secrets.existingSecret=<name>`) and a verified PostgreSQL TLS DSN (`sslmode=verify-full` or `verify-ca`):

```bash
helm install goroute oci://ghcr.io/goroute-ai/charts/goroute --version 0.5.0 \
  --set secrets.postgresDSN="postgres://gateway:<password>@postgres:5432/aigateway?sslmode=verify-full" \
  --set secrets.masterAdminKey="sk-gw-$(openssl rand -hex 24)" \
  --set secrets.masterEncryptionKey="$(openssl rand -hex 32)" \
  --set secrets.sessionSecret="$(openssl rand -hex 32)"
```

---

## Key Environment Variables

| Variable | Description |
| :--- | :--- |
| `GATEWAY_PORT` | HTTP listener port (default `8080`) |
| `GATEWAY_POSTGRES_DSN` | PostgreSQL DSN for persistence, migrations, audit logs, and FinOps ledgers |
| `GATEWAY_REDIS_ADDR` | Redis `host:port` for distributed sliding-window rate limits, quotas, and response/semantic caching |
| `GATEWAY_MASTER_ADMIN_KEY` | Control plane bootstrap admin bearer token |
| `GATEWAY_MASTER_ENCRYPTION_KEY` | 32-byte hex key for encrypted provider credentials & staged key rotation |
| `GATEWAY_SESSION_SECRET` | `>= 32`-byte secret used to sign `goroute_session` operator cookies |

Health endpoints and offline CLI validation for container orchestrators: `GET /healthz`, `GET /readyz`, `ai-gateway -healthcheck`, and `ai-gateway -validate-config -config /app/configs/config.yaml`.

---

## Verifying Supply-Chain Signatures

Every release image digest is signed with Sigstore Cosign keyless OIDC and backed by BuildKit provenance & SPDX SBOM attestations:

```bash
cosign verify docker.io/qaadir/ai-gateway:0.5.0 \
  --certificate-identity-regexp="^https://github.com/goroute-ai/ai-gateway-go/.github/workflows/docker-publish.yml@" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com"
```
