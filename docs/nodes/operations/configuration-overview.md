---
id: operations-configuration-overview
title: Configuration Model, Precedence & Fail-Closed Startup Rules
kind: guide
hub: operations
summary: Memory vs PostgreSQL modes, YAML vs env precedence, os.environ/ secret substitution, -validate-config preflight, and fail-closed staging/production startup gates.
code_paths:
  - internal/config/config.go
  - internal/config/defaults.go
  - internal/config/env.go
  - internal/config/validate.go
  - internal/config/otel.go
  - configs/config.example.yaml
tests:
  - internal/config/config_test.go
  - internal/config/strict_config_test.go
  - internal/config/auth_secrets_hardening_test.go
  - internal/config/storage_validation_test.go
  - internal/config/redis_storage_config_test.go
depends_on:
  - platform-system-topology
related:
  - operations-config-core-reference
  - operations-config-runtime-reference
  - operations-quickstart
  - operations-deployment-compose-k8s
  - security-ssrf-and-redaction
rules:
  - AGENTS.md
  - .agents/rules/20-security-and-auth.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/config/validate.go
  - internal/config/env.go
  - configs/config.example.yaml
---

# Configuration Model, Precedence & Fail-Closed Startup Rules

`internal/config` loads declarative YAML (`-config`), resolves `os.environ/VAR` secret references, applies environment variable overrides, and enforces strict startup validation (`Config.Validate`) with zero `pgx` coupling (full DSN driver/TLS file checks also execute in `storage.ValidatePostgresDSN`).

## Precedence & Secret Resolution (`config.go`, `env.go`)

1. **Built-In Defaults (`defaults.go`):** Secret-free safe defaults (`config.Default()` never contains hardcoded keys or passwords).
2. **YAML Configuration File (`-config /path/to/config.yaml`):** Strict decoding rejects unknown keys and type mismatches (`strict_config_test.go`).
3. **`os.environ/VAR` Substitution:** Any secret field (`api_key`, `master_admin_key`, `master_encryption_key`, `session_secret`, `otel.headers`, `client_secret`, webhook secrets) resolves `os.environ/<NAME>` at boot; unresolved references fail startup closed.
4. **Environment Variables (`GATEWAY_*`, `OTEL_*`):** Explicit env vars override YAML values cleanly.

Run `ai-gateway -validate-config -config /etc/goroute/config.yaml` in CI or init containers to verify every invariant without opening listening sockets.

## Storage Modes (`memory` vs `postgres`)

| Mode | Intended Use | Behavior |
| --- | --- | --- |
| `storage.mode: postgres` | Production & multi-replica HA | Durable PostgreSQL 16+ persistence (`51` tables) + Redis 8+ distributed quotas, caches, and Pub/Sub. |
| `storage.mode: memory` | Local development & fast unit tests | In-process `MemoryRepository`; rejected in `staging`/`production` unless `storage.allow_unsafe_memory_in_production: true`. |

## Non-Development Fail-Closed Startup Gates (`validate.go`)

When `server.environment` is `staging` or `production`, `Validate()` rejects insecure configurations at startup:

- **PostgreSQL TLS:** Requires `sslmode=verify-ca` or `verify-full` in `storage.postgres_dsn` (temporary opt-out: `storage.allow_insecure_postgres_tls: true`).
- **Redis TLS:** Requires `rediss://` or `storage.redis_tls.enabled: true` (TLS 1.2+; `allow_insecure_redis_tls` rejected by default).
- **Auth & Sessions:** Requires high-entropy `auth.master_admin_key`, 64-char hex `auth.master_encryption_key`, and `>= 32`-byte `auth.session_secret`. Symmetric HS* JWT algorithms are permanently disabled.
- **CORS, gRPC & Egress SSRF:** Rejects `*`, `null`, or `http://` in `server.cors_allowed_origins`; requires TLS cert/key when `server.grpc_port > 0` (`grpc_allow_insecure_dev` forbidden); rejects `allow_private_networks`, `allow_insecure_http`, `allow_loopback_http`, `allowed_loopback_targets`, and overly broad private CIDRs (`< /8` IPv4 or `< /7` IPv6).
- **Batch Multi-Replica Storage:** Rejects local ephemeral `server.file_storage_dir` under `postgres` mode unless `batch.allow_local_storage_multi_replica: true` is set explicitly for single-replica setups.

## Runtime Memory, Diagnostics & Headless Builds

- **Cgroup `GOMEMLIMIT` (`internal/runtimecfg`):** Defaults to `GOGC=100` and auto-tunes `GOMEMLIMIT` to `85%` of the tightest Linux cgroup v2/v1 limit (32 MiB floor); respects explicit `GOMEMLIMIT` (including `off`).
- **Local LRU Byte Ceiling:** `cache.max_bytes` (`GATEWAY_CACHE_MAX_BYTES`, default `64 MiB`) caps total in-memory response cache bytes alongside `cache.max_entries` and `cache.max_item_bytes`.
- **Loopback `pprof`:** Disabled by default; set `GATEWAY_PPROF_ADDR` to a literal loopback IP (e.g., `127.0.0.1:6060` or `[::1]:6060`) to expose `/debug/pprof/*` on a dedicated mux drained during shutdown.
- **Headless Binary:** Build without embedded React assets via `make build-headless` (`-tags noui`) or Docker `--build-arg BUILD_TAGS=noui`.

## Neighbors

- **Depends on:** [System Topology](../platform/system-topology.md)
- **Related:** [Core Config Reference](./config-core-reference.md), [Runtime Config Reference](./config-runtime-reference.md), [Quickstart](./quickstart.md), [Deployment (Compose & K8s)](./deployment-compose-k8s.md), [SSRF & Redaction](../security/ssrf-and-redaction.md)
