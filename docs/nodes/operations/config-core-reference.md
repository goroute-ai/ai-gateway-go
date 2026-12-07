---
id: operations-config-core-reference
title: Core Configuration Reference (server, auth, security, storage, redis, otel)
kind: reference
hub: operations
summary: Curated YAML and environment variable reference for server, auth, security, storage, redis, logging, health, audit, and otel sections; see configs/config.example.yaml for the complete annotated template.
code_paths:
  - configs/config.example.yaml
  - internal/config/types_server.go
  - internal/config/types_auth.go
  - internal/config/types_storage.go
  - internal/config/types_otel.go
  - internal/config/env.go
tests:
  - internal/config/config_test.go
  - internal/config/otel_config_test.go
  - internal/config/egress_proxy_validation_test.go
  - internal/config/retention_config_test.go
depends_on:
  - operations-configuration-overview
related:
  - operations-config-runtime-reference
  - operations-telemetry-otlp
  - security-oidc-and-sessions
  - security-ssrf-and-redaction
  - finops-postgres-schema
  - finops-redis-keyspace
rules:
  - AGENTS.md
  - .agents/rules/20-security-and-auth.md
skills:
  - goroute-navigate
source_of_truth:
  - configs/config.example.yaml
  - internal/config/types_server.go
  - internal/config/types_auth.go
  - internal/config/types_storage.go
  - internal/config/types_otel.go
---

# Core Configuration Reference (`server`, `auth`, `security`, `storage`, `otel`)

See [configs/config.example.yaml](../../../configs/config.example.yaml) for the complete annotated template.

## `server`, `logging`, `health`, `audit`

| YAML Path | Env Override | Default / Notes |
| --- | --- | --- |
| `server.environment` | `GATEWAY_ENV` | `"production"` (`development`/`staging`/`production`) |
| `server.public_base_url`, `allowed_hosts` | `GATEWAY_PUBLIC_BASE_URL`, `GATEWAY_ALLOWED_HOSTS` | Canonical OIDC/CLI/A2A origin & Host allowlist |
| `server.host`, `server.port`, `grpc_port` | `GATEWAY_{HOST,PORT,GRPC_PORT}` | `0.0.0.0`, `8080`, `0` (`grpc_tls_{cert,key}_file` req in prod) |
| `server.{read,write,idle,shutdown}_timeout`, `drain_delay` | `GATEWAY_SERVER_DRAIN_DELAY` | `30s` / `300s` / `120s` / `15s` / `0s` |
| `server.cors_allowed_origins`, `enable_hsts` | `GATEWAY_CORS_ALLOWED_ORIGINS` | `[]` / `false` (same-origin BFF default) |
| `server.trusted_real_ip_header` | `GATEWAY_SERVER_TRUSTED_REAL_IP_HEADER` | `""` (right-to-left `X-Forwarded-For`) |
| `server.file_storage_dir`, `max_file_storage_bytes_per_org` | `GATEWAY_FILE_STORAGE_DIR` | `""`, `5 GiB` (`max_concurrent_file_uploads: 8`) |
| `logging.{level,format,add_source}` | `GATEWAY_LOG_LEVEL` | `info` / `json` / `false` |
| `health.probe_{enabled,interval,timeout}` | — | `true` / `60s` / `5s` |
| `audit.retention_days`, `audit.siem_webhook.*` | `GATEWAY_AUDIT_SIEM_*` | `365d`; batch `50`, flush `5s`, `max_queue_size: 4096` |

## `storage` & Redis

| YAML Path | Env Override | Default / Notes |
| --- | --- | --- |
| `storage.mode`, `storage.auto_migrate` | `GATEWAY_STORAGE_MODE` | `"postgres"` (`postgres`/`memory`), `false` |
| `storage.postgres_dsn`, `rds_iam.*` | `GATEWAY_POSTGRES_DSN` | Verified TLS (`verify-full`/`verify-ca`) & optional RDS IAM |
| `storage.redis_addr`, `redis_addrs`, `redis_master_name` | `GATEWAY_REDIS_ADDR` | Standalone, Sentinel, or Redis Cluster seeds |
| `storage.redis_pass`, `redis_db`, `redis_tls.*` | `GATEWAY_REDIS_PASS` | Auth secret, DB `0`, TLS 1.2+ (`ca_file`, mTLS `cert`/`key`) |

## `auth` & `security`

| YAML Path | Env Override | Default / Notes |
| --- | --- | --- |
| `auth.master_{admin,encryption}_key` | `GATEWAY_MASTER_{ADMIN,ENCRYPTION}_KEY` | Break-glass admin key + 64-hex AES-256 KEK |
| `auth.previous_master_encryption_keys` | `GATEWAY_PREVIOUS_MASTER_ENCRYPTION_KEYS` | Retired KEKs kept during rolling restarts |
| `auth.session_secret`, `session_ttl` | `GATEWAY_SESSION_SECRET` | `>= 32` bytes in prod / `24h` |
| `auth.{oidc_issuers,sso_providers,introspection,external_authorizer}` | — | Asymmetric OIDC/JWT, PKCE SSO, RFC 7662, OPA/Webhook |
| `auth.enable_data_plane_jwt`, `custom_api_key_header`, `require_client_app_header` | `GATEWAY_CUSTOM_API_KEY_HEADER` | `false` / `""` / `false` |
| `auth.key_rotation_{sink,poll_interval,grace_period}` | — | `webhook` or `vault_kv2` sink; `1m` / `24h` |
| `security.vault.allow_legacy_aad_fallback` | — | `false` (strict AAD-only default) |
| `security.network.outbound_ssrf.*` | `GATEWAY_SECURITY_SSRF_*` | `https`-only, `blocked_ips`, `allowed_private_cidrs`, `nat64_prefixes`, `egress_proxy_url` |
| `security.network.inbound_caller.*` | — | `expose_on_public_internet`, `allowed_client_cidrs`, `trusted_proxy_cidrs` |

## `otel` (Pure OTLP/HTTP)

| YAML Path | Standard / Gateway Env | Default / Notes |
| --- | --- | --- |
| `otel.{enabled,endpoint,protocol}` | `GATEWAY_OTEL_ENABLED`, `OTEL_SDK_DISABLED`, `OTEL_EXPORTER_OTLP_ENDPOINT` | `false`, `""`, `"http/protobuf"` only |
| `otel.{timeout,compression,headers}` | `OTEL_EXPORTER_OTLP_{TIMEOUT,COMPRESSION,HEADERS}` | `10s`, `""` (`gzip`/`none`), `os.environ/` refs |
| `otel.service_{name,version}`, `deployment_environment` | `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES` | `"ai-gateway-go"` |
| `otel.traces.{enabled,sampler,sampler_arg,capture_content}` | `OTEL_TRACES_{EXPORTER,SAMPLER,SAMPLER_ARG}` | `true`, `parentbased_always_on`, `1.0`, `false` |
| `otel.metrics.{enabled,export_interval}` | `OTEL_METRICS_EXPORTER`, `OTEL_METRIC_EXPORT_INTERVAL` | `true`, `60s` |
| `otel.logs.{enabled,min_level,sample_ratio}` | `OTEL_LOGS_EXPORTER`, `GATEWAY_OTEL_LOGS_*` | `true`, `"info"`, `1.0` |

## Neighbors

- **Depends on:** [Configuration Overview](./configuration-overview.md)
- **Related:** [Runtime Config Reference](./config-runtime-reference.md), [Telemetry (OTLP/HTTP)](./telemetry-otlp.md), [OIDC & Sessions](../security/oidc-and-sessions.md), [SSRF & Redaction](../security/ssrf-and-redaction.md), [PostgreSQL Schema](../finops/postgres-schema.md), [Redis Keyspace](../finops/redis-keyspace.md)
