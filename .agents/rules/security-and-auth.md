---
trigger: glob
globs: "internal/auth/**, internal/security/**, internal/server/**, internal/guardrails/**, internal/redaction/**, internal/config/**, internal/mcp/**, internal/a2a/**, internal/observability/**"
description: "Security boundaries, OIDC-only federation, RBAC tri-state allowlists, Vault KEKs, SSRF policy, and guardrail invariants."
---

# Security, Auth & Guardrails Rules

- **Vendor-Neutral OIDC-Only Federation**:
  - Never reintroduce local operator passwords (`user_credentials`, `/auth/login`, `/auth/password`), symmetric `HS256` `auth.jwt_secret`, reverse-proxy header auth, or proprietary SSO presets.
  - Preserve issuer-bound federated identities `(org_id, oidc_issuer, oidc_subject)`, PKCE `S256` browser/CLI flows, RP-Initiated Logout (`id_token_hint`), and emergency break-glass access (`GATEWAY_MASTER_ADMIN_KEY`).
  - Hardcoded default `master_admin_key`, `master_encryption_key`, and `postgres_dsn` values are removed from `config.Default()`. Retired publicly known default keys must be rejected across **all** environments via SHA-256 digests (`rejectKnownDefaultMasterKeys`). All non-dev environments (`IsNonDevEnvironment()`) must reject weak/placeholder secrets, `< 32`-byte `auth.session_secret`, duplicate master/session keys, missing `audience` on `auth.oidc_issuers[]`, wildcard/HTTP CORS origins, unverified PostgreSQL TLS (unless `storage.allow_insecure_postgres_tls: true`), unencrypted storage/cache Redis (unless `allow_insecure_redis_tls: true`), and global `allow_private_networks` / `allow_insecure_http` / `allow_loopback_http`. Keep `security.vault.allow_legacy_aad_fallback: false` and `discovery.auto_approve: false` by default, and preserve `-validate-config` offline validation.
- **Tri-State Allowlists & Fail-Closed Authorization**:
  - Preserve tri-state JSON allowlist semantics (`null` = Inherit vs `[]` = Deny All) using `optionalStringSlice` and explicit JSON tags **without `,omitempty`** on `IdentityContext`, `Team`, `Project`, and `VirtualKey`.
  - Keep `ExternalAuthorizer` (`auth.external_authorizer` / `WithCustomAuthorizer`), `team_admin` role-hierarchy boundaries, `allowed_routing_tags` / `allowed_deployments` filtering, and direct `/mcp` 3-state `allowed_mcp_servers` / `allowed_mcp_tools` / `allowed_mcp_toolsets` checks fail-closed.
- **Egress SSRF, BaseURL & Media Isolation**:
  - Validate admin credential `BaseURL` inputs and adapter `ListModels` targets via `adapter.ValidateAndResolveBaseURL`.
  - Keep private-network preflight probes restricted to `platform_admin`.
  - Route untrusted user media fetches strictly through the isolated HTTPS-only `DefaultPublicMediaPolicy` (`mediaPolicy`/`mediaClient`).
- **Vault, KEKs, Redaction & HTTP Headers**:
  - Keep provider secrets, staged rotation keys, operator `id_token` metadata, and `MCPServer.StaticHeaders` AAD-bound AES-256-GCM envelope-encrypted with rolling KEK support (`auth.previous_master_encryption_keys`) and atomic Postgres/Memory KEK rotation; derive MCP cache HMAC keys via HKDF-SHA256 (`goroute/mcp-cache-hmac/v1`) instead of reusing raw `master_encryption_key`.
  - Preserve global `HostAllowlistMiddleware` (`server.allowed_hosts`, exempting `/healthz` and `/readyz`), `SecurityHeadersMiddleware` strict CSP (`default-src 'self'; script-src 'self'; frame-ancestors 'none'` on `/ui/*`; `default-src 'none'; frame-ancestors 'none'` on non-UI/admin routes), `Cache-Control: no-store` on `/auth/*`, `/admin/v1/*`, `/v1/self/*`, and `/v1/key/info`, CSRF `X-CSRF-Token` checks on cookie mutations, and pre-first-chunk `X-Gateway-*` CORS exposure headers.
  - Omit `storage_path` from `/v1/files` (`FileObject`), keep unauthenticated `/readyz` failure bodies static (`storage_unavailable`/`redis_unavailable`), and scrub logs, spans, pre-logger startup errors, and HTTP 500 responses through `internal/redaction`.
- **Guardrails**: Preserve built-in `StreamRedactor` and external `post_call` sliding-window inspection, `flushStreamGuardrailBeforeFinish` ordering, canonical action precedence via `domain.PromoteGuardrailAction` (`block > redact > audit`), precision-preserving `json.Number` MCP scalar-leaf DLP, bounded `blocked_keywords` (`64` / `256 B` / `8192 B` / `2048 B` holdback), fail-closed handling for removed `prompt_injection_action: "redact"` and ambiguous `generic_http`/`openai_moderation` responses, `logging_only` audit emission, and `guardrail.triggered` / `X-Gateway-Guardrail-Action` / `X-Gateway-Output-Redacted` parity.
