---
trigger: glob
globs: "internal/auth/**, internal/security/**, internal/server/**, internal/guardrails/**, internal/redaction/**, internal/config/**"
description: "OIDC-only federation, tri-state allowlists, SSRF/media isolation, Vault AAD/KEK, HTTP headers, redaction, and guardrails."
---

# Security, Auth & Guardrails

- **OIDC-Only Federation**:
  - Never add local passwords (`user_credentials`, `/auth/login`, `/auth/password`), `HS256` `auth.jwt_secret`, proxy-header auth, or vendor SSO presets.
  - Preserve `(org_id, oidc_issuer, oidc_subject)` binding, PKCE `S256` flows, RP-Initiated Logout (`id_token_hint`), and break-glass `GATEWAY_MASTER_ADMIN_KEY`.
  - Reject retired default keys in **all** envs (`rejectKnownDefaultMasterKeys`). Non-dev (`IsNonDevEnvironment()`) enforces secret entropy/distinctness, `>= 32`-byte `session_secret`, OIDC `audience`, non-wildcard HTTPS CORS, `discovery.auto_approve: false`, `allow_legacy_aad_fallback: false`, and rejects global `allow_private_networks`/`allow_insecure_http`/`allow_loopback_http`.
- **Tri-State Allowlists & Fail-Closed RBAC**:
  - Preserve `nil` (`null` = Inherit) vs `[]` (Deny All) via `optionalStringSlice`, JSON tags **without `,omitempty`** on `IdentityContext`/`Team`/`Project`/`VirtualKey`, and `slices.Clone`.
  - Return `503 *_policy_unavailable` (incl. `organization_policy_unavailable`) on transient DB errors—never mask outages as `403`.
  - Keep `ExternalAuthorizer`, `team_admin` bounds, `allowed_routing_tags`/`allowed_deployments`, Stage 1 `PreRouter` authz, MCP allowlists, and `a2a/{slug}` fail-closed.
- **SSRF, BaseURL & Media Isolation**:
  - Validate custom `BaseURL`/`ListModels` via `adapter.ValidateAndResolveBaseURL`; block IPv6/NAT64/6to4/Teredo metadata SSRF.
  - Restrict private-network probes to `platform_admin`; route untrusted media via HTTPS-only `DefaultPublicMediaPolicy` (`mediaPolicy`/`mediaClient`).
- **Vault, KEKs & HKDF**:
  - Encrypt credentials, staged keys, `id_token` metadata, and `MCPServer.StaticHeaders` via AES-256-GCM AAD-bound Vault, rolling KEKs (`previous_master_encryption_keys`), and atomic rotation.
  - Derive MCP cache HMAC keys via HKDF-SHA256 (`goroute/mcp-cache-hmac/v1`), never raw `master_encryption_key`.
- **Headers, CSRF & Redaction**:
  - Preserve `HostAllowlistMiddleware`, `SecurityHeadersMiddleware` CSP (`frame-ancestors 'none'`), `Cache-Control: no-store` on auth/admin/self/key routes, `X-CSRF-Token` on cookie mutations, and CORS `X-Gateway-*`.
  - Omit `storage_path` on `/v1/files`, keep `/readyz` errors static, and scrub logs, spans, startup errors, and 500s via `internal/redaction`.
- **Guardrails**: Preserve `domain.PromoteGuardrailAction` (`block > redact > audit`), `StreamRedactor` + external `post_call` sliding window + `flushStreamGuardrailBeforeFinish`, `json.Number` MCP leaf DLP, bounded `blocked_keywords`, fail-closed ambiguous external responses, `logging_only` audits, and `X-Gateway-Guardrail-*` parity.
