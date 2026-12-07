---
id: security-oidc-and-sessions
title: OIDC Federation, Operator Sessions & Break-Glass Auth
kind: architecture
hub: security-and-identity
summary: Vendor-neutral OIDC PKCE (browser and CLI), strict (org_id, oidc_issuer, oidc_subject) federation, HMAC goroute_session cookies, CSRF, RP-Initiated Logout, and break-glass master key isolation.
code_paths:
  - internal/auth/sso.go
  - internal/auth/sso_service.go
  - internal/auth/sso_provisioning.go
  - internal/auth/jwt.go
  - internal/auth/introspection.go
  - internal/auth/role_mapping.go
  - internal/auth/session/session.go
  - internal/server/handlers_sso.go
  - internal/server/auth_rate_limit.go
tests:
  - internal/auth/sso_test.go
  - internal/auth/sso_service_test.go
  - internal/auth/session/session_test.go
  - internal/auth/jwt_multi_issuer_test.go
  - internal/server/handlers_sso_oidc_test.go
  - internal/server/cli_sso_approval_test.go
  - tests/e2e/operator_sso_iam_test.go
depends_on:
  - platform-system-topology
  - security-vault-and-kek-rotation
  - security-ssrf-and-redaction
related:
  - security-rbac-and-capabilities
  - security-allowlists-and-scim
  - finops-redis-keyspace
  - protocols-operator-web-ui
rules:
  - .agents/rules/00-core-invariants.md
  - .agents/rules/20-security-and-auth.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/auth/sso.go
  - internal/auth/session/session.go
  - internal/auth/jwt.go
---

# OIDC Federation, Operator Sessions & Break-Glass Auth

GoRoute delegates human authentication exclusively to external OIDC identity providers (no local username/password authentication) and isolates operator sessions from data-plane virtual keys.

## OIDC PKCE Flows (Browser & CLI)

- **Browser Login (`/auth/sso/{provider}/login` → `/callback`):** Generates PKCE `S256` verifier/challenge and binds state to an `HttpOnly; SameSite=Lax` `goroute_sso_state` cookie verified in constant time on callback. Auth-start routes are rate-limited by `internal/server/auth_rate_limit.go`.
- **CLI Device Approval (`/ui/cli`):** Issues a short-lived (`5m`) `cli_approval`-scoped session (`session.ScopeCLIApproval`) restricted solely to CLI approval endpoints so non-admin developers can approve CLI logins without control-plane privileges.
- **RP-Initiated Logout (`/auth/logout`):** Encrypts the provider `id_token` at rest in `operator_sessions` via Vault AAD binding and passes `id_token_hint` on logout while revoking the session locally and in Redis.

## Strict Identity Federation & Role Mapping

- **Asymmetric-Only Multi-Issuer JWT (`internal/auth/jwt.go`):** Validates `RS256`–`PS512`, `ES256`–`ES512`, and `EdDSA` via SSRF-protected JWKS discovery with singleflight refresh and stale-JWKS survival during IdP outages. Rejects `HS256`, `alg: "none"`, `oauth-id-jag+jwt`, wrong `aud`, unverified email, and disallowed `allowed_email_domains`.
- **Federated Identity Key:** Users bind strictly by `(org_id, oidc_issuer, oidc_subject)`. Cross-issuer email linking is disabled; legacy subject-only rows resolve only when an org has one unambiguous trusted issuer.
- **RFC 7662 Introspection (`internal/auth/introspection.go`):** Validates opaque bearer tokens against IdP introspection/UserInfo endpoints with short TTL caching.
- **SSO Role Mapping (`internal/auth/role_mapping.go`):** Maps `claim_mapping` (`org_id`, `role`, `groups`), `group_role_mappings` (`highest_privilege` or `first_match`), and `group_team_mappings`. `platform_admin` is blocked from external claims unless `allow_privileged_role_claims: true`. When `sync_roles_on_login: true` detects a role change, GoRoute revokes all active user sessions across replicas (`RevokeAllUserSessions`) and records `sso.role_synced`.

## Operator Sessions, CSRF & Break-Glass Isolation

- **Signed Cookie (`internal/auth/session/session.go`):** Issues `HttpOnly`, `Secure` (production), `SameSite` `goroute_session` JWTs (`iss: "goroute-control-plane"`, `aud: "goroute-control-plane-session"`, default `24h` TTL) signed with a 32-byte HMAC-SHA256 key (`session.DeriveSecret`).
- **Distributed Revocation & Fail-Closed Checks:** Backed by PostgreSQL `operator_sessions` and Redis `gw:auth:session:{active,revoked}:{jti}` with Pub/Sub `session_revoked` eviction. Sessions fail closed on user deactivation, SCIM deprovisioning, or DB lookup errors.
- **CSRF Enforcement:** Every cookie-authenticated mutating request (`POST`, `PUT`, `PATCH`, `DELETE`) must carry a matching `X-CSRF-Token` header (`403` otherwise).
- **Break-Glass Master Key (`GATEWAY_MASTER_ADMIN_KEY`):** Kept strictly on `/admin/v1/*` by default (`auth.allow_master_key_data_plane: false`, returning `401` on `/v1/*`). Embedded SDK `gateway.New()` generates an ephemeral 256-bit key unless configured explicitly; `Client.WithKey(...)` clears any inherited master key.

## Neighbors

- **Depends on:** [System Topology](../platform/system-topology.md), [Vault & KEK Rotation](./vault-and-kek-rotation.md), [SSRF & Redaction](./ssrf-and-redaction.md)
- **Related:** [RBAC & Capabilities](./rbac-and-capabilities.md), [Allowlists & SCIM](./allowlists-and-scim.md), [Redis Keyspace](../finops/redis-keyspace.md), [Operator Web UI](../protocols/operator-web-ui.md)
