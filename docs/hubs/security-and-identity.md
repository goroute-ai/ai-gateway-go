---
id: security-and-identity
title: Security, Identity, Cryptography & Guardrails
kind: hub
summary: OIDC PKCE federation and sessions, 7-role RBAC and 19 access-control capabilities, tri-state allowlists and SCIM v2, upstream auth, Vault/KEK rotation, SSRF/redaction, and guardrails.
children:
  - security-oidc-and-sessions
  - security-rbac-and-capabilities
  - security-allowlists-and-scim
  - security-upstream-auth
  - security-vault-and-kek-rotation
  - security-ssrf-and-redaction
  - security-guardrails
---

# Security & Identity Hub

Fail-closed authentication, multi-tenant authorization, envelope encryption, egress SSRF isolation, canonical redaction, and content/tool guardrails.

## Nodes

| Node | Kind | Covers |
| --- | --- | --- |
| [OIDC & Sessions](../nodes/security/oidc-and-sessions.md) | architecture | Vendor-neutral OIDC PKCE (browser + CLI), RP-Initiated Logout, `goroute_session` cookies, CSRF, break-glass key |
| [RBAC & Capabilities](../nodes/security/rbac-and-capabilities.md) | reference | 7-role hierarchy, `team_admin` bounds, external/SDK authorizers, and all 19 access-control capabilities |
| [Allowlists & SCIM](../nodes/security/allowlists-and-scim.md) | architecture | Tri-state allowlists (`nil` vs `[]`), JWT claim mappings, dynamic ABAC rules, SCIM v2 sync, delegation |
| [Upstream Auth](../nodes/security/upstream-auth.md) | architecture | Static, OAuth2, JWT, AWS SigV4, RFC 8693 token exchange, delegation, CIMD, distributed token cache |
| [Vault & KEK Rotation](../nodes/security/vault-and-kek-rotation.md) | architecture | AES-256-GCM AAD envelopes, multi-replica KEK staging/rotation, HKDF HMAC keys, key rotation grace windows |
| [SSRF & Redaction](../nodes/security/ssrf-and-redaction.md) | architecture | `internal/security/network` IP pinning, IPv6/NAT64 checks, BaseURL/media isolation, `internal/redaction`, CSP/headers |
| [Guardrails](../nodes/security/guardrails.md) | architecture | Built-in PII/toxicity/regex engine, `generic_http` & `openai_moderation` drivers, SSE/MCP DLP, simulator |

## Cross-Hub Links

- Back to [Knowledge Graph Root](../README.md)
- Related hubs: [Platform](./platform.md) · [Routing & Providers](./routing-and-providers.md) · [Protocols & SDK](./protocols-and-sdk.md)
