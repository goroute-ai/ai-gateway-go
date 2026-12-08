---
id: security-rbac-and-capabilities
title: RBAC Hierarchy, External Authorizers & 19 Capabilities
kind: reference
hub: security-and-identity
summary: 7-role RBAC hierarchy, team_admin bounds, fail-closed pipeline, Webhook/OPA external authorizers, SDK hooks, and all 19 access-control capabilities.
code_paths:
  - internal/domain/identity.go
  - internal/auth/rbac.go
  - internal/auth/authorizer.go
  - internal/auth/middleware.go
  - internal/auth/service.go
  - internal/auth/extractor.go
  - internal/auth/exports.go
  - internal/controlplane/validation.go
tests:
  - internal/auth/authorizer_test.go
  - internal/auth/control_plane_endpoint_policy_test.go
  - internal/auth/resolve_vk_identity_test.go
  - internal/server/admin_rbac_test.go
  - internal/server/team_admin_rbac_test.go
  - internal/server/handlers_authorization_test.go
  - tests/e2e/security_boundaries_test.go
depends_on:
  - platform-system-topology
  - platform-error-taxonomy
  - security-oidc-and-sessions
related:
  - security-allowlists-and-scim
  - finops-rate-limits-and-quotas
  - finops-siem-and-batch-outboxes
  - protocols-go-sdk-embedded
rules:
  - AGENTS.md
  - .agents/rules/20-security-and-auth.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/auth/rbac.go
  - internal/auth/authorizer.go
  - internal/domain/identity.go
---

# RBAC Hierarchy, External Authorizers & 19 Capabilities

Every request runs a fail-closed chain: credential extraction → endpoint/key-type/CSRF/delegation checks → ABAC & access-group enrichment → RBAC → external/SDK authorizer → Redis Lua quotas → audit. Virtual-key identity resolution (`internal/auth/service.go`) clones allowlists via `slices.Clone` (`nil` Inherit vs `[]` Deny All) and returns `503 organization_policy_unavailable` on transient DB errors rather than masking outages as `403`.

## 7-Role Hierarchy (`internal/domain/identity.go`)

| Rank | Role | Control Plane (`/admin/v1/*`) | Data Plane (`/v1/*`, `/mcp*`, `/a2a/*`) |
| :-: | --- | --- | --- |
| 70 | `platform_admin` | Cross-org R/W, `/admin/v1/config`, KEK rotation, global models | Allowed within scopes |
| 60 | `org_admin` | Own `org_id` R/W; blocks `platform_admin` mutations (`403 platform_admin_required`) | Own `org_id` |
| 50 | `team_admin` | Own `(org_id, team_id)` CRUD; blocks cross-team, `can_impersonate`, wildcard/`/admin`/`/scim` | Own `team_id` |
| 40 | `org_viewer` | Own `org_id` read-only (`GET`); writes `403 read_only_role` | Own `org_id` |
| 30 | `developer` | Denied (`403`); opt-in `/v1/self/keys` | Assigned scopes |
| 20 | `service_account` | Denied (`403`) | Machine-to-machine |
| 10 | `viewer` | Denied (`403`; legacy opt-in `auth.allow_viewer_control_plane_read`) | Assigned scopes |

## External & SDK Authorizers (`internal/auth/authorizer.go`)

- **Standalone (`auth.external_authorizer`):** `"webhook"` (`{"allow": bool}`) or `"opa"` (`{"input": AuthzRequest}`), HMAC-signed (`X-GoRoute-Signature-256: sha256=<hex>`) over SSRF transport on `inference:invoke`, `mcp:tool:call`, `a2a:agent:invoke`, `admin:read`, `admin:write`; default `fail_mode: "closed"` (`503 external_authorizer_unavailable`).
- **SDK (`pkg/gateway`):** `WithCustomAuthenticator` (`Off`/`On`/`Auto`, `*gateway.AuthError`) and `WithCustomAuthorizer` (`403` deny / `503` error).

## 19 Access-Control Capabilities

| # | Capability | Enforcement |
| :-: | --- | --- |
| 1 | **Models** | `Key/Project/TeamMember/Team` wildcards, `ModelAccessGroup`, Org Subscriptions (`403 provider_not_subscribed`), Org Policies (`403 model_disabled_by_org_policy`) |
| 2 | **Deployments** | `allowed_deployments` (`Key ∩ Project ∩ Team`), unconditional `allowed_routing_tags` |
| 3 | **MCP Servers** | Tri-state `allowed_mcp_servers` on `/mcp` and `/mcp/{slug}` (`403 mcp_server_restricted`) |
| 4 | **MCP Tools** | Tri-state `allowed_mcp_tools` (`server:tool`, wildcards) & `allowed_mcp_toolsets` (`403`) |
| 5 | **A2A Agents** | Tri-state `allowed_a2a_agents`, `task_visibility_mode`, kill-switch (`503 agent_killed`), `a2a/{slug}` |
| 6 | **Virtual Keys** | `key_type` (`default`/`llm_api`/`read_only`/`management`), `allowed_endpoints`, `expires_at`, `allowed_client_apps`, `vk_default` |
| 7 | **Teams** | Allowlists/budgets, `team_admin` bounds, per-member `allowed_models` (`member` → `developer`) |
| 8 | **Organizations** | `org_id` isolation (`403 cross_org_access_denied`), `is_active: false` kill-switch |
| 9 | **Projects** | Allowlists/budgets, `enforce_project_model_quota` (`403 project_model_quota_required`) |
| 10 | **RBAC** | 7-role ceiling, `org_viewer` read-only, Web UI `usePermissions.ts` parity |
| 11 | **Access Groups** | `ModelAccessGroup` bundles + priority-ordered ABAC `AccessGroupRule`s |
| 12 | **SSO Roles** | Claim/group mappings, `allow_privileged_role_claims: false`, `sync_roles_on_login` |
| 13 | **JWT & RFC 7662** | Asymmetric JWKS, `(org_id, oidc_issuer, oidc_subject)`, `jwt_key_mappings`, introspection |
| 14 | **Custom Authz** | Webhook/OPA authorizer + SDK `WithCustomAuthenticator` / `WithCustomAuthorizer` |
| 15 | **Budgets** | `int64` micro-$ windows (`hourly`..`rolling_24h`), temp boosts, soft budgets |
| 16 | **Rate Limits** | Redis Cluster Lua RPM/TPM/ITPM/OTPM/TPD/concurrency across 17 `scope_type`s |
| 17 | **Ownership** | `(org_id, team_id, project_id, user_id)` attribution, `/v1/self/keys`, deactivation coupling |
| 18 | **Admin API** | Dual-boundary master-key split, `llm_api` block, cookie CSRF, CSP/HSTS |
| 19 | **Audit & SIEM** | Cursor `audit_logs`, redaction, transactional `audit_siem_outbox` HMAC webhooks |

## Neighbors

- **Depends on:** [System Topology](../platform/system-topology.md), [Error Taxonomy](../platform/error-taxonomy.md), [OIDC & Sessions](./oidc-and-sessions.md)
- **Related:** [Allowlists & SCIM](./allowlists-and-scim.md), [Rate Limits & Quotas](../finops/rate-limits-and-quotas.md), [SIEM & Batch Outboxes](../finops/siem-and-batch-outboxes.md), [Embedded Go SDK](../protocols/go-sdk-embedded.md)
