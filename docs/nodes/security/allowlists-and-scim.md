---
id: security-allowlists-and-scim
title: Tri-State Allowlists, ABAC Rules, JWT Mappings, SCIM v2 & Delegation
kind: architecture
hub: security-and-identity
summary: Tri-state JSON allowlist semantics (nil inherit vs [] deny all), JWT claim-to-key mappings, dynamic ABAC AccessGroupRules, atomic SCIM v2 sync, and narrowing delegation.
code_paths:
  - internal/auth/access_rules.go
  - internal/auth/impersonation.go
  - internal/auth/resolver.go
  - internal/auth/invalidation_replay.go
  - internal/scim/service.go
  - internal/scim/users.go
  - internal/scim/groups.go
  - internal/server/handlers_scim.go
  - internal/server/handlers_jwt_mappings.go
  - internal/server/handlers_access_rules.go
tests:
  - internal/auth/access_rules_test.go
  - internal/auth/delegation_narrowing_test.go
  - internal/auth/client_app_middleware_test.go
  - internal/scim/scim_test.go
  - internal/server/admin_tristate_and_aliases_test.go
  - tests/e2e/identity_lifecycle_scim_test.go
depends_on:
  - security-rbac-and-capabilities
  - security-oidc-and-sessions
related:
  - protocols-mcp-hub
  - protocols-a2a-protocol
  - finops-postgres-schema
rules:
  - .agents/rules/00-core-invariants.md
  - .agents/rules/20-security-and-auth.md
skills:
  - goroute-navigate
  - goroute-go-review
source_of_truth:
  - internal/auth/rbac.go
  - internal/auth/access_rules.go
  - internal/scim/service.go
---

# Tri-State Allowlists, ABAC Rules, JWT Mappings, SCIM v2 & Delegation

GoRoute governs resource allowlists, federated identity bindings, directory provisioning, and delegation with fail-closed tri-state semantics and tenant-scoped transactions.

## Tri-State Allowlist Semantics (`nil` vs `[]` vs `[...]`)

Applied to `allowed_mcp_servers`, `allowed_mcp_tools`, `allowed_mcp_toolsets`, `allowed_a2a_agents`, and `allowed_client_apps` across `VirtualKey`, `Project`, and `Team` (JSON struct tags **never** use `,omitempty`; `PUT` updates decode via `optionalStringSlice`):

| JSON Value | Go Value | SQL Value | Meaning & Precedence |
| --- | --- | --- | --- |
| `[]` | `[]string{}` (non-nil) | `[]` | **Explicit Deny All:** Blocks access (`403`), overriding Project, Team, Unified Access Group, and Dynamic `AccessGroupRule` grants. |
| `["a", "b"]` | `[]string{"a", "b"}` | `["a","b"]` | **Explicit Allowlist:** Permits exact or wildcard entries, intersected with parent scopes or extended by eligible Access Groups. |
| `null` | `nil` | `NULL` | **Inherit:** Defers to parent (`Key -> Project -> Team`) and accepts Unified Access Group / Dynamic `AccessGroupRule` grants. |

- **Single-Call Creation Default (`POST /admin/v1/keys`):** Omitted `allowed_mcp_servers`, `allowed_a2a_agents`, and `allowed_client_apps` default to `[]` (**Deny All**). Passing explicit JSON `null` creates the key as **Inherit** in one request.
- **Client App Header Guard (`X-Gateway-Client-App` / `X-Client-App`):** Keys/teams with a non-wildcard `allowed_client_apps` allowlist reject omitted headers with `403 client_app_required`; set `auth.require_client_app_header: true` to require it globally.

## Dynamic ABAC Rules & JWT Claim Mappings

- **Unified Access Groups (`POST /admin/v1/access-groups`):** Reusable bundles attaching models, MCP servers/tools, A2A agents, and shared budgets to principals (`key`, `team`, `user`, `project`, `org`). Once members are attached, those models become gated (`403 model_access_group_denied` for non-members).
- **Dynamic `AccessGroupRule` (`internal/auth/access_rules.go`):** Priority-ordered ABAC rules matching trusted attributes (`jwt_claims.<path>`, `user_id`, `email`, `user_role`, `team_id`, `issuer`) with `equals`, `contains`, `prefix`, or `in_list` to grant `access_group_id` or resource allowlists dynamically. Mutations broadcast `rbac_mag` / `rbac_access_rules` Redis Pub/Sub invalidations.
- **JWT Claim-to-Key Mappings (`POST /admin/v1/jwt-mappings`, `internal/auth/resolver.go`):** Binds `(org_id, issuer, claim_name, claim_value)` to a governed `virtual_key_id` within the verified tenant so full key allowlists, quotas, and budgets apply automatically.

## SCIM 2.0 Atomic Provisioning (`internal/scim/`)

- Endpoints `/scim/v2/Users` and `/scim/v2/Groups` execute strictly within the bearer token's `org_id`.
- Group rename and membership updates apply inside a **single PostgreSQL transaction**, rejecting cross-org user attachment and preventing `org_admin` from modifying `platform_admin` accounts (`scim_platform_admin_test.go`).
- Setting `scim_active: false` immediately blocks all virtual keys, JWT access, and active browser sessions for that user across replicas via `auth_invalidation_events` and Redis Pub/Sub (`internal/auth/invalidation_replay.go`).

## Delegation & Impersonation Narrowing (`internal/auth/impersonation.go`)

- Keys with `can_impersonate: true` may pass `X-Gateway-Delegated-User-Id` and `X-Gateway-Delegated-Team-Id`.
- Delegation strictly **narrows** privileges—intersecting allowlists and taking the minimum of rate/budget limits—and can never escalate permissions. Operator impersonation records `operator.impersonated` audit logs.

## Neighbors

- **Depends on:** [RBAC & Capabilities](./rbac-and-capabilities.md), [OIDC & Sessions](./oidc-and-sessions.md)
- **Related:** [MCP Hub](../protocols/mcp-hub.md), [A2A Protocol](../protocols/a2a-protocol.md), [PostgreSQL Schema](../finops/postgres-schema.md)
