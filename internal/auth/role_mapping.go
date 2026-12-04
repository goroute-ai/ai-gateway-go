package auth

import (
	"slices"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

const (
	// RoleMappingStrategyHighestPrivilege selects the highest-privilege GoRoute role matched across all groups.
	RoleMappingStrategyHighestPrivilege = "highest_privilege"
	// RoleMappingStrategyFirstMatch selects the first matching rule in configured order.
	RoleMappingStrategyFirstMatch = "first_match"
)

// GroupRoleMappingRule maps an IdP group or realm-role string to a GoRoute role.
type GroupRoleMappingRule struct {
	Group string `yaml:"group" json:"group"`
	Role  string `yaml:"role" json:"role"`
}

func rolePrivilegeRank(role domain.Role) int {
	switch role {
	case domain.RolePlatformAdmin:
		return 70
	case domain.RoleOrgAdmin:
		return 60
	case domain.RoleTeamAdmin:
		return 50
	case domain.RoleOrgViewer:
		return 40
	case domain.RoleDeveloper:
		return 30
	case domain.RoleServiceAccount:
		return 20
	case domain.RoleViewer:
		return 10
	default:
		return 0
	}
}

// ResolveMappedRole determines the effective GoRoute role from IdP group memberships,
// declarative group_role_mappings, direct role claim, and default_role fallback.
//
// Security invariant: platform_admin is NEVER granted from external claims or group
// mappings unless allowPrivilegedClaims is true.
func ResolveMappedRole(
	directRole string,
	groups []string,
	mappings []GroupRoleMappingRule,
	strategy string,
	defaultRole string,
	allowPrivilegedClaims bool,
) domain.Role {
	strategy = strings.ToLower(strings.TrimSpace(strategy))
	if strategy == "" {
		strategy = RoleMappingStrategyHighestPrivilege
	}

	if len(groups) > 0 && len(mappings) > 0 {
		groupSet := make(map[string]struct{}, len(groups))
		for _, g := range groups {
			if trimmed := strings.TrimSpace(g); trimmed != "" {
				groupSet[trimmed] = struct{}{}
			}
		}

		var bestRole domain.Role
		bestRank := -1
		for _, rule := range mappings {
			grp := strings.TrimSpace(rule.Group)
			if grp == "" {
				continue
			}
			if _, ok := groupSet[grp]; !ok {
				continue
			}
			candidate, ok := parseValidDomainRole(rule.Role)
			if !ok {
				continue
			}
			if candidate == domain.RolePlatformAdmin && !allowPrivilegedClaims {
				continue
			}
			if strategy == RoleMappingStrategyFirstMatch {
				return candidate
			}
			rank := rolePrivilegeRank(candidate)
			if rank > bestRank {
				bestRank = rank
				bestRole = candidate
			}
		}
		if bestRole != "" {
			return bestRole
		}
	}

	if role, ok := parseValidDomainRole(directRole); ok {
		if !isPrivilegedDirectRoleClaim(role) || allowPrivilegedClaims {
			return role
		}
	}
	if role, ok := parseValidDomainRole(defaultRole); ok {
		return role
	}
	return domain.RoleDeveloper
}

func isPrivilegedDirectRoleClaim(role domain.Role) bool {
	switch role {
	case domain.RolePlatformAdmin, domain.RoleOrgAdmin, domain.RoleTeamAdmin:
		return true
	default:
		return false
	}
}

func normalizeTrimmedSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ResolveAuthorizedOrgID enforces per-issuer organization binding across all federated
// authentication paths (data-plane JWT, control-plane JWT, interactive SSO, and introspection).
//
// Rules:
//   - When allowOrgClaim is false: claimOrgID is rejected unless empty or equal to defaultOrgID.
//   - When allowOrgClaim is true: claimOrgID (or defaultOrgID fallback) is accepted only if
//     allowedOrgIDs is empty or contains the resolved orgID.
//   - If resolved orgID is still empty, returns 401 missing_org_id.
func ResolveAuthorizedOrgID(claimOrgID, defaultOrgID string, allowedOrgIDs []string, allowOrgClaim bool) (string, *domain.GatewayError) {
	claimOrgID = strings.TrimSpace(claimOrgID)
	defaultOrgID = strings.TrimSpace(defaultOrgID)

	var orgID string
	if !allowOrgClaim {
		if claimOrgID != "" && claimOrgID != defaultOrgID {
			return "", &domain.GatewayError{
				StatusCode:  403,
				Type:        domain.ErrorTypePermission,
				Code:        "org_claim_not_allowed",
				Message:     "Identity provider is not permitted to select organization via org_id claim",
				AuthFailure: false,
			}
		}
		orgID = defaultOrgID
	} else {
		orgID = claimOrgID
		if orgID == "" {
			orgID = defaultOrgID
		}
	}

	if orgID == "" {
		return "", &domain.GatewayError{
			StatusCode:  401,
			Type:        domain.ErrorTypeAuthentication,
			Code:        "missing_org_id",
			Message:     "Authenticated identity is missing an authorized organization binding",
			AuthFailure: true,
		}
	}

	if len(allowedOrgIDs) > 0 {
		allowed := false
		for _, candidate := range allowedOrgIDs {
			if strings.TrimSpace(candidate) == orgID {
				allowed = true
				break
			}
		}
		if !allowed {
			return "", &domain.GatewayError{
				StatusCode:  403,
				Type:        domain.ErrorTypePermission,
				Code:        "org_not_allowed",
				Message:     "Identity provider is not authorized for the target organization",
				AuthFailure: false,
			}
		}
	}

	return orgID, nil
}

// CanJITProvisionOrg checks whether JIT auto-provisioning into orgID is permitted under
// the issuer's explicit org policy when jitRequireMembership is true.
func CanJITProvisionOrg(orgID, defaultOrgID string, allowedOrgIDs []string, allowOrgClaim, jitRequireMembership bool) bool {
	if !jitRequireMembership {
		return true
	}
	orgID = strings.TrimSpace(orgID)
	defaultOrgID = strings.TrimSpace(defaultOrgID)
	if orgID == "" {
		return false
	}
	if orgID == defaultOrgID {
		return true
	}
	if !allowOrgClaim {
		return false
	}
	for _, candidate := range allowedOrgIDs {
		if strings.TrimSpace(candidate) == orgID {
			return true
		}
	}
	return false
}

// ResolveMappedTeamID resolves the user's target team_id from explicit team_ids claims,
// declarative group_team_mappings (iterated deterministically), and default_team_id fallback.
func ResolveMappedTeamID(
	claimTeamIDs []string,
	groups []string,
	groupTeamMappings map[string]string,
	defaultTeamID string,
) string {
	for _, tid := range claimTeamIDs {
		if trimmed := strings.TrimSpace(tid); trimmed != "" {
			return trimmed
		}
	}
	if len(groups) > 0 && len(groupTeamMappings) > 0 {
		sortedGroups := slices.Clone(groups)
		slices.Sort(sortedGroups)
		for _, g := range sortedGroups {
			if mapped := strings.TrimSpace(groupTeamMappings[strings.TrimSpace(g)]); mapped != "" {
				return mapped
			}
		}
	}
	return strings.TrimSpace(defaultTeamID)
}
