package controlplane

import (
	"context"
	"fmt"
	"net/http"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// OrgAndTeamLookup is a narrow store interface for policy ceiling checks.
type OrgAndTeamLookup interface {
	GetOrganization(ctx context.Context, id string) (*domain.Organization, error)
	GetTeam(ctx context.Context, id string) (*domain.Team, error)
}

// CheckSelfServeBudgetPolicy verifies whether a non-org-admin operator may set requestedMax on a key or team.
func CheckSelfServeBudgetPolicy(
	ctx context.Context,
	store OrgAndTeamLookup,
	op *domain.OperatorContext,
	orgID, teamID string,
	currentMax, requestedMax int64,
) error {
	if isBudgetAdmin(op) || requestedMax == currentMax {
		return nil
	}
	org, err := store.GetOrganization(ctx, orgID)
	if err != nil || org == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "self_serve_budget_policy_unavailable",
			Message:    "Unable to evaluate organization self_serve_budget_policy",
		}
	}
	policy := org.SelfServeBudgetPolicy
	if policy == "" {
		policy = domain.SelfServeBudgetDisabled
	}
	switch policy {
	case domain.SelfServeBudgetDisabled:
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "self_serve_budget_disabled",
			Message:    "Organization self_serve_budget_policy is disabled; only org_admin or platform_admin may modify budgets",
		}
	case domain.SelfServeBudgetLowerOnly:
		return checkLowerOnlySelfServeBudget(currentMax, requestedMax)
	case domain.SelfServeBudgetCeiling:
		return checkCeilingSelfServeBudget(ctx, store, org, teamID, requestedMax)
	default:
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "self_serve_budget_disabled",
			Message:    "Unsupported organization self_serve_budget_policy",
		}
	}
}

func isBudgetAdmin(op *domain.OperatorContext) bool {
	return op == nil || op.Role == domain.OperatorRolePlatformAdmin || op.Role == domain.OperatorRoleOrgAdmin
}

func checkLowerOnlySelfServeBudget(currentMax, requestedMax int64) error {
	if requestedMax == 0 || (currentMax > 0 && requestedMax > currentMax) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "self_serve_budget_policy_violation",
			Message:    "Organization self_serve_budget_policy 'lower_only' only permits lowering an existing budget cap",
		}
	}
	return nil
}

func checkCeilingSelfServeBudget(
	ctx context.Context,
	store OrgAndTeamLookup,
	org *domain.Organization,
	teamID string,
	requestedMax int64,
) error {
	ceiling := resolveSelfServeCeiling(ctx, store, org, teamID)
	if ceiling <= 0 || requestedMax == 0 || requestedMax > ceiling {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "self_serve_budget_exceeds_ceiling",
			Message:    "Requested budget exceeds parent ceiling under self_serve_budget_policy 'ceiling'",
		}
	}
	return nil
}

func resolveSelfServeCeiling(ctx context.Context, store OrgAndTeamLookup, org *domain.Organization, teamID string) int64 {
	ceiling := org.MaxBudgetMicros
	if teamID == "" {
		return ceiling
	}
	team, err := store.GetTeam(ctx, teamID)
	if err != nil || team == nil || team.MaxBudgetMicros <= 0 {
		return ceiling
	}
	if ceiling == 0 || team.MaxBudgetMicros < ceiling {
		return team.MaxBudgetMicros
	}
	return ceiling
}

// CheckGuaranteedThroughput enforces guaranteed RPM/TPM allocation sums against parent team and org ceilings.
func CheckGuaranteedThroughput(
	ctx context.Context,
	store OrgAndTeamLookup,
	govRepo storage.KeyGovernanceRepository,
	orgID, teamID, excludeKeyID string,
	reqRPM, reqTPM int,
) error {
	if store == nil || orgID == "" || (reqRPM <= 0 && reqTPM <= 0) {
		return nil
	}
	org, err := store.GetOrganization(ctx, orgID)
	if err != nil {
		org = nil
	}
	team := lookupOptionalTeam(ctx, store, teamID)
	checkOrg := hasGuaranteedThroughputLimit(org != nil && org.EnforceGuaranteedThroughput, org)
	checkTeam := team != nil && team.EnforceGuaranteedThroughput && (team.RPMLimit > 0 || team.TPMLimit > 0)
	if !checkOrg && !checkTeam {
		return nil
	}
	if govRepo == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusNotImplemented,
			Type:       domain.ErrorTypeServer,
			Code:       "governance_unsupported",
			Message:    "Configured storage repository does not support guaranteed throughput checks",
		}
	}
	if checkTeam {
		if err := checkScopeThroughput(ctx, govRepo, "team", orgID, teamID, excludeKeyID, reqRPM, reqTPM, team.RPMLimit, team.TPMLimit); err != nil {
			return err
		}
	}
	if checkOrg {
		return checkScopeThroughput(ctx, govRepo, "organization", orgID, "", excludeKeyID, reqRPM, reqTPM, org.RPMLimit, org.TPMLimit)
	}
	return nil
}

func lookupOptionalTeam(ctx context.Context, store OrgAndTeamLookup, teamID string) *domain.Team {
	if teamID == "" {
		return nil
	}
	team, _ := store.GetTeam(ctx, teamID)
	return team
}

func hasGuaranteedThroughputLimit(enforced bool, org *domain.Organization) bool {
	return enforced && org != nil && (org.RPMLimit > 0 || org.TPMLimit > 0)
}

func checkScopeThroughput(
	ctx context.Context,
	govRepo storage.KeyGovernanceRepository,
	scopeName, orgID, teamID, excludeKeyID string,
	reqRPM, reqTPM, limitRPM, limitTPM int,
) error {
	rpmSum, tpmSum, sumErr := govRepo.SumChildKeyThroughput(ctx, orgID, teamID, excludeKeyID)
	if sumErr != nil {
		return sumErr
	}
	shortScope := scopeName
	if scopeName == "organization" {
		shortScope = "org"
	}
	if limitRPM > 0 && reqRPM > 0 && rpmSum+reqRPM > limitRPM {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "throughput_allocation_exceeded",
			Message:    fmt.Sprintf("%s guaranteed throughput exceeded: allocated %d + requested %d > %s rpm_limit %d", scopeName, rpmSum, reqRPM, shortScope, limitRPM),
		}
	}
	if limitTPM > 0 && reqTPM > 0 && tpmSum+reqTPM > limitTPM {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "throughput_allocation_exceeded",
			Message:    fmt.Sprintf("%s guaranteed throughput exceeded: allocated %d + requested %d > %s tpm_limit %d", scopeName, tpmSum, reqTPM, shortScope, limitTPM),
		}
	}
	return nil
}
