package server

const (
	errCodeBudgetEstimateUnavailable = "budget_estimate_unavailable"
	errCodeInvalidBudget             = "invalid_budget"
	errCodeInvalidSoftBudget         = "invalid_soft_budget"
	errCodeInvalidRPMLimit           = "invalid_rpm_limit"
	errCodeInvalidTPMLimit           = "invalid_tpm_limit"
	errCodeCrossOrgAccessDenied      = "cross_org_access_denied"
	errCodePlatformAdminRequired     = "platform_admin_required"
	errCodeInsufficientPermissions   = "insufficient_permissions"
	errCodeDeploymentNotFound        = "deployment_not_found"
	errCodeTeamNotFound              = "team_not_found"
	errMsgDeploymentNotFound         = "Deployment not found"
	errMsgTeamNotFound               = "Team not found"
	errMsgBudgetEstimateUnavailable  = "A safe upper-bound cost could not be calculated before dispatch"
	errMsgMaxBudgetNegative          = "max_budget_micros cannot be negative"
	errMsgSoftBudgetNegative         = "soft_budget_micros cannot be negative"
	errMsgRPMLimitNegative           = "rpm_limit cannot be negative"
	errMsgTPMLimitNegative           = "tpm_limit cannot be negative"
)
