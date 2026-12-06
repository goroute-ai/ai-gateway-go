package server

import (
	"errors"
	"net/http"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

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

// writeConflictIfAny writes a sanitized HTTP 409 Conflict GatewayError when err wraps
// storage.ErrConflict, returning true if the response was handled.
func writeConflictIfAny(w http.ResponseWriter, err error, code, message string) bool {
	if !errors.Is(err, storage.ErrConflict) {
		return false
	}
	if code == "" {
		code = "already_exists"
	}
	if message == "" {
		message = "Resource already exists"
	}
	httpx.WriteHTTPError(w, &domain.GatewayError{
		StatusCode: http.StatusConflict,
		Type:       domain.ErrorTypeInvalidRequest,
		Code:       code,
		Message:    message,
	})
	return true
}
