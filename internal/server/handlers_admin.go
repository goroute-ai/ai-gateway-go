package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
)

const (
	maxAdminRequestBodyBytes     = 2 << 20 // 2 MiB
	adminFieldStatus             = "status"
	adminFieldProvider           = "provider"
	adminFieldTeamID             = "team_id"
	adminFieldUserID             = "user_id"
	adminFieldServer             = "server"
	adminFieldUser               = "user"
	adminStatusDeleted           = "deleted"
	adminStatusCompleted         = "completed"
	errCodeUnauthenticated       = "unauthenticated"
	errCodeCrossTeamAccessDenied = "cross_team_access_denied"
	errCodeInvalidJSONBody       = "invalid_json_body"
)

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *GatewayServer) authorizeAdmin(w http.ResponseWriter, r *http.Request, targetOrgID string, write bool) (*domain.OperatorContext, bool) {
	op, err := s.checkAdminAuth(r, targetOrgID, write)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return nil, false
	}
	return op, true
}

func (s *GatewayServer) checkAdminAuth(r *http.Request, targetOrgID string, write bool) (*domain.OperatorContext, error) {
	op := auth.OperatorFromContext(r.Context())
	if err := auth.AuthorizeAdminAction(op, targetOrgID, write); err != nil {
		return nil, err
	}
	if s.customAuthorizer != nil {
		action := auth.AuthzActionAdminRead
		if write {
			action = auth.AuthzActionAdminWrite
		}
		if err := s.evaluateCustomAuthorizer(r.Context(), &auth.AuthzRequest{
			Operator:     op,
			Action:       action,
			ResourceType: "admin_api",
			ResourceID:   targetOrgID,
			HTTPMethod:   r.Method,
			HTTPPath:     r.URL.Path,
		}); err != nil {
			return nil, err
		}
	}
	return op, nil
}

func (s *GatewayServer) authorizeTeamAdmin(w http.ResponseWriter, r *http.Request, targetOrgID, targetTeamID string, write bool) (*domain.OperatorContext, bool) {
	op, err := s.checkTeamAdminAuth(r, targetOrgID, targetTeamID, write)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return nil, false
	}
	return op, true
}

func (s *GatewayServer) checkTeamAdminAuth(r *http.Request, targetOrgID, targetTeamID string, write bool) (*domain.OperatorContext, error) {
	op := auth.OperatorFromContext(r.Context())
	if err := auth.AuthorizeTeamAdminAction(op, targetOrgID, targetTeamID, write); err != nil {
		return nil, err
	}
	if s.customAuthorizer != nil {
		action := auth.AuthzActionAdminRead
		if write {
			action = auth.AuthzActionAdminWrite
		}
		resID := targetOrgID
		if targetTeamID != "" {
			resID = targetOrgID + "/" + targetTeamID
		}
		if err := s.evaluateCustomAuthorizer(r.Context(), &auth.AuthzRequest{
			Operator:     op,
			Action:       action,
			ResourceType: "admin_team_api",
			ResourceID:   resID,
			HTTPMethod:   r.Method,
			HTTPPath:     r.URL.Path,
		}); err != nil {
			return nil, err
		}
	}
	return op, nil
}

func ensureOperatorCanMutateTargetRole(w http.ResponseWriter, op *domain.OperatorContext, targetRole domain.Role, resource string) bool {
	if gwErr := controlplane.ValidateOperatorCanMutateTargetRole(op, targetRole, resource); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return false
	}
	return true
}

func (s *GatewayServer) authorizeCustomBaseURL(op *domain.OperatorContext, cleanBaseURL string) *domain.GatewayError {
	return controlplane.AuthorizeCustomBaseURL(s.cfg, op, cleanBaseURL)
}

func validateCredentialHeaders(headers map[string]string) *domain.GatewayError {
	return controlplane.ValidateCredentialHeaders(headers)
}

func validateGuardrailPolicy(pol *domain.GuardrailPolicy) *domain.GatewayError {
	return controlplane.ValidateGuardrailPolicy(pol)
}

func validateThrottleRequiresRateLimit(w http.ResponseWriter, throttle bool, rpm, tpm int) bool {
	if err := controlplane.ValidateThrottleRequiresRateLimit(throttle, rpm, tpm); err != nil {
		httpx.WriteHTTPError(w, err)
		return false
	}
	return true
}

func resolveScopedOrgID(r *http.Request, explicitOrgID string) string {
	explicitOrgID = strings.TrimSpace(explicitOrgID)
	if explicitOrgID != "" {
		return explicitOrgID
	}
	if op := auth.OperatorFromContext(r.Context()); op != nil && op.Role != domain.OperatorRolePlatformAdmin {
		return op.OrgID
	}
	return ""
}

func resolveScopedTeamID(r *http.Request, explicitTeamID string) string {
	explicitTeamID = strings.TrimSpace(explicitTeamID)
	if explicitTeamID != "" {
		return explicitTeamID
	}
	if op := auth.OperatorFromContext(r.Context()); op != nil && op.Role == domain.OperatorRoleTeamAdmin {
		return op.TeamID
	}
	return ""
}

func (s *GatewayServer) audit(ctx context.Context, orgID, action, resource, resourceID string, details map[string]any) {
	s.auditWithDiff(ctx, orgID, action, resource, resourceID, details, nil, nil)
}

func decodeAdminJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	mode := adminStrictJSONModeFromContext(r.Context())
	//nolint:revive // avoid returning typed-nil *domain.GatewayError as non-nil error interface
	if gwErr := decodeAdminJSONWithMode(w, r, dst, mode); gwErr != nil {
		return gwErr
	}
	return nil
}

func writeStorageLookupError(w http.ResponseWriter, err error, code, notFoundMsg string) {
	httpx.WriteHTTPError(w, controlplane.TranslateStorageLookupError(err, code, notFoundMsg))
}

func redactURLPassword(raw string) string {
	return controlplane.RedactURLPassword(raw)
}

func redactHeaders(headers map[string]string) map[string]string {
	return controlplane.RedactHeaders(headers)
}

type optionalStringSlice = controlplane.OptionalStringSlice

func verifyExplicitOrgMatch(w http.ResponseWriter, r *http.Request, targetOrgID string, bodyOrgID *string) bool {
	if queryOrgID := strings.TrimSpace(r.URL.Query().Get("org_id")); queryOrgID != "" && queryOrgID != targetOrgID {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodeCrossOrgAccessDenied,
			Message:    "Target resource does not belong to the requested organization",
		})
		return false
	}
	if bodyOrgID != nil {
		if explicit := strings.TrimSpace(*bodyOrgID); explicit != "" && explicit != targetOrgID {
			httpx.WriteHTTPError(w, &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       errCodeCrossOrgAccessDenied,
				Message:    "Target resource does not belong to the requested organization",
			})
			return false
		}
	}
	return true
}

func sanitizeRuntimeConfig(cfg *config.Config) map[string]any {
	return controlplane.SanitizeRuntimeConfig(cfg)
}

func serveTeamScopedPaginatedList[T any](
	s *GatewayServer,
	w http.ResponseWriter,
	r *http.Request,
	fetch func(ctx context.Context, orgID, teamID string) ([]T, error),
) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	teamID := resolveScopedTeamID(r, r.URL.Query().Get(adminFieldTeamID))
	if _, ok := s.authorizeTeamAdmin(w, r, orgID, teamID, false); !ok {
		return
	}
	items, err := fetch(r.Context(), orgID, teamID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, items)
	if !ok {
		return
	}
	writePaginatedList(w, page, total, limit, offset)
}
