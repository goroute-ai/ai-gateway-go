package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/a2a"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
)

func (s *GatewayServer) validateAdminOutboundURL(op *domain.OperatorContext, fieldName, rawURL string) (string, *domain.GatewayError) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return "", &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_url",
			Message:    fmt.Sprintf("%s must be a valid URL with host", fieldName),
		}
	}
	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	if scheme != "http" && scheme != "https" {
		return "", &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_url_scheme",
			Message:    fmt.Sprintf("%s must use http or https scheme", fieldName),
		}
	}
	if parsed.User != nil {
		return "", &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "url_userinfo_blocked",
			Message:    fmt.Sprintf("%s must not include URL userinfo", fieldName),
		}
	}
	if s.netPolicy != nil {
		if err := s.netPolicy.ValidateURL(parsed); err != nil {
			return "", &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "ssrf_url_blocked",
				Message:    fmt.Sprintf("%s rejected by outbound network security policy: %v", fieldName, err),
			}
		}
	}
	if gwErr := s.authorizeCustomBaseURL(op, parsed.String()); gwErr != nil {
		return "", gwErr
	}
	return parsed.String(), nil
}

func (s *GatewayServer) requestAdminAuthorizer(r *http.Request) a2a.AdminAuthorizer {
	return func(orgID string, write bool) (*domain.OperatorContext, error) {
		return s.checkAdminAuth(r, orgID, write)
	}
}

// handleAdminCreateA2AAgent registers a new A2A agent definition.
func (s *GatewayServer) handleAdminCreateA2AAgent(w http.ResponseWriter, r *http.Request) {
	var input a2a.CreateAgentInput
	if err := decodeAdminJSON(w, r, &input); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_json",
			Message:    err.Error(),
		})
		return
	}
	if input.OrgID == "" {
		input.OrgID = resolveScopedOrgID(r, "")
	}

	agent, err := s.a2aAdminService().CreateAgent(r.Context(), input, s.requestAdminAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		adminFieldStatus: "created",
		"agent":          agent,
	})
}

// handleAdminListA2AAgents lists registered A2A agents for an organization.
func (s *GatewayServer) handleAdminListA2AAgents(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	agents, err := s.a2aAdminService().ListAgents(r.Context(), orgID, s.requestAdminAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	page, total, limit, offset, ok := applyListPagination(w, r, agents)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"agents":        page,
		listFieldTotal:  total,
		listFieldLimit:  limit,
		listFieldOffset: offset,
	})
}

// handleAdminGetA2AAgent gets an agent by ID.
func (s *GatewayServer) handleAdminGetA2AAgent(w http.ResponseWriter, r *http.Request) {
	agent, err := s.a2aAdminService().GetAgent(r.Context(), chi.URLParam(r, "id"), s.requestAdminAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"agent": agent,
	})
}

// handleAdminSetA2AKillSwitch activates or deactivates an emergency kill-switch for an agent.
func (s *GatewayServer) handleAdminSetA2AKillSwitch(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "id")
	var input struct {
		Killed   *bool  `json:"killed,omitempty"`
		IsKilled *bool  `json:"is_killed,omitempty"`
		Reason   string `json:"reason,omitempty"`
	}
	if gwErr := decodeAdminJSONStrict(w, r, &input); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	var killed bool
	switch {
	case input.Killed != nil:
		killed = *input.Killed
	case input.IsKilled != nil:
		killed = *input.IsKilled
	default:
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_killed_flag",
			Message:    "killed (boolean) is required",
		})
		return
	}

	if _, err := s.a2aAdminService().SetKillSwitch(r.Context(), agentID, killed, input.Reason, s.requestAdminAuthorizer(r)); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		adminFieldStatus: "updated",
		"agent_id":       agentID,
		"killed":         killed,
	})
}

// handleAdminSetA2APushConfig registers a push notification webhook for task updates.
func (s *GatewayServer) handleAdminSetA2APushConfig(w http.ResponseWriter, r *http.Request) {
	var input a2a.SetPushConfigInput
	if err := decodeAdminJSON(w, r, &input); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_json",
			Message:    err.Error(),
		})
		return
	}
	cfg, err := s.a2aAdminService().SetPushConfig(r.Context(), input, s.requestAdminAuthorizer(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		adminFieldStatus: "created",
		"push_config":    cfg,
	})
}
