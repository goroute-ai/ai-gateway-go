package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/a2a"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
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

func (s *GatewayServer) validateAgentCardStreamURLs(op *domain.OperatorContext, endpointURL, rawCardJSON string) *domain.GatewayError {
	streamURLs, err := a2a.ExtractAgentCardStreamURLs(rawCardJSON)
	if err != nil {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_agent_card_json",
			Message:    err.Error(),
		}
	}
	var canonicalStreamURL string
	for _, candidate := range streamURLs {
		cleanStreamURL, gwErr := s.validateAdminOutboundURL(op, "agent_card_json.streamUrl", candidate)
		if gwErr != nil {
			return gwErr
		}
		if strings.TrimSpace(endpointURL) == "" || !a2a.SameURLOrigin(endpointURL, cleanStreamURL) {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "cross_origin_stream_url",
				Message:    "agent_card_json.streamUrl must share the configured endpoint origin",
			}
		}
		if canonicalStreamURL != "" && canonicalStreamURL != cleanStreamURL {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "conflicting_stream_url",
				Message:    "agent_card_json contains conflicting streamUrl and stream_url values",
			}
		}
		canonicalStreamURL = cleanStreamURL
	}
	return nil
}

// handleAdminCreateA2AAgent registers a new A2A agent definition.
func (s *GatewayServer) handleAdminCreateA2AAgent(w http.ResponseWriter, r *http.Request) {
	var input struct {
		OrgID               string `json:"org_id"`
		Name                string `json:"name"`
		Slug                string `json:"slug"`
		EndpointURL         string `json:"endpoint_url"`
		AgentCardURL        string `json:"agent_card_url,omitempty"`
		AgentCardJSON       string `json:"agent_card_json,omitempty"`
		TaskVisibilityMode  string `json:"task_visibility_mode,omitempty"` // "key_strict", "user_strict", "team", "org_admin"
		AuthType            string `json:"auth_type,omitempty"`
		AuthSecret          string `json:"auth_secret,omitempty"`
		MaxTaskIterations   int    `json:"max_task_iterations,omitempty"`
		MaxTaskBudgetMicros int64  `json:"max_task_budget_micros,omitempty"`
		IsPublic            bool   `json:"is_public,omitempty"`
	}

	if err := decodeAdminJSON(w, r, &input); err != nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_json",
			Message:    err.Error(),
		})
		return
	}

	if input.Name == "" || input.Slug == "" || input.EndpointURL == "" {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_required_fields",
			Message:    "name, slug, and endpoint_url are required",
		})
		return
	}

	if input.OrgID == "" {
		input.OrgID = resolveScopedOrgID(r, "")
	}
	if input.OrgID == "" {
		input.OrgID = s.cfg.Auth.DefaultOrgID
	}
	op, ok := s.authorizeAdmin(w, r, input.OrgID, true)
	if !ok {
		return
	}
	cleanEndpointURL, gwErr := s.validateAdminOutboundURL(op, "endpoint_url", input.EndpointURL)
	if gwErr != nil {
		domain.WriteHTTPError(w, gwErr)
		return
	}
	cleanAgentCardURL, gwErr := s.validateAdminOutboundURL(op, "agent_card_url", input.AgentCardURL)
	if gwErr != nil {
		domain.WriteHTTPError(w, gwErr)
		return
	}
	if gwErr := s.validateAgentCardStreamURLs(op, cleanEndpointURL, input.AgentCardJSON); gwErr != nil {
		domain.WriteHTTPError(w, gwErr)
		return
	}
	if input.TaskVisibilityMode == "" {
		input.TaskVisibilityMode = domain.TaskVisibilityKeyStrict
	}
	if input.MaxTaskIterations <= 0 {
		input.MaxTaskIterations = 50
	}
	normalizedAuthType, authCfgErr := a2a.ValidateAgentAuthConfig(input.AuthType, input.AuthSecret)
	if authCfgErr != nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_auth_config",
			Message:    authCfgErr.Error(),
		})
		return
	}

	agent := &domain.A2AAgent{
		ID:                  "agent_" + uuid.NewString(),
		OrgID:               input.OrgID,
		Name:                input.Name,
		Slug:                input.Slug,
		EndpointURL:         cleanEndpointURL,
		AgentCardURL:        cleanAgentCardURL,
		AgentCardJSON:       input.AgentCardJSON,
		TaskVisibilityMode:  input.TaskVisibilityMode,
		AuthType:            normalizedAuthType,
		MaxTaskIterations:   input.MaxTaskIterations,
		MaxTaskBudgetMicros: input.MaxTaskBudgetMicros,
		IsActive:            true,
		IsKilled:            false,
		IsPublic:            input.IsPublic,
		CreatedAt:           time.Now().UTC(),
		UpdatedAt:           time.Now().UTC(),
	}

	// Encrypt auth secret if provided
	if input.AuthSecret != "" {
		cipher, dek, err := s.vault.EncryptStringWithAAD(strings.TrimSpace(input.AuthSecret), auth.BuildVaultAAD("a2a_agents", "encrypted_auth_secret", agent.OrgID, agent.ID))
		if err != nil {
			domain.WriteHTTPError(w, &domain.GatewayError{
				StatusCode: http.StatusInternalServerError,
				Type:       domain.ErrorTypeServer,
				Code:       "encryption_error",
				Message:    err.Error(),
			})
			return
		}
		agent.EncryptedAuthSecret = cipher
		agent.EncryptedAuthDEK = dek
	}

	if err := s.repo.CreateA2AAgent(r.Context(), agent); err != nil {
		if writeConflictIfAny(w, err, "a2a_agent_already_exists", fmt.Sprintf("A2A agent with slug %q already exists in organization", agent.Slug)) {
			return
		}
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "storage_error",
			Message:    "Failed to store A2A agent",
		})
		return
	}

	s.auditWithDiff(r.Context(), agent.OrgID, "a2a_agent.created", "a2a_agent", agent.ID, map[string]any{
		"name":                 agent.Name,
		"slug":                 agent.Slug,
		"task_visibility_mode": agent.TaskVisibilityMode,
		"auth_type":            agent.AuthType,
	}, nil, agent)

	writeJSON(w, http.StatusCreated, map[string]any{
		"status": "created",
		"agent":  agent,
	})
}

// handleAdminListA2AAgents lists registered A2A agents for an organization.
func (s *GatewayServer) handleAdminListA2AAgents(w http.ResponseWriter, r *http.Request) {
	orgID := resolveScopedOrgID(r, r.URL.Query().Get("org_id"))
	if orgID == "" {
		orgID = s.cfg.Auth.DefaultOrgID
	}
	if _, ok := s.authorizeAdmin(w, r, orgID, false); !ok {
		return
	}

	agents, err := s.repo.ListA2AAgents(r.Context(), orgID)
	if err != nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "storage_error",
			Message:    err.Error(),
		})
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
	agentID := chi.URLParam(r, "id")
	agent, err := s.repo.GetA2AAgent(r.Context(), agentID)
	if err != nil || agent == nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       "agent_not_found",
			Message:    fmt.Sprintf("Agent %q not found", agentID),
		})
		return
	}
	if _, ok := s.authorizeAdmin(w, r, agent.OrgID, false); !ok {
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
		domain.WriteHTTPError(w, gwErr)
		return
	}
	var killed bool
	switch {
	case input.Killed != nil:
		killed = *input.Killed
	case input.IsKilled != nil:
		killed = *input.IsKilled
	default:
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_killed_flag",
			Message:    "killed (boolean) is required",
		})
		return
	}

	agent, err := s.repo.GetA2AAgent(r.Context(), agentID)
	if err != nil || agent == nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       "agent_not_found",
			Message:    fmt.Sprintf("Agent %q not found", agentID),
		})
		return
	}
	if _, ok := s.authorizeAdmin(w, r, agent.OrgID, true); !ok {
		return
	}

	before := *agent
	if err := s.repo.SetA2AAgentKillSwitch(r.Context(), agentID, killed); err != nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "storage_error",
			Message:    err.Error(),
		})
		return
	}
	after := before
	after.IsKilled = killed
	s.auditWithDiff(r.Context(), agent.OrgID, "a2a_agent.kill_switch_updated", "a2a_agent", agentID, map[string]any{
		"slug":   agent.Slug,
		"killed": killed,
		"reason": input.Reason,
	}, &before, &after)

	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "updated",
		"agent_id": agentID,
		"killed":   killed,
	})
}

// handleAdminSetA2APushConfig registers a push notification webhook for task updates.
func (s *GatewayServer) handleAdminSetA2APushConfig(w http.ResponseWriter, r *http.Request) {
	var input struct {
		TaskID    string `json:"task_id"`
		TargetURL string `json:"target_url"`
		AuthToken string `json:"auth_token,omitempty"`
	}

	if err := decodeAdminJSON(w, r, &input); err != nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_json",
			Message:    err.Error(),
		})
		return
	}

	if input.TaskID == "" || input.TargetURL == "" {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_required_fields",
			Message:    "task_id and target_url are required",
		})
		return
	}
	task, err := s.repo.GetA2ATask(r.Context(), input.TaskID)
	if err != nil || task == nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "a2a_task_not_found",
			Message:    "A2A task not found",
		})
		return
	}
	targetOrgID := task.OrgID
	if targetOrgID == "" {
		targetOrgID = s.cfg.Auth.DefaultOrgID
	}
	op, ok := s.authorizeAdmin(w, r, targetOrgID, true)
	if !ok {
		return
	}
	cleanTargetURL, gwErr := s.validateAdminOutboundURL(op, "target_url", input.TargetURL)
	if gwErr != nil {
		domain.WriteHTTPError(w, gwErr)
		return
	}

	encryptedAuthToken := ""
	if trimmedToken := strings.TrimSpace(input.AuthToken); trimmedToken != "" {
		cipher, dek, err := s.vault.EncryptStringWithAAD(trimmedToken, a2a.PushNotificationAuthAAD(input.TaskID))
		if err != nil {
			domain.WriteHTTPError(w, &domain.GatewayError{
				StatusCode: http.StatusInternalServerError,
				Type:       domain.ErrorTypeServer,
				Code:       "vault_encryption_error",
				Message:    err.Error(),
			})
			return
		}
		encryptedAuthToken = "vault:" + cipher + ":" + dek
	}

	cfg := &domain.A2APushNotificationConfig{
		ID:        "push_cfg_" + uuid.NewString(),
		TaskID:    input.TaskID,
		TargetURL: cleanTargetURL,
		AuthToken: encryptedAuthToken,
		CreatedAt: time.Now().UTC(),
	}

	if err := s.repo.SetA2APushNotificationConfig(r.Context(), cfg); err != nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "storage_error",
			Message:    err.Error(),
		})
		return
	}

	s.auditWithDiff(r.Context(), targetOrgID, "a2a_push_config.created", "a2a_push_config", cfg.ID, map[string]any{
		"task_id":    cfg.TaskID,
		"target_url": cfg.TargetURL,
	}, nil, cfg)

	writeJSON(w, http.StatusCreated, map[string]any{
		"status":      "created",
		"push_config": cfg,
	})
}
