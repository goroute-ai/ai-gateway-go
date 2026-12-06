package a2a

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

const (
	a2aAuditFieldReason = "reason"
	a2aAuditFieldTaskID = "task_id"
)

// OutboundURLValidator validates an admin-supplied outbound URL against network and RBAC policies.
type OutboundURLValidator func(op *domain.OperatorContext, fieldName, rawURL string) (string, *domain.GatewayError)

// AdminAuthorizer checks operator authorization for an organization and returns the resolved OperatorContext.
type AdminAuthorizer func(orgID string, write bool) (*domain.OperatorContext, error)

// AuditDiffRecorder persists structured admin audit logs with optional before/after diffs.
type AuditDiffRecorder func(ctx context.Context, orgID, action, resource, resourceID string, details map[string]any, before, after any)

// AdminServiceDeps groups dependencies for AdminService.
type AdminServiceDeps struct {
	Store        AdminStore
	Vault        *auth.Vault
	DefaultOrgID string
	ValidateURL  OutboundURLValidator
	AuditDiff    AuditDiffRecorder
}

// AdminService orchestrates A2A agent registration, kill-switch toggles, and push notification configuration.
type AdminService struct {
	store        AdminStore
	vault        *auth.Vault
	defaultOrgID string
	validateURL  OutboundURLValidator
	auditDiff    AuditDiffRecorder
}

// NewAdminService constructs an AdminService backed by the narrow AdminStore contract.
func NewAdminService(deps AdminServiceDeps) *AdminService {
	return &AdminService{
		store:        deps.Store,
		vault:        deps.Vault,
		defaultOrgID: deps.DefaultOrgID,
		validateURL:  deps.ValidateURL,
		auditDiff:    deps.AuditDiff,
	}
}

// Store returns the bound AdminStore for lazy wiring checks.
func (s *AdminService) Store() AdminStore {
	if s == nil {
		return nil
	}
	return s.store
}

// CreateAgentInput describes an A2A agent registration request.
type CreateAgentInput struct {
	OrgID               string `json:"org_id"`
	Name                string `json:"name"`
	Slug                string `json:"slug"`
	EndpointURL         string `json:"endpoint_url"`
	AgentCardURL        string `json:"agent_card_url,omitempty"`
	AgentCardJSON       string `json:"agent_card_json,omitempty"`
	TaskVisibilityMode  string `json:"task_visibility_mode,omitempty"`
	AuthType            string `json:"auth_type,omitempty"`
	AuthSecret          string `json:"auth_secret,omitempty"`
	MaxTaskIterations   int    `json:"max_task_iterations,omitempty"`
	MaxTaskBudgetMicros int64  `json:"max_task_budget_micros,omitempty"`
	IsPublic            bool   `json:"is_public,omitempty"`
}

// SetPushConfigInput describes an A2A push notification webhook configuration request.
type SetPushConfigInput struct {
	TaskID    string `json:"task_id"`
	TargetURL string `json:"target_url"`
	AuthToken string `json:"auth_token,omitempty"`
}

// ValidateAgentCardStreamURLs validates every streamUrl/stream_url declared in rawCardJSON
// against outbound URL policies and ensures same-origin consistency with endpointURL.
func (s *AdminService) ValidateAgentCardStreamURLs(op *domain.OperatorContext, endpointURL, rawCardJSON string) *domain.GatewayError {
	streamURLs, err := ExtractAgentCardStreamURLs(rawCardJSON)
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
		cleanStreamURL, gwErr := s.validateAdminURL(op, "agent_card_json.streamUrl", candidate)
		if gwErr != nil {
			return gwErr
		}
		if strings.TrimSpace(endpointURL) == "" || !SameURLOrigin(endpointURL, cleanStreamURL) {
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

// CreateAgent validates, encrypts credentials for, persists, and audits a new A2A agent.
func (s *AdminService) CreateAgent(ctx context.Context, input CreateAgentInput, authorize AdminAuthorizer) (*domain.A2AAgent, error) {
	if input.Name == "" || input.Slug == "" || input.EndpointURL == "" {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_required_fields",
			Message:    "name, slug, and endpoint_url are required",
		}
	}

	orgID := input.OrgID
	if orgID == "" {
		orgID = s.defaultOrgID
	}
	op, err := authorize(orgID, true)
	if err != nil {
		return nil, err
	}

	cleanEndpointURL, cleanAgentCardURL, gwErr := s.validateAgentURLs(op, input.EndpointURL, input.AgentCardURL, input.AgentCardJSON)
	if gwErr != nil {
		return nil, gwErr
	}

	normalizedAuthType, authCfgErr := ValidateAgentAuthConfig(input.AuthType, input.AuthSecret)
	if authCfgErr != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_auth_config",
			Message:    authCfgErr.Error(),
		}
	}

	agent := buildA2AAgent(orgID, cleanEndpointURL, cleanAgentCardURL, normalizedAuthType, input)
	if input.AuthSecret != "" {
		if err := s.encryptAgentSecret(agent, input.AuthSecret); err != nil {
			return nil, err
		}
	}

	if err := s.store.CreateA2AAgent(ctx, agent); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return nil, &domain.GatewayError{
				StatusCode: http.StatusConflict,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "a2a_agent_already_exists",
				Message:    fmt.Sprintf("A2A agent with slug %q already exists in organization", agent.Slug),
			}
		}
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "storage_error",
			Message:    "Failed to store A2A agent",
		}
	}

	s.recordAuditDiff(ctx, agent.OrgID, "a2a_agent.created", "a2a_agent", agent.ID, map[string]any{
		"name":                 agent.Name,
		"slug":                 agent.Slug,
		"task_visibility_mode": agent.TaskVisibilityMode,
		"auth_type":            agent.AuthType,
	}, nil, agent)

	return agent, nil
}

// ListAgents returns registered A2A agents for an authorized organization.
func (s *AdminService) ListAgents(ctx context.Context, orgID string, authorize AdminAuthorizer) ([]*domain.A2AAgent, error) {
	if orgID == "" {
		orgID = s.defaultOrgID
	}
	if _, err := authorize(orgID, false); err != nil {
		return nil, err
	}
	agents, err := s.store.ListA2AAgents(ctx, orgID)
	if err != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "storage_error",
			Message:    "Failed to list A2A agents",
		}
	}
	return agents, nil
}

// GetAgent fetches an A2A agent by ID and verifies read authorization for its organization.
func (s *AdminService) GetAgent(ctx context.Context, agentID string, authorize AdminAuthorizer) (*domain.A2AAgent, error) {
	agent, err := s.store.GetA2AAgent(ctx, agentID)
	if err != nil || agent == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       "agent_not_found",
			Message:    fmt.Sprintf("Agent %q not found", agentID),
		}
	}
	if _, err := authorize(agent.OrgID, false); err != nil {
		return nil, err
	}
	return agent, nil
}

// SetKillSwitch activates or deactivates the emergency kill-switch for an A2A agent.
func (s *AdminService) SetKillSwitch(ctx context.Context, agentID string, killed bool, reason string, authorize AdminAuthorizer) (*domain.A2AAgent, error) {
	agent, err := s.store.GetA2AAgent(ctx, agentID)
	if err != nil || agent == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       "agent_not_found",
			Message:    fmt.Sprintf("Agent %q not found", agentID),
		}
	}
	if _, err := authorize(agent.OrgID, true); err != nil {
		return nil, err
	}

	before := *agent
	if err := s.store.SetA2AAgentKillSwitch(ctx, agentID, killed); err != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "storage_error",
			Message:    "Failed to update A2A agent kill switch",
		}
	}
	after := before
	after.IsKilled = killed
	s.recordAuditDiff(ctx, agent.OrgID, "a2a_agent.kill_switch_updated", "a2a_agent", agentID, map[string]any{
		"slug":              agent.Slug,
		"killed":            killed,
		a2aAuditFieldReason: reason,
	}, &before, &after)

	return &after, nil
}

// SetPushConfig validates and persists a push notification webhook configuration for an A2A task.
func (s *AdminService) SetPushConfig(ctx context.Context, input SetPushConfigInput, authorize AdminAuthorizer) (*domain.A2APushNotificationConfig, error) {
	if input.TaskID == "" || input.TargetURL == "" {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_required_fields",
			Message:    "task_id and target_url are required",
		}
	}
	task, err := s.store.GetA2ATask(ctx, input.TaskID)
	if err != nil || task == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "a2a_task_not_found",
			Message:    "A2A task not found",
		}
	}
	targetOrgID := task.OrgID
	if targetOrgID == "" {
		targetOrgID = s.defaultOrgID
	}
	op, err := authorize(targetOrgID, true)
	if err != nil {
		return nil, err
	}
	cleanTargetURL, gwErr := s.validateAdminURL(op, "target_url", input.TargetURL)
	if gwErr != nil {
		return nil, gwErr
	}

	encryptedAuthToken, err := s.encryptPushToken(input.TaskID, input.AuthToken)
	if err != nil {
		return nil, err
	}

	cfg := &domain.A2APushNotificationConfig{
		ID:        "push_cfg_" + uuid.NewString(),
		TaskID:    input.TaskID,
		TargetURL: cleanTargetURL,
		AuthToken: encryptedAuthToken,
		CreatedAt: time.Now().UTC(),
	}

	if err := s.store.SetA2APushNotificationConfig(ctx, cfg); err != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "storage_error",
			Message:    "Failed to store A2A push notification config",
		}
	}

	s.recordAuditDiff(ctx, targetOrgID, "a2a_push_config.created", "a2a_push_config", cfg.ID, map[string]any{
		a2aAuditFieldTaskID: cfg.TaskID,
		"target_url":        cfg.TargetURL,
	}, nil, cfg)

	return cfg, nil
}

func (s *AdminService) validateAdminURL(op *domain.OperatorContext, fieldName, rawURL string) (string, *domain.GatewayError) {
	if s.validateURL != nil {
		return s.validateURL(op, fieldName, rawURL)
	}
	return strings.TrimSpace(rawURL), nil
}

func (s *AdminService) validateAgentURLs(op *domain.OperatorContext, endpointURL, agentCardURL, rawCardJSON string) (string, string, *domain.GatewayError) {
	cleanEndpointURL, gwErr := s.validateAdminURL(op, "endpoint_url", endpointURL)
	if gwErr != nil {
		return "", "", gwErr
	}
	cleanAgentCardURL, gwErr := s.validateAdminURL(op, "agent_card_url", agentCardURL)
	if gwErr != nil {
		return "", "", gwErr
	}
	if gwErr := s.ValidateAgentCardStreamURLs(op, cleanEndpointURL, rawCardJSON); gwErr != nil {
		return "", "", gwErr
	}
	return cleanEndpointURL, cleanAgentCardURL, nil
}

func buildA2AAgent(orgID, endpointURL, agentCardURL, authType string, input CreateAgentInput) *domain.A2AAgent {
	visibilityMode := input.TaskVisibilityMode
	if visibilityMode == "" {
		visibilityMode = domain.TaskVisibilityKeyStrict
	}
	maxIterations := input.MaxTaskIterations
	if maxIterations <= 0 {
		maxIterations = 50
	}
	now := time.Now().UTC()
	return &domain.A2AAgent{
		ID:                  "agent_" + uuid.NewString(),
		OrgID:               orgID,
		Name:                input.Name,
		Slug:                input.Slug,
		EndpointURL:         endpointURL,
		AgentCardURL:        agentCardURL,
		AgentCardJSON:       input.AgentCardJSON,
		TaskVisibilityMode:  visibilityMode,
		AuthType:            authType,
		MaxTaskIterations:   maxIterations,
		MaxTaskBudgetMicros: input.MaxTaskBudgetMicros,
		IsActive:            true,
		IsKilled:            false,
		IsPublic:            input.IsPublic,
		CreatedAt:           now,
		UpdatedAt:           now,
	}
}

func (s *AdminService) encryptAgentSecret(agent *domain.A2AAgent, secret string) error {
	if s.vault == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "encryption_error",
			Message:    "Failed to encrypt A2A agent auth secret",
		}
	}
	cipher, dek, err := s.vault.EncryptStringWithAAD(
		strings.TrimSpace(secret),
		auth.BuildVaultAAD("a2a_agents", "encrypted_auth_secret", agent.OrgID, agent.ID),
	)
	if err != nil {
		return &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "encryption_error",
			Message:    "Failed to encrypt A2A agent auth secret",
		}
	}
	agent.EncryptedAuthSecret = cipher
	agent.EncryptedAuthDEK = dek
	return nil
}

func (s *AdminService) encryptPushToken(taskID, authToken string) (string, error) {
	trimmedToken := strings.TrimSpace(authToken)
	if trimmedToken == "" {
		return "", nil
	}
	if s.vault == nil {
		return "", &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "vault_encryption_error",
			Message:    "Failed to encrypt A2A push notification auth token",
		}
	}
	cipher, dek, err := s.vault.EncryptStringWithAAD(trimmedToken, PushNotificationAuthAAD(taskID))
	if err != nil {
		return "", &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "vault_encryption_error",
			Message:    "Failed to encrypt A2A push notification auth token",
		}
	}
	return "vault:" + cipher + ":" + dek, nil
}

func (s *AdminService) recordAuditDiff(ctx context.Context, orgID, action, resource, resourceID string, details map[string]any, before, after any) {
	if s.auditDiff != nil {
		s.auditDiff(ctx, orgID, action, resource, resourceID, details, before, after)
	}
}
