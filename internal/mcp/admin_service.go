package mcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/auth/upstream"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/mcp/spec"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

const (
	mcpErrVaultEncryption = "vault_encryption_error"
	mcpErrStorage         = "storage_error"
	mcpErrMissingServerID = "missing_server_id"
	mcpErrServerNotFound  = "server_not_found"
	mcpAuthTypeStatic     = "static"
	mcpFieldName          = "name"
	mcpJSONRPCVersion     = "2.0"
	mcpMethodToolsList    = "tools/list"
)

// OutboundURLValidator validates an admin-supplied outbound URL against network and RBAC policies.
type OutboundURLValidator func(op *domain.OperatorContext, fieldName, rawURL string) (string, *domain.GatewayError)

// AdminAuthorizer checks operator authorization for an organization and returns the resolved OperatorContext.
type AdminAuthorizer func(orgID string, write bool) (*domain.OperatorContext, error)

// AuditDiffRecorder persists structured admin audit logs with optional before/after diffs.
type AuditDiffRecorder func(ctx context.Context, orgID, action, resource, resourceID string, details map[string]any, before, after any)

// CacheInvalidator broadcasts routing/configuration cache invalidations.
type CacheInvalidator func(ctx context.Context, ev storage.InvalidationEvent)

// AdminServiceDeps groups dependencies for AdminService.
type AdminServiceDeps struct {
	Store           AdminStore
	SettingsStore   storage.MCPRuntimeSettingsRepository
	Hub             *Hub
	Vault           *auth.Vault
	Guardrails      *guardrails.Engine
	SSRFConfig      network.OutboundSSRFConfig
	DefaultOrgID    string
	ValidateURL     OutboundURLValidator
	ValidateHeaders func(headers map[string]string) *domain.GatewayError
	RedactHeaders   func(headers map[string]string) map[string]string
	AuditDiff       AuditDiffRecorder
	Invalidate      CacheInvalidator
}

// AdminService orchestrates MCP server, toolset, user credential, and specification management.
type AdminService struct {
	store           AdminStore
	settingsStore   storage.MCPRuntimeSettingsRepository
	hub             *Hub
	vault           *auth.Vault
	guardrails      *guardrails.Engine
	ssrfConfig      network.OutboundSSRFConfig
	defaultOrgID    string
	validateURL     OutboundURLValidator
	validateHeaders func(headers map[string]string) *domain.GatewayError
	redactHeaders   func(headers map[string]string) map[string]string
	auditDiff       AuditDiffRecorder
	invalidate      CacheInvalidator
}

// NewAdminService constructs an AdminService backed by the narrow AdminStore contract.
func NewAdminService(deps AdminServiceDeps) *AdminService {
	return &AdminService{
		store:           deps.Store,
		settingsStore:   deps.SettingsStore,
		hub:             deps.Hub,
		vault:           deps.Vault,
		guardrails:      deps.Guardrails,
		ssrfConfig:      deps.SSRFConfig,
		defaultOrgID:    deps.DefaultOrgID,
		validateURL:     deps.ValidateURL,
		validateHeaders: deps.ValidateHeaders,
		redactHeaders:   deps.RedactHeaders,
		auditDiff:       deps.AuditDiff,
		invalidate:      deps.Invalidate,
	}
}

// Store returns the bound AdminStore for lazy wiring checks.
func (s *AdminService) Store() AdminStore {
	if s == nil {
		return nil
	}
	return s.store
}

// CreateServerInput describes an upstream MCP server registration request.
type CreateServerInput struct {
	OrgID                string            `json:"org_id"`
	Name                 string            `json:"name"`
	Slug                 string            `json:"slug"`
	ProtocolVersion      string            `json:"protocol_version"`
	TransportType        string            `json:"transport_type"`
	EndpointURL          string            `json:"endpoint_url"`
	AuthType             string            `json:"auth_type"`
	AuthSecret           string            `json:"auth_secret,omitempty"`
	StaticHeaders        map[string]string `json:"static_headers,omitempty"`
	AllowedClientHeaders []string          `json:"allowed_client_headers,omitempty"`
	OAuth2Endpoint       string            `json:"oauth2_endpoint,omitempty"`
	OAuth2ClientID       string            `json:"oauth2_client_id,omitempty"`
	OAuth2Scopes         []string          `json:"oauth2_scopes,omitempty"`
	PinnedToolHash       string            `json:"pinned_tool_hash,omitempty"`
	RPMLimit             int               `json:"rpm_limit,omitempty"`
}

// UpdateServerInput describes a partial update to an MCP server definition.
type UpdateServerInput struct {
	Name                 *string           `json:"name,omitempty"`
	ProtocolVersion      *string           `json:"protocol_version,omitempty"`
	TransportType        *string           `json:"transport_type,omitempty"`
	EndpointURL          *string           `json:"endpoint_url,omitempty"`
	AuthType             *string           `json:"auth_type,omitempty"`
	AuthSecret           *string           `json:"auth_secret,omitempty"`
	StaticHeaders        map[string]string `json:"static_headers,omitempty"`
	AllowedClientHeaders *[]string         `json:"allowed_client_headers,omitempty"`
	PinnedToolHash       *string           `json:"pinned_tool_hash,omitempty"`
	RPMLimit             *int              `json:"rpm_limit,omitempty"`
	IsActive             *bool             `json:"is_active,omitempty"`
}

// CreateToolsetInput describes a curated MCP toolset creation request.
type CreateToolsetInput struct {
	OrgID   string   `json:"org_id"`
	Name    string   `json:"name"`
	Slug    string   `json:"slug"`
	ToolIDs []string `json:"tool_ids"`
}

// SetUserCredentialInput describes a per-user BYOK MCP credential request.
type SetUserCredentialInput struct {
	ServerID string `json:"server_id"`
	UserID   string `json:"user_id"`
	OrgID    string `json:"org_id"`
	Token    string `json:"token"`
}

// UpdateSpecInput describes a runtime MCP specification update request.
type UpdateSpecInput struct {
	ProtocolVersion        string `json:"protocol_version"`
	ActiveProtocolVersion  string `json:"active_protocol_version,omitempty"`
	StrictSchemaValidation *bool  `json:"strict_schema_validation,omitempty"`
}

// SanitizeServerForResponse clones srv with redacted static header values.
func (s *AdminService) SanitizeServerForResponse(srv *domain.MCPServer) *domain.MCPServer {
	if srv == nil {
		return nil
	}
	cp := *srv
	if len(srv.StaticHeaders) > 0 && s.redactHeaders != nil {
		cp.StaticHeaders = s.redactHeaders(srv.StaticHeaders)
	}
	if len(srv.AllowedClientHeaders) > 0 {
		cp.AllowedClientHeaders = append([]string(nil), srv.AllowedClientHeaders...)
	}
	return &cp
}

// CreateServer validates, encrypts secrets for, persists, and audits a new MCP server.
func (s *AdminService) CreateServer(ctx context.Context, input CreateServerInput, authorize AdminAuthorizer) (*domain.MCPServer, error) {
	if input.Name == "" || input.Slug == "" || input.EndpointURL == "" {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_required_fields",
			Message:    "name, slug, and endpoint_url are required",
		}
	}
	protocolVersion, transportType, err := s.resolveCreateProtocolAndTransport(input.ProtocolVersion, input.TransportType)
	if err != nil {
		return nil, err
	}

	orgID := s.resolveOrgID(input.OrgID)
	op, err := authorize(orgID, true)
	if err != nil {
		return nil, err
	}
	allowedClientHeaders, cleanEndpointURL, cleanOAuth2Endpoint, err := s.validateCreateServerFields(op, transportType, input)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	server := &domain.MCPServer{
		ID:                   "mcp_srv_" + uuid.NewString(),
		OrgID:                orgID,
		Name:                 input.Name,
		Slug:                 input.Slug,
		ProtocolVersion:      protocolVersion,
		TransportType:        transportType,
		EndpointURL:          cleanEndpointURL,
		ConfigVersion:        1,
		AuthType:             input.AuthType,
		StaticHeaders:        input.StaticHeaders,
		AllowedClientHeaders: allowedClientHeaders,
		OAuth2Endpoint:       cleanOAuth2Endpoint,
		OAuth2ClientID:       input.OAuth2ClientID,
		OAuth2Scopes:         input.OAuth2Scopes,
		PinnedToolHash:       input.PinnedToolHash,
		RPMLimit:             input.RPMLimit,
		IsActive:             true,
		CreatedAt:            now,
		UpdatedAt:            now,
	}

	if err := s.encryptServerSecrets(server, input.StaticHeaders, input.AuthSecret); err != nil {
		return nil, err
	}
	if err := s.store.CreateMCPServer(ctx, server); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return nil, &domain.GatewayError{
				StatusCode: http.StatusConflict,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "mcp_server_already_exists",
				Message:    fmt.Sprintf("MCP server with slug %q already exists in organization", server.Slug),
			}
		}
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       mcpErrStorage,
			Message:    "Failed to store MCP server",
		}
	}

	s.recordAuditDiff(ctx, server.OrgID, "mcp_server.created", "mcp_server", server.ID, map[string]any{
		mcpFieldName:       server.Name,
		"slug":             server.Slug,
		"protocol_version": server.ProtocolVersion,
		"transport_type":   server.TransportType,
		"auth_type":        server.AuthType,
	}, nil, server)

	return s.SanitizeServerForResponse(server), nil
}

// ListServers lists sanitized MCP servers for an authorized organization.
func (s *AdminService) ListServers(ctx context.Context, orgID string, authorize AdminAuthorizer) ([]*domain.MCPServer, error) {
	orgID = s.resolveOrgID(orgID)
	if _, err := authorize(orgID, false); err != nil {
		return nil, err
	}
	servers, err := s.store.ListMCPServers(ctx, orgID)
	if err != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       mcpErrStorage,
			Message:    "Failed to list MCP servers",
		}
	}
	safeServers := make([]*domain.MCPServer, len(servers))
	for i, srv := range servers {
		safeServers[i] = s.SanitizeServerForResponse(srv)
	}
	return safeServers, nil
}

// CreateToolset validates tool ownership and creates a curated MCP toolset.
func (s *AdminService) CreateToolset(ctx context.Context, input CreateToolsetInput, authorize AdminAuthorizer) (*domain.MCPToolset, error) {
	if input.Name == "" || input.Slug == "" {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_required_fields",
			Message:    "name and slug are required",
		}
	}
	orgID := s.resolveOrgID(input.OrgID)
	if _, err := authorize(orgID, true); err != nil {
		return nil, err
	}
	if err := s.verifyToolsetToolsBelongToOrg(ctx, orgID, input.ToolIDs); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	ts := &domain.MCPToolset{
		ID:        "ts_" + uuid.NewString(),
		OrgID:     orgID,
		Name:      input.Name,
		Slug:      input.Slug,
		ToolIDs:   input.ToolIDs,
		IsActive:  true,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.store.CreateMCPToolset(ctx, ts); err != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       mcpErrStorage,
			Message:    "Failed to create MCP toolset",
		}
	}

	s.recordAuditDiff(ctx, ts.OrgID, "mcp_toolset.created", "mcp_toolset", ts.ID, map[string]any{
		mcpFieldName: ts.Name,
		"slug":       ts.Slug,
		"tool_count": len(ts.ToolIDs),
	}, nil, ts)

	return ts, nil
}

// ListToolsets lists curated MCP toolsets for an authorized organization.
func (s *AdminService) ListToolsets(ctx context.Context, orgID string, authorize AdminAuthorizer) ([]*domain.MCPToolset, error) {
	orgID = s.resolveOrgID(orgID)
	if _, err := authorize(orgID, false); err != nil {
		return nil, err
	}
	toolsets, err := s.store.ListMCPToolsets(ctx, orgID)
	if err != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       mcpErrStorage,
			Message:    "Failed to list MCP toolsets",
		}
	}
	return toolsets, nil
}

// SetUserCredential validates tenant boundaries, encrypts, and stores a per-user BYOK MCP credential.
func (s *AdminService) SetUserCredential(ctx context.Context, input SetUserCredentialInput, authorize AdminAuthorizer) (*domain.MCPUserCredential, error) {
	if input.ServerID == "" || input.UserID == "" || input.Token == "" {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_required_fields",
			Message:    "server_id, user_id, and token are required",
		}
	}
	orgID := s.resolveOrgID(input.OrgID)
	if _, err := authorize(orgID, true); err != nil {
		return nil, err
	}
	if err := s.verifyServerAndUserInOrg(ctx, orgID, input.ServerID, input.UserID); err != nil {
		return nil, err
	}

	credID := "cred_" + uuid.NewString()
	if existingCred, exErr := s.store.GetMCPUserCredential(ctx, input.ServerID, input.UserID); exErr == nil && existingCred != nil && strings.TrimSpace(existingCred.ID) != "" {
		credID = existingCred.ID
	}

	cipher, dek, err := s.encryptVaultSecret(
		strings.TrimSpace(input.Token),
		auth.BuildVaultAAD("mcp_user_credentials", "encrypted_token", orgID, credID),
		"Failed to encrypt MCP user credential",
	)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	cred := &domain.MCPUserCredential{
		ID:             credID,
		ServerID:       input.ServerID,
		UserID:         input.UserID,
		OrgID:          orgID,
		EncryptedToken: cipher,
		EncryptedDEK:   dek,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := s.store.SetMCPUserCredential(ctx, cred); err != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       mcpErrStorage,
			Message:    "Failed to store MCP user credential",
		}
	}

	s.recordAuditDiff(ctx, cred.OrgID, "mcp_user_credential.saved", "mcp_user_credential", cred.ID, map[string]any{
		"server_id": cred.ServerID,
		"user_id":   cred.UserID,
	}, nil, cred)

	return cred, nil
}

// ListTools lists all MCP tools visible to an organization administrator, optionally filtered by serverSlug.
func (s *AdminService) ListTools(ctx context.Context, orgID, serverSlug string, authorize AdminAuthorizer) ([]domain.MCPTool, error) {
	orgID = s.resolveOrgID(orgID)
	op, err := authorize(orgID, false)
	if err != nil {
		return nil, err
	}
	adminIDCtx := &domain.IdentityContext{
		VirtualKeyID:         op.ActorID,
		OrgID:                orgID,
		Role:                 domain.Role(op.Role),
		KeyAllowedMCPServers: []string{"*"},
	}
	tools, err := s.hub.ListTools(ctx, adminIDCtx, strings.TrimSpace(serverSlug))
	if err != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "mcp_tools_error",
			Message:    "Failed to list MCP tools",
		}
	}
	if tools == nil {
		return []domain.MCPTool{}, nil
	}
	return tools, nil
}

// GetSpec returns the active MCP runtime protocol settings.
func (s *AdminService) GetSpec(ctx context.Context, authorize AdminAuthorizer) (domain.MCPRuntimeSettings, error) {
	if _, err := authorize("", false); err != nil {
		return domain.MCPRuntimeSettings{}, err
	}
	settings := domain.MCPRuntimeSettings{ActiveProtocolVersion: spec.DefaultVersion}
	if s.hub != nil {
		settings = s.hub.RuntimeSettings()
	}
	if s.settingsStore != nil {
		if stored, err := s.settingsStore.GetMCPRuntimeSettings(ctx); err == nil && stored != nil && !stored.UpdatedAt.IsZero() {
			settings = *stored
		}
	}
	return settings, nil
}

// UpdateSpec switches the gateway-wide active MCP protocol release and schema validation mode.
func (s *AdminService) UpdateSpec(ctx context.Context, input UpdateSpecInput, authorize AdminAuthorizer) (domain.MCPRuntimeSettings, error) {
	op, err := authorize("", true)
	if err != nil {
		return domain.MCPRuntimeSettings{}, err
	}
	targetVersion := strings.TrimSpace(input.ProtocolVersion)
	if targetVersion == "" {
		targetVersion = strings.TrimSpace(input.ActiveProtocolVersion)
	}
	if !spec.IsSupported(targetVersion) {
		return domain.MCPRuntimeSettings{}, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "unsupported_protocol_version",
			Message:    fmt.Sprintf("unsupported protocol_version %q; supported versions are %s", input.ProtocolVersion, strings.Join(spec.SupportedVersions(), ", ")),
		}
	}

	var beforeSettings domain.MCPRuntimeSettings
	strict := false
	if s.hub != nil {
		beforeSettings = s.hub.RuntimeSettings()
		strict = beforeSettings.StrictSchemaValidation
	}
	if input.StrictSchemaValidation != nil {
		strict = *input.StrictSchemaValidation
	}

	actor := "admin"
	if op != nil && op.ActorID != "" {
		actor = op.ActorID
	}
	updated := domain.MCPRuntimeSettings{
		ActiveProtocolVersion:  targetVersion,
		StrictSchemaValidation: strict,
		UpdatedBy:              actor,
		UpdatedAt:              time.Now().UTC(),
	}

	if s.settingsStore != nil {
		if err := s.settingsStore.UpdateMCPRuntimeSettings(ctx, &updated); err != nil {
			return domain.MCPRuntimeSettings{}, &domain.GatewayError{
				StatusCode: http.StatusInternalServerError,
				Type:       domain.ErrorTypeServer,
				Code:       mcpErrStorage,
				Message:    "Failed to persist MCP specification setting",
			}
		}
	}

	if s.hub != nil {
		s.hub.SetRuntimeSettings(updated)
	}
	if s.invalidate != nil {
		s.invalidate(ctx, storage.InvalidationEvent{
			Type:       "mcp_spec",
			EntityType: "mcp_spec",
			EntityID:   updated.ActiveProtocolVersion,
		})
	}
	s.recordAuditDiff(ctx, "", "mcp.spec.updated", "mcp_runtime_settings", "default", map[string]any{
		"active_protocol_version":  updated.ActiveProtocolVersion,
		"strict_schema_validation": updated.StrictSchemaValidation,
	}, beforeSettings, updated)

	return updated, nil
}

// UpdateServer validates and applies partial mutations to an existing MCP server.
func (s *AdminService) UpdateServer(ctx context.Context, serverID string, input UpdateServerInput, authorize AdminAuthorizer) (*domain.MCPServer, error) {
	serverID = strings.TrimSpace(serverID)
	if serverID == "" {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       mcpErrMissingServerID,
			Message:    "serverID URL parameter is required",
		}
	}
	existing, err := s.store.GetMCPServer(ctx, serverID)
	if err != nil || existing == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       mcpErrServerNotFound,
			Message:    fmt.Sprintf("MCP server %q not found", serverID),
		}
	}
	op, err := authorize(existing.OrgID, true)
	if err != nil {
		return nil, err
	}
	before := *existing

	if err := s.applyServerEndpointUpdates(op, existing, input); err != nil {
		return nil, err
	}
	if err := s.applyServerAuthUpdates(existing, input); err != nil {
		return nil, err
	}
	if err := applyServerScalarUpdates(existing, input); err != nil {
		return nil, err
	}

	if err := s.store.UpdateMCPServer(ctx, existing); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return nil, &domain.GatewayError{
				StatusCode: http.StatusConflict,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "mcp_server_already_exists",
				Message:    fmt.Sprintf("MCP server with slug %q already exists in organization", existing.Slug),
			}
		}
		return nil, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       mcpErrStorage,
			Message:    "Failed to update MCP server",
		}
	}

	s.recordAuditDiff(ctx, existing.OrgID, "mcp_server.updated", "mcp_server", existing.ID, map[string]any{
		"slug":             existing.Slug,
		"protocol_version": existing.ProtocolVersion,
		"transport_type":   existing.TransportType,
		"is_active":        existing.IsActive,
	}, &before, existing)

	return s.SanitizeServerForResponse(existing), nil
}

func (s *AdminService) resolveOrgID(orgID string) string {
	if orgID == "" {
		return s.defaultOrgID
	}
	return orgID
}

func (s *AdminService) resolveCreateProtocolAndTransport(protocolVersion, transportType string) (string, string, error) {
	if protocolVersion == "" {
		if s.hub != nil {
			protocolVersion = s.hub.ActiveSpec()
		} else {
			protocolVersion = domain.MCPProtocolVersion2026
		}
	}
	if !spec.IsSupported(protocolVersion) {
		return "", "", &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "unsupported_protocol_version",
			Message:    fmt.Sprintf("unsupported protocol_version %q; supported versions are %s", protocolVersion, strings.Join(spec.SupportedVersions(), ", ")),
		}
	}
	if transportType == "" {
		if info, ok := spec.GetSpec(protocolVersion); ok && info.DefaultTransport != "" {
			transportType = info.DefaultTransport
		} else {
			transportType = domain.MCPTransportStreamableHTTP
		}
	}
	if !domain.IsSupportedMCPTransportType(transportType) {
		return "", "", &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_transport_type",
			Message:    fmt.Sprintf("unsupported transport_type %q", transportType),
		}
	}
	return protocolVersion, transportType, nil
}

func (s *AdminService) validateCreateServerFields(op *domain.OperatorContext, transportType string, input CreateServerInput) ([]string, string, string, error) {
	if len(input.StaticHeaders) > 0 && s.validateHeaders != nil {
		if gwErr := s.validateHeaders(input.StaticHeaders); gwErr != nil {
			return nil, "", "", gwErr
		}
	}
	allowedClientHeaders, allowHdrErr := ValidateAndNormalizeAllowedClientHeaders(input.AllowedClientHeaders)
	if allowHdrErr != nil {
		return nil, "", "", &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_allowed_client_header",
			Message:    allowHdrErr.Error(),
		}
	}
	cleanEndpointURL := strings.TrimSpace(input.EndpointURL)
	if transportType != domain.MCPTransportStdio {
		var gwErr *domain.GatewayError
		cleanEndpointURL, gwErr = s.validateAdminURL(op, "endpoint_url", cleanEndpointURL)
		if gwErr != nil {
			return nil, "", "", gwErr
		}
	}
	cleanOAuth2Endpoint, gwErr := s.validateAdminURL(op, "oauth2_endpoint", input.OAuth2Endpoint)
	if gwErr != nil {
		return nil, "", "", gwErr
	}
	if input.RPMLimit < 0 {
		return nil, "", "", &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_rpm_limit",
			Message:    "rpm_limit cannot be negative",
		}
	}
	if strings.EqualFold(strings.TrimSpace(input.AuthType), mcpAuthTypeStatic) &&
		strings.TrimSpace(input.AuthSecret) == "" &&
		!upstream.HasStaticAuthHeader(input.StaticHeaders) {
		return nil, "", "", &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_auth_secret",
			Message:    `auth_type "static" requires a non-empty auth_secret or authentication header in static_headers`,
		}
	}
	return allowedClientHeaders, cleanEndpointURL, cleanOAuth2Endpoint, nil
}

func (s *AdminService) applyServerEndpointUpdates(op *domain.OperatorContext, existing *domain.MCPServer, input UpdateServerInput) error {
	if input.ProtocolVersion != nil {
		pv := strings.TrimSpace(*input.ProtocolVersion)
		if !spec.IsSupported(pv) {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "unsupported_protocol_version",
				Message:    fmt.Sprintf("unsupported protocol_version %q", pv),
			}
		}
		existing.ProtocolVersion = pv
	}
	if input.TransportType != nil {
		tt := strings.TrimSpace(*input.TransportType)
		if !domain.IsSupportedMCPTransportType(tt) {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_transport_type",
				Message:    fmt.Sprintf("unsupported transport_type %q", tt),
			}
		}
		existing.TransportType = tt
	}
	if input.Name != nil && strings.TrimSpace(*input.Name) != "" {
		existing.Name = strings.TrimSpace(*input.Name)
	}
	if input.EndpointURL != nil && strings.TrimSpace(*input.EndpointURL) != "" {
		existing.EndpointURL = strings.TrimSpace(*input.EndpointURL)
	}
	if existing.TransportType != domain.MCPTransportStdio {
		cleanEP, gwErr := s.validateAdminURL(op, "endpoint_url", existing.EndpointURL)
		if gwErr != nil {
			return gwErr
		}
		existing.EndpointURL = cleanEP
	}
	if strings.TrimSpace(existing.OAuth2Endpoint) != "" {
		cleanOAuthEP, gwErr := s.validateAdminURL(op, "oauth2_endpoint", existing.OAuth2Endpoint)
		if gwErr != nil {
			return gwErr
		}
		existing.OAuth2Endpoint = cleanOAuthEP
	}
	return nil
}

func (s *AdminService) applyServerAuthUpdates(existing *domain.MCPServer, input UpdateServerInput) error {
	if input.AuthType != nil {
		existing.AuthType = strings.TrimSpace(*input.AuthType)
	}
	if input.StaticHeaders != nil {
		if s.validateHeaders != nil {
			if gwErr := s.validateHeaders(input.StaticHeaders); gwErr != nil {
				return gwErr
			}
		}
		encHeaders, err := EncryptStaticHeaders(s.vault, existing.OrgID, existing.ID, input.StaticHeaders)
		if err != nil {
			return &domain.GatewayError{
				StatusCode: http.StatusInternalServerError,
				Type:       domain.ErrorTypeServer,
				Code:       mcpErrVaultEncryption,
				Message:    "Failed to encrypt MCP static headers",
			}
		}
		existing.StaticHeaders = encHeaders
	}
	if input.AllowedClientHeaders != nil {
		normalized, err := ValidateAndNormalizeAllowedClientHeaders(*input.AllowedClientHeaders)
		if err != nil {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_allowed_client_header",
				Message:    err.Error(),
			}
		}
		existing.AllowedClientHeaders = normalized
	}
	if input.AuthSecret != nil && *input.AuthSecret != "" {
		cipher, dek, err := s.encryptVaultSecret(
			*input.AuthSecret,
			auth.BuildVaultAAD("mcp_servers", "encrypted_auth_secret", existing.OrgID, existing.ID),
			"Failed to encrypt auth secret",
		)
		if err != nil {
			return err
		}
		existing.EncryptedAuthSecret = cipher
		existing.EncryptedAuthDEK = dek
	}
	if strings.EqualFold(strings.TrimSpace(existing.AuthType), mcpAuthTypeStatic) &&
		strings.TrimSpace(existing.EncryptedAuthSecret) == "" &&
		!upstream.HasStaticAuthHeader(existing.StaticHeaders) {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_auth_secret",
			Message:    `auth_type "static" requires a non-empty auth_secret or authentication header in static_headers`,
		}
	}
	return nil
}

func applyServerScalarUpdates(existing *domain.MCPServer, input UpdateServerInput) error {
	if input.PinnedToolHash != nil {
		existing.PinnedToolHash = strings.TrimSpace(*input.PinnedToolHash)
	}
	if input.RPMLimit != nil {
		if *input.RPMLimit < 0 {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_rpm_limit",
				Message:    "rpm_limit cannot be negative",
			}
		}
		existing.RPMLimit = *input.RPMLimit
	}
	if input.IsActive != nil {
		existing.IsActive = *input.IsActive
	}
	return nil
}

func (s *AdminService) encryptServerSecrets(server *domain.MCPServer, staticHeaders map[string]string, authSecret string) error {
	if len(staticHeaders) > 0 {
		encHeaders, err := EncryptStaticHeaders(s.vault, server.OrgID, server.ID, staticHeaders)
		if err != nil {
			return &domain.GatewayError{
				StatusCode: http.StatusInternalServerError,
				Type:       domain.ErrorTypeServer,
				Code:       mcpErrVaultEncryption,
				Message:    "Failed to encrypt MCP static headers",
			}
		}
		server.StaticHeaders = encHeaders
	}
	if authSecret != "" {
		cipher, dek, err := s.encryptVaultSecret(
			authSecret,
			auth.BuildVaultAAD("mcp_servers", "encrypted_auth_secret", server.OrgID, server.ID),
			"Failed to encrypt auth secret",
		)
		if err != nil {
			return err
		}
		server.EncryptedAuthSecret = cipher
		server.EncryptedAuthDEK = dek
	}
	return nil
}

func (s *AdminService) encryptVaultSecret(plaintext string, aad []byte, errMsg string) (string, string, error) {
	if s.vault == nil {
		return "", "", &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       mcpErrVaultEncryption,
			Message:    errMsg,
		}
	}
	cipher, dek, err := s.vault.EncryptStringWithAAD(plaintext, aad)
	if err != nil {
		return "", "", &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       mcpErrVaultEncryption,
			Message:    errMsg,
		}
	}
	return cipher, dek, nil
}

func (s *AdminService) verifyToolsetToolsBelongToOrg(ctx context.Context, orgID string, toolIDs []string) error {
	for _, toolID := range toolIDs {
		tool, err := s.store.GetMCPTool(ctx, toolID)
		if err != nil || tool == nil {
			return &domain.GatewayError{
				StatusCode: http.StatusNotFound,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "mcp_tool_not_found",
				Message:    fmt.Sprintf("MCP tool %q not found", toolID),
			}
		}
		srv, err := s.store.GetMCPServer(ctx, tool.ServerID)
		if err != nil || srv == nil || srv.OrgID != orgID {
			return &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "cross_tenant_mcp_tool",
				Message:    fmt.Sprintf("MCP tool %q does not belong to organization %q", toolID, orgID),
			}
		}
	}
	return nil
}

func (s *AdminService) verifyServerAndUserInOrg(ctx context.Context, orgID, serverID, userID string) error {
	srv, err := s.store.GetMCPServer(ctx, serverID)
	if err != nil || srv == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "mcp_server_not_found",
			Message:    "MCP server not found",
		}
	}
	if srv.OrgID != orgID {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "cross_tenant_mcp_server",
			Message:    "MCP server does not belong to target organization",
		}
	}
	users, err := s.store.ListUsers(ctx, orgID)
	if err != nil {
		return &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       mcpErrStorage,
			Message:    "Failed to verify target user",
		}
	}
	for _, u := range users {
		if u != nil && u.ID == userID && u.OrgID == orgID {
			return nil
		}
	}
	return &domain.GatewayError{
		StatusCode: http.StatusForbidden,
		Type:       domain.ErrorTypePermission,
		Code:       "cross_tenant_user",
		Message:    "User does not belong to target organization",
	}
}

func (s *AdminService) validateAdminURL(op *domain.OperatorContext, fieldName, rawURL string) (string, *domain.GatewayError) {
	if s.validateURL != nil {
		return s.validateURL(op, fieldName, rawURL)
	}
	return strings.TrimSpace(rawURL), nil
}

func (s *AdminService) recordAuditDiff(ctx context.Context, orgID, action, resource, resourceID string, details map[string]any, before, after any) {
	if s.auditDiff != nil {
		s.auditDiff(ctx, orgID, action, resource, resourceID, details, before, after)
	}
}
