package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// OptionalStringSlice preserves 3-state JSON patch semantics:
// omitted => Set:false, JSON null => Set:true with Value:nil (Inherit),
// JSON [] => Set:true with non-nil Value:[]string{} (DenyAll).
type OptionalStringSlice struct {
	Set   bool
	Value []string
}

// UnmarshalJSON decodes a JSON field while preserving omitted vs null vs [] distinctions.
func (o *OptionalStringSlice) UnmarshalJSON(data []byte) error {
	o.Set = true
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		o.Value = nil
		return nil
	}
	var s []string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	if s == nil {
		s = []string{}
	}
	o.Value = s
	return nil
}

// ProjectStore is the narrow store interface for ProjectService.
type ProjectStore interface {
	GetTeam(ctx context.Context, id string) (*domain.Team, error)
	ListUsers(ctx context.Context, orgID string) ([]*domain.User, error)
}

// TeamCacheInvalidator invalidates cached team auth data.
type TeamCacheInvalidator interface {
	InvalidateTeam(ctx context.Context, teamID string)
}

// ProjectServiceDeps configures dependencies for ProjectService.
type ProjectServiceDeps struct {
	Store        ProjectStore
	UserLookup   storage.UserLookupRepository
	PMRepo       storage.ProjectAndMembershipRepository
	BulkSyncRepo storage.TeamMembershipBulkSyncRepository
	TeamCache    TeamCacheInvalidator
	Audit        AuditRecorder
}

// ProjectService orchestrates projects and team memberships.
type ProjectService struct {
	store        ProjectStore
	userLookup   storage.UserLookupRepository
	pmRepo       storage.ProjectAndMembershipRepository
	bulkSyncRepo storage.TeamMembershipBulkSyncRepository
	teamCache    TeamCacheInvalidator
	audit        AuditRecorder
}

// NewProjectService constructs a ProjectService backed by narrow store contracts.
func NewProjectService(deps ProjectServiceDeps) *ProjectService {
	return &ProjectService{
		store:        deps.Store,
		userLookup:   deps.UserLookup,
		pmRepo:       deps.PMRepo,
		bulkSyncRepo: deps.BulkSyncRepo,
		teamCache:    deps.TeamCache,
		audit:        deps.Audit,
	}
}

// Store returns the underlying ProjectStore for dynamic test-double identity checks.
func (s *ProjectService) Store() ProjectStore { return s.store }

// SupportsProjects reports whether the backing repository supports projects and memberships.
func (s *ProjectService) SupportsProjects() bool { return s.pmRepo != nil }

// NormalizeTeamMemberRole maps empty or "member" role aliases to domain.RoleDeveloper.
func NormalizeTeamMemberRole(raw domain.Role) domain.Role {
	r := domain.Role(strings.ToLower(strings.TrimSpace(string(raw))))
	if r == "" || r == "member" {
		return domain.RoleDeveloper
	}
	return r
}

// IsValidTenantRole reports whether role is a recognized tenant role.
func IsValidTenantRole(role domain.Role) bool {
	switch role {
	case domain.RolePlatformAdmin,
		domain.RoleOrgAdmin,
		domain.RoleOrgViewer,
		domain.RoleTeamAdmin,
		domain.RoleDeveloper,
		domain.RoleServiceAccount,
		domain.RoleViewer:
		return true
	default:
		return false
	}
}

// ApplyTeamMemberDefaults fills unset member limits from the parent team's defaults.
func ApplyTeamMemberDefaults(team *domain.Team, m *domain.TeamMembership) {
	if team == nil || m == nil {
		return
	}
	if m.MaxBudgetMicros == 0 && team.DefaultMemberMaxBudgetMicros > 0 {
		m.MaxBudgetMicros = team.DefaultMemberMaxBudgetMicros
	}
	if m.RPMLimit == 0 && team.DefaultMemberRPMLimit > 0 {
		m.RPMLimit = team.DefaultMemberRPMLimit
	}
	if m.TPMLimit == 0 && team.DefaultMemberTPMLimit > 0 {
		m.TPMLimit = team.DefaultMemberTPMLimit
	}
	if len(m.AllowedModels) == 0 && len(team.DefaultMemberAllowedModels) > 0 {
		m.AllowedModels = slices.Clone(team.DefaultMemberAllowedModels)
	}
}

func resolveProjectModelQuotaFlag(canonical, alias *bool) (*bool, bool) {
	if canonical != nil && alias != nil && *canonical != *alias {
		return nil, false
	}
	if canonical != nil {
		return canonical, true
	}
	return alias, true
}

func lookupUserWithFallback(ctx context.Context, ul storage.UserLookupRepository, listFn func(context.Context, string) ([]*domain.User, error), userID string) (*domain.User, error) {
	if ul != nil {
		return ul.GetUser(ctx, userID)
	}
	if listFn == nil {
		return nil, storage.ErrNotFound
	}
	users, err := listFn(ctx, "")
	if err != nil {
		return nil, err
	}
	for _, u := range users {
		if u != nil && u.ID == userID {
			return u, nil
		}
	}
	return nil, storage.ErrNotFound
}

// UserBelongsToTeam reports whether userID is assigned to teamID within orgID (either primary team or membership).
func (s *ProjectService) UserBelongsToTeam(ctx context.Context, orgID, teamID, userID string) bool {
	user, err := lookupUserWithFallback(ctx, s.userLookup, s.store.ListUsers, userID)
	if err != nil || user == nil || user.OrgID != orgID {
		return false
	}
	if user.TeamID == teamID {
		return true
	}
	if s.pmRepo != nil {
		if m, mErr := s.pmRepo.GetTeamMembership(ctx, teamID, userID); mErr == nil && m != nil && m.OrgID == orgID && m.TeamID == teamID {
			return true
		}
	}
	return false
}

// GetProject retrieves a project by ID.
func (s *ProjectService) GetProject(ctx context.Context, projectID string) (*domain.Project, error) {
	if s.pmRepo == nil {
		return nil, errProjectsUnsupported()
	}
	return s.pmRepo.GetProject(ctx, projectID)
}

// GetTeam retrieves a team by ID.
func (s *ProjectService) GetTeam(ctx context.Context, teamID string) (*domain.Team, error) {
	return s.store.GetTeam(ctx, teamID)
}

// CreateProjectInput defines fields for creating a project.
type CreateProjectInput struct {
	ID                       string   `json:"id,omitempty"`
	OrgID                    string   `json:"org_id,omitempty"`
	TeamID                   string   `json:"team_id,omitempty"`
	Name                     string   `json:"name"`
	Description              string   `json:"description,omitempty"`
	MaxBudgetMicros          int64    `json:"max_budget_micros,omitempty"`
	RPMLimit                 int      `json:"rpm_limit,omitempty"`
	TPMLimit                 int      `json:"tpm_limit,omitempty"`
	AllowedModels            []string `json:"allowed_models,omitempty"`
	AllowedDeployments       []string `json:"allowed_deployments,omitempty"`
	AllowedRoutingTags       []string `json:"allowed_routing_tags,omitempty"`
	AllowedMCPServers        []string `json:"allowed_mcp_servers"`
	AllowedMCPTools          []string `json:"allowed_mcp_tools"`
	AllowedMCPToolsets       []string `json:"allowed_mcp_toolsets"`
	AllowedA2AAgents         []string `json:"allowed_a2a_agents"`
	EnforceProjectModelQuota *bool    `json:"enforce_project_model_quota,omitempty"`
	EnforceModelQuota        *bool    `json:"enforce_model_quota,omitempty"`
	IsActive                 *bool    `json:"is_active,omitempty"`
}

// CreateProject validates ownership, numeric bounds, and creates a project.
func (s *ProjectService) CreateProject(ctx context.Context, orgID, teamID string, in CreateProjectInput) (*domain.Project, error) {
	if err := validateRequiredOrgTeam(orgID, teamID); err != nil {
		return nil, err
	}
	if s.pmRepo == nil {
		return nil, errProjectsUnsupported()
	}
	if err := s.verifyTeamInOrg(ctx, orgID, teamID, "Team does not belong to the requested organization"); err != nil {
		return nil, err
	}
	proj, err := buildNewProject(orgID, teamID, in)
	if err != nil {
		return nil, err
	}
	if err := s.pmRepo.CreateProject(ctx, proj); err != nil {
		return nil, conflictGatewayError(err, "project_conflict", "A project with this id or name already exists in the team")
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, proj.OrgID, "project.created", "project", proj.ID, map[string]any{
			fieldTeamID:                   proj.TeamID,
			fieldName:                     proj.Name,
			"enforce_project_model_quota": proj.EnforceProjectModelQuota,
		}, nil, proj)
	}
	return proj, nil
}

func validateRequiredOrgTeam(orgID, teamID string) error {
	if orgID == "" {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_org_id", Message: errMsgOrgIDRequired}
	}
	if teamID == "" {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_team_id", Message: "team_id is required"}
	}
	return nil
}

func (s *ProjectService) verifyTeamInOrg(ctx context.Context, orgID, teamID, crossOrgMsg string) error {
	team, err := s.store.GetTeam(ctx, teamID)
	if err != nil || team == nil {
		return &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "team_not_found", Message: "Team not found"}
	}
	if team.OrgID != orgID {
		return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeCrossOrgAccessDenied, Message: crossOrgMsg}
	}
	return nil
}

func buildNewProject(orgID, teamID string, in CreateProjectInput) (*domain.Project, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_project_name", Message: "Project name is required"}
	}
	if err := validateNonNegativeBudgetAndRateLimits(in.MaxBudgetMicros, in.RPMLimit, in.TPMLimit); err != nil {
		return nil, err
	}
	enforcePtr, ok := resolveProjectModelQuotaFlag(in.EnforceProjectModelQuota, in.EnforceModelQuota)
	if !ok {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "conflicting_project_quota_flags", Message: "enforce_project_model_quota and enforce_model_quota cannot have conflicting values"}
	}
	enforce := enforcePtr != nil && *enforcePtr
	isActive := in.IsActive == nil || *in.IsActive
	return &domain.Project{
		ID:                       strings.TrimSpace(in.ID),
		OrgID:                    orgID,
		TeamID:                   teamID,
		Name:                     name,
		Description:              in.Description,
		MaxBudgetMicros:          in.MaxBudgetMicros,
		RPMLimit:                 in.RPMLimit,
		TPMLimit:                 in.TPMLimit,
		AllowedModels:            in.AllowedModels,
		AllowedDeployments:       in.AllowedDeployments,
		AllowedRoutingTags:       NormalizeRoutingTags(in.AllowedRoutingTags),
		AllowedMCPServers:        in.AllowedMCPServers,
		AllowedMCPTools:          in.AllowedMCPTools,
		AllowedMCPToolsets:       in.AllowedMCPToolsets,
		AllowedA2AAgents:         in.AllowedA2AAgents,
		EnforceProjectModelQuota: enforce,
		IsActive:                 isActive,
	}, nil
}

func validateNonNegativeBudgetAndRateLimits(maxBudget int64, rpm, tpm int) error {
	if maxBudget < 0 {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_budget", Message: "max_budget_micros cannot be negative"}
	}
	if rpm < 0 {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_rpm_limit", Message: "rpm_limit cannot be negative"}
	}
	if tpm < 0 {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_tpm_limit", Message: "tpm_limit cannot be negative"}
	}
	return nil
}

// ListProjects lists projects filtered by orgID and optional teamID.
func (s *ProjectService) ListProjects(ctx context.Context, orgID, teamID string) ([]*domain.Project, error) {
	if s.pmRepo == nil {
		return nil, errProjectsUnsupported()
	}
	projects, err := s.pmRepo.ListProjects(ctx, orgID, teamID)
	if err != nil {
		return nil, err
	}
	if projects == nil {
		return []*domain.Project{}, nil
	}
	return projects, nil
}

// UpdateProjectInput defines tri-state partial updates to a project.
type UpdateProjectInput struct {
	OrgID                    *string             `json:"org_id,omitempty"`
	TeamID                   *string             `json:"team_id,omitempty"`
	Name                     *string             `json:"name,omitempty"`
	Description              *string             `json:"description,omitempty"`
	MaxBudgetMicros          *int64              `json:"max_budget_micros,omitempty"`
	RPMLimit                 *int                `json:"rpm_limit,omitempty"`
	TPMLimit                 *int                `json:"tpm_limit,omitempty"`
	AllowedModels            OptionalStringSlice `json:"allowed_models"`
	AllowedDeployments       OptionalStringSlice `json:"allowed_deployments"`
	AllowedRoutingTags       OptionalStringSlice `json:"allowed_routing_tags"`
	AllowedMCPServers        OptionalStringSlice `json:"allowed_mcp_servers"`
	AllowedMCPTools          OptionalStringSlice `json:"allowed_mcp_tools"`
	AllowedMCPToolsets       OptionalStringSlice `json:"allowed_mcp_toolsets"`
	AllowedA2AAgents         OptionalStringSlice `json:"allowed_a2a_agents"`
	EnforceProjectModelQuota *bool               `json:"enforce_project_model_quota,omitempty"`
	EnforceModelQuota        *bool               `json:"enforce_model_quota,omitempty"`
	IsActive                 *bool               `json:"is_active,omitempty"`
}

// UpdateProject applies partial updates to an authorized project and invalidates affected team caches.
func (s *ProjectService) UpdateProject(ctx context.Context, op *domain.OperatorContext, existing *domain.Project, in UpdateProjectInput) (*domain.Project, error) {
	if s.pmRepo == nil {
		return nil, errProjectsUnsupported()
	}
	updated := *existing
	if err := s.applyProjectTeamPatch(ctx, op, existing, in.TeamID, &updated); err != nil {
		return nil, err
	}
	if err := applyProjectScalarPatch(in, &updated); err != nil {
		return nil, err
	}
	applyProjectAllowlistPatch(in, &updated)
	if err := s.pmRepo.UpdateProject(ctx, &updated); err != nil {
		return nil, conflictGatewayError(err, "project_conflict", "A project with this name already exists in the team")
	}
	if s.teamCache != nil {
		s.teamCache.InvalidateTeam(ctx, updated.TeamID)
		if existing.TeamID != updated.TeamID {
			s.teamCache.InvalidateTeam(ctx, existing.TeamID)
		}
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, updated.OrgID, "project.updated", "project", updated.ID, map[string]any{
			fieldTeamID:                   updated.TeamID,
			fieldName:                     updated.Name,
			"enforce_project_model_quota": updated.EnforceProjectModelQuota,
			fieldIsActive:                 updated.IsActive,
		}, existing, updated)
	}
	return &updated, nil
}

func (s *ProjectService) applyProjectTeamPatch(ctx context.Context, op *domain.OperatorContext, existing *domain.Project, teamIDPtr *string, updated *domain.Project) error {
	if teamIDPtr == nil {
		return nil
	}
	newTeamID := strings.TrimSpace(*teamIDPtr)
	if newTeamID == "" {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_team_id", Message: "team_id cannot be empty"}
	}
	if op != nil && op.Role == domain.OperatorRoleTeamAdmin && newTeamID != op.TeamID {
		return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeCrossTeamAccessDenied, Message: "team_admin cannot reassign a project outside their own team"}
	}
	if newTeamID != existing.TeamID {
		team, err := s.store.GetTeam(ctx, newTeamID)
		if err != nil || team == nil {
			return &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "team_not_found", Message: "Specified team was not found"}
		}
		if team.OrgID != existing.OrgID {
			return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeCrossOrgAccessDenied, Message: "Specified team does not belong to project's organization"}
		}
	}
	updated.TeamID = newTeamID
	return nil
}

func applyProjectScalarPatch(in UpdateProjectInput, updated *domain.Project) error {
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" {
			return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_project_name", Message: "Project name cannot be empty"}
		}
		updated.Name = name
	}
	if in.Description != nil {
		updated.Description = *in.Description
	}
	if in.MaxBudgetMicros != nil {
		if *in.MaxBudgetMicros < 0 {
			return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_budget", Message: "max_budget_micros cannot be negative"}
		}
		updated.MaxBudgetMicros = *in.MaxBudgetMicros
	}
	if in.RPMLimit != nil {
		if *in.RPMLimit < 0 {
			return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_rpm_limit", Message: "rpm_limit cannot be negative"}
		}
		updated.RPMLimit = *in.RPMLimit
	}
	if in.TPMLimit != nil {
		if *in.TPMLimit < 0 {
			return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_tpm_limit", Message: "tpm_limit cannot be negative"}
		}
		updated.TPMLimit = *in.TPMLimit
	}
	enforcePtr, ok := resolveProjectModelQuotaFlag(in.EnforceProjectModelQuota, in.EnforceModelQuota)
	if !ok {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "conflicting_project_quota_flags", Message: "enforce_project_model_quota and enforce_model_quota cannot have conflicting values"}
	}
	if enforcePtr != nil {
		updated.EnforceProjectModelQuota = *enforcePtr
	}
	if in.IsActive != nil {
		updated.IsActive = *in.IsActive
	}
	return nil
}

func applyProjectAllowlistPatch(in UpdateProjectInput, updated *domain.Project) {
	if in.AllowedModels.Set {
		updated.AllowedModels = in.AllowedModels.Value
	}
	if in.AllowedDeployments.Set {
		updated.AllowedDeployments = in.AllowedDeployments.Value
	}
	if in.AllowedRoutingTags.Set {
		updated.AllowedRoutingTags = NormalizeRoutingTags(in.AllowedRoutingTags.Value)
	}
	if in.AllowedMCPServers.Set {
		updated.AllowedMCPServers = in.AllowedMCPServers.Value
	}
	if in.AllowedMCPTools.Set {
		updated.AllowedMCPTools = in.AllowedMCPTools.Value
	}
	if in.AllowedMCPToolsets.Set {
		updated.AllowedMCPToolsets = in.AllowedMCPToolsets.Value
	}
	if in.AllowedA2AAgents.Set {
		updated.AllowedA2AAgents = in.AllowedA2AAgents.Value
	}
}

// DeleteProject deletes an authorized project and invalidates its team cache.
func (s *ProjectService) DeleteProject(ctx context.Context, existing *domain.Project) error {
	if s.pmRepo == nil {
		return errProjectsUnsupported()
	}
	if err := s.pmRepo.DeleteProject(ctx, existing.ID); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "project_not_found", Message: "Project not found"}
		}
		return err
	}
	if s.teamCache != nil {
		s.teamCache.InvalidateTeam(ctx, existing.TeamID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, existing.OrgID, "project.deleted", "project", existing.ID, map[string]any{
			fieldTeamID: existing.TeamID,
			fieldName:   existing.Name,
		}, existing, nil)
	}
	return nil
}

// TeamMemberInput defines fields for upserting a single team member.
type TeamMemberInput struct {
	ID              string      `json:"id,omitempty"`
	OrgID           *string     `json:"org_id,omitempty"`
	UserID          string      `json:"user_id"`
	Role            domain.Role `json:"role,omitempty"`
	MaxBudgetMicros int64       `json:"max_budget_micros,omitempty"`
	RPMLimit        int         `json:"rpm_limit,omitempty"`
	TPMLimit        int         `json:"tpm_limit,omitempty"`
	AllowedModels   []string    `json:"allowed_models,omitempty"`
}

// UpsertTeamMember validates role ceilings, limits, and org ownership, then upserts a team membership.
func (s *ProjectService) UpsertTeamMember(ctx context.Context, op *domain.OperatorContext, team *domain.Team, in TeamMemberInput) (*domain.TeamMembership, error) {
	if s.pmRepo == nil {
		return nil, errMembershipsUnsupported()
	}
	userID := strings.TrimSpace(in.UserID)
	if userID == "" {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_user_id", Message: "user_id is required"}
	}
	role, err := validateTeamMemberRoleAndLimits(op, in.Role, in.MaxBudgetMicros, in.RPMLimit, in.TPMLimit)
	if err != nil {
		return nil, err
	}
	user, uErr := lookupUserWithFallback(ctx, s.userLookup, s.store.ListUsers, userID)
	if uErr != nil || user == nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "user_not_found", Message: "User not found"}
	}
	if user.OrgID != team.OrgID {
		return nil, &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeCrossOrgAccessDenied, Message: "User does not belong to the team's organization"}
	}
	m := &domain.TeamMembership{
		ID:              strings.TrimSpace(in.ID),
		OrgID:           team.OrgID,
		TeamID:          team.ID,
		UserID:          userID,
		Role:            role,
		MaxBudgetMicros: in.MaxBudgetMicros,
		RPMLimit:        in.RPMLimit,
		TPMLimit:        in.TPMLimit,
		AllowedModels:   in.AllowedModels,
	}
	ApplyTeamMemberDefaults(team, m)
	if err := s.pmRepo.UpsertTeamMembership(ctx, m); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return nil, &domain.GatewayError{StatusCode: http.StatusConflict, Type: domain.ErrorTypeInvalidRequest, Code: "team_membership_conflict", Message: err.Error()}
		}
		return nil, err
	}
	if s.teamCache != nil {
		s.teamCache.InvalidateTeam(ctx, team.ID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, team.OrgID, "team_membership.upserted", "team_membership", m.ID, map[string]any{
			fieldTeamID: team.ID,
			fieldUserID: userID,
			"role":      m.Role,
		}, nil, m)
	}
	return m, nil
}

func validateTeamMemberRoleAndLimits(op *domain.OperatorContext, rawRole domain.Role, maxBudget int64, rpm, tpm int) (domain.Role, error) {
	role := NormalizeTeamMemberRole(rawRole)
	if !IsValidTenantRole(role) {
		return "", &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_role", Message: fmt.Sprintf("Unsupported role %q", role)}
	}
	if role == domain.RolePlatformAdmin && (op == nil || op.Role != domain.OperatorRolePlatformAdmin) {
		return "", &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodePlatformAdminRequired, Message: "Only platform_admin can assign platform_admin role"}
	}
	if op != nil && op.Role == domain.OperatorRoleTeamAdmin && IsPrivilegedOrgOrPlatformRole(role) {
		return "", &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeInsufficientPerms, Message: fmt.Sprintf("team_admin cannot assign organization-wide or platform role %q", role)}
	}
	if err := validateNonNegativeBudgetAndRateLimits(maxBudget, rpm, tpm); err != nil {
		return "", err
	}
	return role, nil
}

// ListTeamMembers lists memberships for team filtered by optional userID.
func (s *ProjectService) ListTeamMembers(ctx context.Context, team *domain.Team, userID string) ([]*domain.TeamMembership, error) {
	if s.pmRepo == nil {
		return nil, errMembershipsUnsupported()
	}
	members, err := s.pmRepo.ListTeamMemberships(ctx, team.OrgID, team.ID, userID)
	if err != nil {
		return nil, err
	}
	if members == nil {
		return []*domain.TeamMembership{}, nil
	}
	return members, nil
}

// DeleteTeamMember removes a user's membership from team.
func (s *ProjectService) DeleteTeamMember(ctx context.Context, team *domain.Team, userID string) error {
	if s.pmRepo == nil {
		return errMembershipsUnsupported()
	}
	existingMember, _ := s.pmRepo.GetTeamMembership(ctx, team.ID, userID)
	if err := s.pmRepo.DeleteTeamMembership(ctx, team.ID, userID); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "team_membership_not_found", Message: "Team membership not found"}
		}
		return err
	}
	if s.teamCache != nil {
		s.teamCache.InvalidateTeam(ctx, team.ID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, team.OrgID, "team_membership.deleted", "team_membership", userID, map[string]any{
			fieldTeamID: team.ID,
			fieldUserID: userID,
		}, existingMember, nil)
	}
	return nil
}

// BulkTeamMembersInput defines parameters for bulk upserting/removing team memberships.
type BulkTeamMembersInput struct {
	OrgID         *string           `json:"org_id,omitempty"`
	RemoveUserIDs []string          `json:"remove_user_ids,omitempty"`
	Members       []TeamMemberInput `json:"members,omitempty"`
}

// BulkSyncTeamMembers validates and bulk-applies membership upserts and removals on team.
func (s *ProjectService) BulkSyncTeamMembers(ctx context.Context, op *domain.OperatorContext, team *domain.Team, in BulkTeamMembersInput) ([]*domain.TeamMembership, int, error) {
	if s.pmRepo == nil {
		return nil, 0, errMembershipsUnsupported()
	}
	if len(in.Members) == 0 && len(in.RemoveUserIDs) == 0 {
		return nil, 0, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_members", Message: "members or remove_user_ids must not be empty"}
	}
	beforeMembers, _ := s.pmRepo.ListTeamMemberships(ctx, team.OrgID, team.ID, "")
	upserts, err := s.buildBulkMemberUpserts(ctx, op, team, in.Members)
	if err != nil {
		return nil, 0, err
	}
	cleanedRemovals := make([]string, 0, len(in.RemoveUserIDs))
	for _, rawUID := range in.RemoveUserIDs {
		if uid := strings.TrimSpace(rawUID); uid != "" {
			cleanedRemovals = append(cleanedRemovals, uid)
		}
	}
	results, removed, err := s.executeBulkMemberSync(ctx, team, upserts, cleanedRemovals)
	if err != nil {
		return nil, 0, err
	}
	if s.teamCache != nil {
		s.teamCache.InvalidateTeam(ctx, team.ID)
	}
	afterMembers, _ := s.pmRepo.ListTeamMemberships(ctx, team.OrgID, team.ID, "")
	action := "team_membership.bulk_upserted"
	if removed > 0 {
		action = "team_membership.bulk_synced"
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, team.OrgID, action, "team", team.ID, map[string]any{
			fieldTeamID: team.ID,
			"count":     len(results),
			"removed":   removed,
		}, map[string]any{"memberships": beforeMembers}, map[string]any{"memberships": afterMembers})
	}
	return results, removed, nil
}

func (s *ProjectService) buildBulkMemberUpserts(ctx context.Context, op *domain.OperatorContext, team *domain.Team, entries []TeamMemberInput) ([]*domain.TeamMembership, error) {
	upserts := make([]*domain.TeamMembership, 0, len(entries))
	for _, entry := range entries {
		uid := strings.TrimSpace(entry.UserID)
		if uid == "" {
			return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_user_id", Message: "every member entry requires user_id"}
		}
		role, err := validateBulkMemberEntry(op, entry)
		if err != nil {
			return nil, err
		}
		user, uErr := lookupUserWithFallback(ctx, s.userLookup, s.store.ListUsers, uid)
		if uErr != nil || user == nil || user.OrgID != team.OrgID {
			return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_team_member", Message: fmt.Sprintf("User %q not found in team organization", uid)}
		}
		m := &domain.TeamMembership{
			OrgID:           team.OrgID,
			TeamID:          team.ID,
			UserID:          uid,
			Role:            role,
			MaxBudgetMicros: entry.MaxBudgetMicros,
			RPMLimit:        entry.RPMLimit,
			TPMLimit:        entry.TPMLimit,
			AllowedModels:   entry.AllowedModels,
		}
		ApplyTeamMemberDefaults(team, m)
		upserts = append(upserts, m)
	}
	return upserts, nil
}

func validateBulkMemberEntry(op *domain.OperatorContext, entry TeamMemberInput) (domain.Role, error) {
	role := NormalizeTeamMemberRole(entry.Role)
	if !IsValidTenantRole(role) {
		return "", &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_role", Message: fmt.Sprintf("Unsupported role %q", role)}
	}
	if role == domain.RolePlatformAdmin && (op == nil || op.Role != domain.OperatorRolePlatformAdmin) {
		return "", &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodePlatformAdminRequired, Message: "Only platform_admin can assign platform_admin role"}
	}
	if op != nil && op.Role == domain.OperatorRoleTeamAdmin && IsPrivilegedOrgOrPlatformRole(role) {
		return "", &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeInsufficientPerms, Message: fmt.Sprintf("team_admin cannot assign organization-wide or platform role %q", role)}
	}
	if entry.MaxBudgetMicros < 0 || entry.RPMLimit < 0 || entry.TPMLimit < 0 {
		return "", &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_limits", Message: "member budgets and limits cannot be negative"}
	}
	return role, nil
}

func (s *ProjectService) executeBulkMemberSync(ctx context.Context, team *domain.Team, upserts []*domain.TeamMembership, removals []string) ([]*domain.TeamMembership, int, error) {
	if s.bulkSyncRepo != nil {
		return s.bulkSyncRepo.BulkSyncTeamMemberships(ctx, team.OrgID, team.ID, upserts, removals)
	}
	results := make([]*domain.TeamMembership, 0, len(upserts))
	for _, m := range upserts {
		if err := s.pmRepo.UpsertTeamMembership(ctx, m); err != nil {
			return nil, 0, err
		}
		results = append(results, m)
	}
	removed := 0
	for _, uid := range removals {
		if delErr := s.pmRepo.DeleteTeamMembership(ctx, team.ID, uid); delErr == nil {
			removed++
		}
	}
	return results, removed, nil
}

func errProjectsUnsupported() *domain.GatewayError {
	return &domain.GatewayError{StatusCode: http.StatusNotImplemented, Type: domain.ErrorTypeServer, Code: "projects_unsupported", Message: "Configured storage repository does not support projects"}
}

func errMembershipsUnsupported() *domain.GatewayError {
	return &domain.GatewayError{StatusCode: http.StatusNotImplemented, Type: domain.ErrorTypeServer, Code: "memberships_unsupported", Message: "Configured storage repository does not support team memberships"}
}
