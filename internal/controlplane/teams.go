package controlplane

import (
	"context"
	"errors"
	"net/http"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// TeamService orchestrates team and user creation and scoped listing.
type TeamService struct {
	store TeamStore
	audit AuditRecorder
}

// NewTeamService constructs a TeamService backed by a narrow TeamStore.
func NewTeamService(store TeamStore, audit AuditRecorder) *TeamService {
	return &TeamService{store: store, audit: audit}
}

// Store returns the underlying TeamStore for dynamic test-double identity checks.
func (s *TeamService) Store() TeamStore { return s.store }

// CreateTeam validates and persists a new team.
func (s *TeamService) CreateTeam(ctx context.Context, team *domain.Team) (*domain.Team, error) {
	if team == nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: "team payload is required"}
	}
	if team.SoftBudgetMicros < 0 {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: errCodeInvalidSoftBudget, Message: errMsgSoftBudgetNegative}
	}
	if team.MinPriorityRank < 0 {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_min_priority_rank", Message: "min_priority_rank cannot be negative"}
	}
	if gwErr := ValidateThrottleRequiresRateLimit(team.ThrottleOnBudgetExceeded, team.RPMLimit, team.TPMLimit); gwErr != nil {
		return nil, gwErr
	}
	team.AllowedRoutingTags = NormalizeRoutingTags(team.AllowedRoutingTags)
	team.IsActive = true
	if err := s.store.CreateTeam(ctx, team); err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, team.OrgID, "team.created", "team", team.ID, map[string]any{
			"name":              team.Name,
			"min_priority_rank": team.MinPriorityRank,
		}, nil, team)
	}
	return team, nil
}

// ListTeams lists teams visible to op filtered by optional orgID and teamID.
func (s *TeamService) ListTeams(ctx context.Context, op *domain.OperatorContext, orgID, teamID string) ([]*domain.Team, error) {
	if op != nil && op.Role == domain.OperatorRoleTeamAdmin {
		team, err := s.store.GetTeam(ctx, op.TeamID)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return []*domain.Team{}, nil
			}
			return nil, err
		}
		if team == nil || team.OrgID != op.OrgID {
			return []*domain.Team{}, nil
		}
		return []*domain.Team{team}, nil
	}
	teams, err := s.store.ListTeams(ctx, orgID)
	if err != nil {
		return nil, err
	}
	if teamID != "" {
		filtered := make([]*domain.Team, 0, 1)
		for _, t := range teams {
			if t != nil && t.ID == teamID {
				filtered = append(filtered, t)
			}
		}
		return filtered, nil
	}
	return teams, nil
}

// CreateUser validates role permissions and persists a new user.
func (s *TeamService) CreateUser(ctx context.Context, op *domain.OperatorContext, user *domain.User) (*domain.User, error) {
	if user == nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: "user payload is required"}
	}
	if user.Role == domain.RolePlatformAdmin && (op == nil || op.Role != domain.OperatorRolePlatformAdmin) {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodePlatformAdminRequired,
			Message:    "Only platform_admin can create platform_admin users",
		}
	}
	if user.SoftBudgetMicros < 0 {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: errCodeInvalidSoftBudget, Message: errMsgSoftBudgetNegative}
	}
	if gwErr := ValidateThrottleRequiresRateLimit(user.ThrottleOnBudgetExceeded, user.RPMLimit, user.TPMLimit); gwErr != nil {
		return nil, gwErr
	}
	user.IsActive = true
	user.SCIMActive = true
	if user.Role == "" {
		user.Role = domain.RoleDeveloper
	}
	if err := s.store.CreateUser(ctx, user); err != nil {
		return nil, conflictGatewayError(err, "user_already_exists", "A user with the specified email or identity already exists")
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, user.OrgID, "user.created", "user", user.ID, map[string]any{"email": user.Email, "role": user.Role}, nil, user)
	}
	return user, nil
}

// ListUsers lists users for an organization, optionally filtered by teamID.
func (s *TeamService) ListUsers(ctx context.Context, orgID, teamID string) ([]*domain.User, error) {
	users, err := s.store.ListUsers(ctx, orgID)
	if err != nil {
		return nil, err
	}
	if teamID == "" {
		return users, nil
	}
	filtered := make([]*domain.User, 0)
	for _, u := range users {
		if u != nil && u.TeamID == teamID {
			filtered = append(filtered, u)
		}
	}
	return filtered, nil
}
