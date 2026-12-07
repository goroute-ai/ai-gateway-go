package scim

import (
	"context"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// Store defines the narrow persistence surface required by the SCIM 2.0 service.
type Store interface {
	GetOrganization(ctx context.Context, id string) (*domain.Organization, error)
	ListUsers(ctx context.Context, orgID string) ([]*domain.User, error)
	CreateUser(ctx context.Context, u *domain.User) error
	UpdateUser(ctx context.Context, u *domain.User) error
	ListTeams(ctx context.Context, orgID string) ([]*domain.Team, error)
	GetTeam(ctx context.Context, id string) (*domain.Team, error)
	CreateTeam(ctx context.Context, t *domain.Team) error
	DeleteTeam(ctx context.Context, id string) error
	ListVirtualKeys(ctx context.Context, orgID string) ([]*domain.VirtualKey, error)
}

// Config captures runtime security and default-organization settings for SCIM.
type Config struct {
	DefaultOrgID    string
	StrictSCIMRoles bool
}

// AuditDiffFunc records an audit event with before/after diff payloads.
type AuditDiffFunc func(ctx context.Context, orgID, action, resourceType, resourceID string, meta map[string]any, before, after any)

// Dependencies wires narrow auth, capability, config, and audit hooks into scim.Service.
type Dependencies struct {
	Capabilities  func() storage.Capabilities
	AuthSvc       *auth.Service
	SessionMgr    *auth.SessionManager
	RBAC          *auth.RBACEngine
	ConfigFunc    func() Config
	AuditWithDiff AuditDiffFunc
}
