package auth

import (
	"context"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// AuditStore is the narrow storage contract for persisting authentication audit logs.
type AuditStore interface {
	RecordAuditLog(ctx context.Context, log *domain.AuditLog) error
}

// RBACStore is the narrow storage contract required by RBACEngine.
type RBACStore interface {
	GetOrgProviderSubscriptions(ctx context.Context, orgID string) ([]*domain.OrgProviderSubscription, error)
	GetOrgModelPolicies(ctx context.Context, orgID string) ([]*domain.OrgModelPolicy, error)
}

// KeyExpiryAlertStore is the narrow storage contract required by KeyExpiryAlertManager.
type KeyExpiryAlertStore interface {
	AuditStore
	ListOrganizations(ctx context.Context) ([]*domain.Organization, error)
}

// KeyRotationStore is the narrow storage contract required by KeyRotationManager.
type KeyRotationStore interface {
	AuditStore
	GetOrganization(ctx context.Context, id string) (*domain.Organization, error)
}

// DelegationStore is the narrow storage contract required by delegated caller narrowing.
type DelegationStore interface {
	GetTeam(ctx context.Context, id string) (*domain.Team, error)
	ListOrganizations(ctx context.Context) ([]*domain.Organization, error)
	ListUsers(ctx context.Context, orgID string) ([]*domain.User, error)
}

// ResolverStore is the narrow storage contract required by AuthResolver.
type ResolverStore interface {
	DelegationStore
	GetOrganization(ctx context.Context, id string) (*domain.Organization, error)
	CreateUser(ctx context.Context, u *domain.User) error
	GetUserByOIDCSubject(ctx context.Context, subject string) (*domain.User, error)
}

// ServiceStore is the narrow storage contract required by Service.
type ServiceStore interface {
	AuditStore
	ResolverStore
	CreateVirtualKey(ctx context.Context, vk *domain.VirtualKey) error
	GetVirtualKeyByID(ctx context.Context, id string) (*domain.VirtualKey, error)
	GetVirtualKeyByHash(ctx context.Context, keyHash string) (*domain.VirtualKey, error)
	ListVirtualKeys(ctx context.Context, orgID string) ([]*domain.VirtualKey, error)
	UpdateVirtualKey(ctx context.Context, vk *domain.VirtualKey) error
	RevokeVirtualKey(ctx context.Context, id string) error
}

// SSOStore is the narrow storage contract required by SSOService for user resolution,
// JIT provisioning, role/team synchronization, and CLI virtual key issuance.
type SSOStore interface {
	GetOrganization(ctx context.Context, id string) (*domain.Organization, error)
	GetTeam(ctx context.Context, id string) (*domain.Team, error)
	GetUserByOIDCSubject(ctx context.Context, subject string) (*domain.User, error)
	CreateUser(ctx context.Context, u *domain.User) error
	UpdateUser(ctx context.Context, u *domain.User) error
}
