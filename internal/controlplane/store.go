package controlplane

import (
	"context"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// OrgStore is the narrow persistence contract for OrgService.
type OrgStore interface {
	CreateOrganization(ctx context.Context, org *domain.Organization) error
	GetOrganization(ctx context.Context, id string) (*domain.Organization, error)
	ListOrganizations(ctx context.Context) ([]*domain.Organization, error)
	GetOrgProviderSubscriptions(ctx context.Context, orgID string) ([]*domain.OrgProviderSubscription, error)
	SetOrgProviderSubscription(ctx context.Context, sub *domain.OrgProviderSubscription) error
	GetOrgModelPolicies(ctx context.Context, orgID string) ([]*domain.OrgModelPolicy, error)
	SetOrgModelPolicy(ctx context.Context, pol *domain.OrgModelPolicy) error
	GetGuardrailPolicy(ctx context.Context, orgID string) (*domain.GuardrailPolicy, error)
	SetGuardrailPolicy(ctx context.Context, pol *domain.GuardrailPolicy) error
}

// TeamStore is the narrow persistence contract for TeamService.
type TeamStore interface {
	CreateTeam(ctx context.Context, team *domain.Team) error
	GetTeam(ctx context.Context, id string) (*domain.Team, error)
	ListTeams(ctx context.Context, orgID string) ([]*domain.Team, error)
	CreateUser(ctx context.Context, user *domain.User) error
	ListUsers(ctx context.Context, orgID string) ([]*domain.User, error)
}

// KeyStore is the narrow persistence contract for KeyService.
type KeyStore interface {
	ListVirtualKeys(ctx context.Context, orgID string) ([]*domain.VirtualKey, error)
	GetVirtualKeyByID(ctx context.Context, id string) (*domain.VirtualKey, error)
}

// CredentialStore is the narrow persistence contract for CredentialService.
type CredentialStore interface {
	CreateProviderCredential(ctx context.Context, cred *domain.ProviderCredential) error
	GetProviderCredential(ctx context.Context, id string) (*domain.ProviderCredential, error)
	ListProviderCredentials(ctx context.Context, orgID string) ([]*domain.ProviderCredential, error)
	UpdateProviderCredential(ctx context.Context, cred *domain.ProviderCredential) error
}

// RoutingStore is the narrow persistence contract for RoutingAdminService.
type RoutingStore interface {
	CreateModelGroup(ctx context.Context, mg *domain.ModelGroup) error
	ListModelGroups(ctx context.Context, orgID string) ([]*domain.ModelGroup, error)
	GetModelGroupByID(ctx context.Context, id string) (*domain.ModelGroup, error)
	UpdateModelGroup(ctx context.Context, mg *domain.ModelGroup) error
	DeleteModelGroup(ctx context.Context, id string) error
	CreateDeployment(ctx context.Context, dep *domain.Deployment) error
	ListDeploymentsByGroup(ctx context.Context, modelGroupID string) ([]*domain.Deployment, error)
	ListAllDeployments(ctx context.Context) ([]*domain.Deployment, error)
	GetDeployment(ctx context.Context, id string) (*domain.Deployment, error)
	UpdateDeployment(ctx context.Context, dep *domain.Deployment) error
	DeleteDeployment(ctx context.Context, id string) error
	GetGlobalModel(ctx context.Context, id string) (*domain.GlobalModel, error)
	ListProviderCredentials(ctx context.Context, orgID string) ([]*domain.ProviderCredential, error)
	GetProviderCredential(ctx context.Context, id string) (*domain.ProviderCredential, error)
}

// CatalogueStore is the narrow persistence contract for CatalogueService.
type CatalogueStore interface {
	ListGlobalModels(ctx context.Context) ([]*domain.GlobalModel, error)
	GetGlobalModel(ctx context.Context, id string) (*domain.GlobalModel, error)
	UpsertGlobalModel(ctx context.Context, model *domain.GlobalModel) error
	UpdateModelPricing(
		ctx context.Context,
		globalModelID string,
		inMicros, outMicros, cachedMicros, reasonMicros int64,
		status domain.PricingStatus,
		provenanceSource, effectiveDate, changedBy string,
	) (*domain.GlobalModel, error)
	ListModelPricingHistory(ctx context.Context, globalModelID string) ([]*domain.ModelPricingHistory, error)
}

// AnalyticsStore is the narrow persistence contract for AnalyticsService.
type AnalyticsStore interface {
	GetSpendSummary(ctx context.Context, orgID string, window ...storage.SpendSummaryWindow) (*storage.SpendSummary, error)
	ListSpendLogs(ctx context.Context, orgID string, limit int) ([]domain.SpendEvent, error)
	ListAuditLogsFiltered(ctx context.Context, filter domain.AuditLogFilter) ([]*domain.AuditLog, string, error)
}

// AuditRecorder records administrative audit events with optional before/after diffs.
type AuditRecorder interface {
	Audit(ctx context.Context, orgID, action, resource, resourceID string, details map[string]any)
	AuditWithDiff(ctx context.Context, orgID, action, resource, resourceID string, details map[string]any, before, after any)
}

// CacheInvalidator broadcasts routing and metadata cache invalidation events.
type CacheInvalidator interface {
	InvalidateRoutingCaches(ctx context.Context, ev storage.InvalidationEvent)
}

// RBACInvalidator invalidates cached organization policy state.
type RBACInvalidator interface {
	InvalidateOrgPolicies(ctx context.Context, orgID string)
}

// CredentialVault encrypts, rotates, and decrypts provider credentials.
type CredentialVault interface {
	EncryptCredential(cred *domain.ProviderCredential, rawKey string) error
	RotateCredential(cred *domain.ProviderCredential, newAPIKey string) error
	DecryptCredential(cred *domain.ProviderCredential) (string, error)
}

// AdapterLookup resolves a registered upstream provider adapter.
type AdapterLookup interface {
	Get(provider domain.ProviderType) (adapter.ProviderAdapter, error)
}

// KeyIssuer issues and revokes virtual API keys.
type KeyIssuer interface {
	IssueVirtualKeyWithOptions(ctx context.Context, req *domain.VirtualKey, opts auth.IssueVirtualKeyOptions) (*domain.VirtualKey, error)
	RevokeKeyWithActor(ctx context.Context, keyID, actorID string) error
}

// SpendFlusher flushes buffered asynchronous spend events before analytics queries.
type SpendFlusher interface {
	FlushNow(ctx context.Context) error
}

// DeploymentBudgetEvictor clears cached deployment budget period state on mutation.
type DeploymentBudgetEvictor interface {
	ForgetDeploymentPeriod(deploymentID string)
}
