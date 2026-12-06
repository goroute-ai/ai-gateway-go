package router

import (
	"context"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// ModelGroupLookupStore is the narrow storage contract for resolving model groups by ID or alias.
type ModelGroupLookupStore interface {
	GetModelGroupByID(ctx context.Context, id string) (*domain.ModelGroup, error)
	GetModelGroupByAlias(ctx context.Context, orgID, alias string) (*domain.ModelGroup, error)
}

// BanditStore is the narrow storage contract required by BanditPreRouter.
type BanditStore interface {
	ListModelGroups(ctx context.Context, orgID string) ([]*domain.ModelGroup, error)
	ListDeploymentsByGroup(ctx context.Context, groupID string) ([]*domain.Deployment, error)
}

// RoutingSnapshotStore is the narrow storage contract required by the routing snapshot cache.
type RoutingSnapshotStore interface {
	ModelGroupLookupStore
	BanditStore
}

// QualityPreRouterStore is the narrow storage contract required by QualityPreRouter.
type QualityPreRouterStore interface {
	BanditStore
	GetGlobalModel(ctx context.Context, id string) (*domain.GlobalModel, error)
}

// IntelligentRouterStore is the narrow storage contract required by IntelligentRouter.
type IntelligentRouterStore interface {
	RoutingSnapshotStore
	QualityPreRouterStore
	ListGlobalModels(ctx context.Context) ([]*domain.GlobalModel, error)
	GetOrgProviderSubscriptions(ctx context.Context, orgID string) ([]*domain.OrgProviderSubscription, error)
	GetOrgModelPolicies(ctx context.Context, orgID string) ([]*domain.OrgModelPolicy, error)
	ListProviderCredentials(ctx context.Context, orgID string) ([]*domain.ProviderCredential, error)
	ProvisionDynamicModelDeployment(ctx context.Context, model *domain.GlobalModel, group *domain.ModelGroup, dep *domain.Deployment) (*domain.Deployment, error)
}

// ReliabilityStore is the narrow storage contract required by ReliabilityManager.
type ReliabilityStore interface {
	ModelGroupLookupStore
	ListDeploymentsByGroup(ctx context.Context, groupID string) ([]*domain.Deployment, error)
	ListAllDeployments(ctx context.Context) ([]*domain.Deployment, error)
}
