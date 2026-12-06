package bootstrap

import (
	"context"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// Store defines the narrow persistence surface required by startup bootstrap.
type Store interface {
	GetOrganization(ctx context.Context, id string) (*domain.Organization, error)
	CreateOrganization(ctx context.Context, org *domain.Organization) error
	GetVirtualKeyByHash(ctx context.Context, keyHash string) (*domain.VirtualKey, error)
	CreateVirtualKey(ctx context.Context, vk *domain.VirtualKey) error
	GetGlobalModel(ctx context.Context, id string) (*domain.GlobalModel, error)
	UpsertGlobalModel(ctx context.Context, gm *domain.GlobalModel) error
	SetOrgProviderSubscription(ctx context.Context, sub *domain.OrgProviderSubscription) error
	ListProviderCredentials(ctx context.Context, orgID string) ([]*domain.ProviderCredential, error)
	CreateProviderCredential(ctx context.Context, cred *domain.ProviderCredential) error
	GetModelGroupByAlias(ctx context.Context, orgID, alias string) (*domain.ModelGroup, error)
	CreateModelGroup(ctx context.Context, mg *domain.ModelGroup) error
	ListDeploymentsByGroup(ctx context.Context, groupID string) ([]*domain.Deployment, error)
	CreateDeployment(ctx context.Context, dep *domain.Deployment) error
}

// CredentialEncrypter encrypts provider API keys into ProviderCredential records.
type CredentialEncrypter interface {
	EncryptCredential(cred *domain.ProviderCredential, rawKey string) error
}

// Dependencies wires optional startup capabilities into the bootstrap Service.
type Dependencies struct {
	CatalogueSeeder storage.GlobalCatalogueSeeder
}
