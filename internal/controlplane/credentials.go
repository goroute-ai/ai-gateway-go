package controlplane

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// CredentialServiceDeps configures dependencies for CredentialService.
type CredentialServiceDeps struct {
	Store       CredentialStore
	Vault       CredentialVault
	Adapters    AdapterLookup
	Cfg         *config.Config
	NetPolicy   *network.Policy
	Audit       AuditRecorder
	Invalidator CacheInvalidator
}

// CredentialService orchestrates Boundary 2 provider credential lifecycle and preflight checks.
type CredentialService struct {
	store       CredentialStore
	vault       CredentialVault
	adapters    AdapterLookup
	cfg         *config.Config
	netPolicy   *network.Policy
	audit       AuditRecorder
	invalidator CacheInvalidator
}

// NewCredentialService constructs a CredentialService backed by narrow store and vault contracts.
func NewCredentialService(deps CredentialServiceDeps) *CredentialService {
	return &CredentialService{
		store:       deps.Store,
		vault:       deps.Vault,
		adapters:    deps.Adapters,
		cfg:         deps.Cfg,
		netPolicy:   deps.NetPolicy,
		audit:       deps.Audit,
		invalidator: deps.Invalidator,
	}
}

// Store returns the underlying CredentialStore for dynamic test-double identity checks.
func (s *CredentialService) Store() CredentialStore { return s.store }

// CreateCredentialInput defines parameters for creating or upserting a provider credential.
type CreateCredentialInput struct {
	OrgID     string
	Provider  domain.ProviderType
	Name      string
	BaseURL   string
	APIKey    string
	Headers   map[string]string
	ExpiresAt *time.Time
}

// CreateCredential validates, encrypts, persists, and returns a redacted provider credential.
func (s *CredentialService) CreateCredential(ctx context.Context, op *domain.OperatorContext, in CreateCredentialInput) (*domain.ProviderCredential, error) {
	cleanBaseURL, err := s.validateAndAuthorizeBaseURL(op, in.BaseURL)
	if err != nil {
		return nil, err
	}
	if gwErr := ValidateCredentialHeaders(in.Headers); gwErr != nil {
		return nil, gwErr
	}
	cred := &domain.ProviderCredential{
		ID:        s.resolveCredentialIDForUpsert(ctx, in.OrgID, in.Name),
		OrgID:     in.OrgID,
		Provider:  in.Provider,
		Name:      in.Name,
		BaseURL:   cleanBaseURL,
		Headers:   in.Headers,
		IsActive:  true,
		ExpiresAt: in.ExpiresAt,
	}
	if err := s.vault.EncryptCredential(cred, in.APIKey); err != nil {
		return nil, err
	}
	if err := s.store.CreateProviderCredential(ctx, cred); err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, cred.OrgID, "credential.created", "provider_credential", cred.ID, map[string]any{
			fieldProvider: cred.Provider,
			"name":        cred.Name,
			"key_version": cred.KeyVersion,
		}, nil, cred)
	}
	if s.invalidator != nil {
		s.invalidator.InvalidateRoutingCaches(ctx, storage.InvalidationEvent{EntityType: "credential", EntityID: cred.ID, OrgID: cred.OrgID})
	}
	return SanitizeCredentialForResponse(cred), nil
}

func (s *CredentialService) resolveCredentialIDForUpsert(ctx context.Context, orgID, name string) string {
	trimmedName := strings.TrimSpace(name)
	if s.store != nil && trimmedName != "" {
		if creds, err := s.store.ListProviderCredentials(ctx, orgID); err == nil {
			for _, existing := range creds {
				if existing != nil && existing.Name == trimmedName && strings.TrimSpace(existing.ID) != "" {
					return existing.ID
				}
			}
		}
	}
	return uuid.NewString()
}

// ListCredentials lists and redacts provider credentials for an organization.
func (s *CredentialService) ListCredentials(ctx context.Context, orgID string) ([]*domain.ProviderCredential, error) {
	creds, err := s.store.ListProviderCredentials(ctx, orgID)
	if err != nil {
		return nil, err
	}
	safeCreds := make([]*domain.ProviderCredential, len(creds))
	for i, c := range creds {
		safeCreds[i] = SanitizeCredentialForResponse(c)
	}
	return safeCreds, nil
}

// GetCredential fetches a provider credential by ID.
func (s *CredentialService) GetCredential(ctx context.Context, credID string) (*domain.ProviderCredential, error) {
	return s.store.GetProviderCredential(ctx, credID)
}

// RotateCredentialInput defines parameters for rotating an existing provider credential.
type RotateCredentialInput struct {
	NewAPIKey string
	BaseURL   string
	ExpiresAt *time.Time
}

// RotateCredential re-encrypts an existing credential with a new API key and optional base URL/expiry.
func (s *CredentialService) RotateCredential(ctx context.Context, op *domain.OperatorContext, cred *domain.ProviderCredential, in RotateCredentialInput) (*domain.ProviderCredential, error) {
	var cleanBaseURL string
	if strings.TrimSpace(in.BaseURL) != "" {
		var err error
		cleanBaseURL, err = s.validateAndAuthorizeBaseURL(op, in.BaseURL)
		if err != nil {
			return nil, err
		}
	}
	beforeCred := *cred
	if err := s.vault.RotateCredential(cred, in.NewAPIKey); err != nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: err.Error()}
	}
	if in.ExpiresAt != nil {
		cred.ExpiresAt = in.ExpiresAt
	}
	if cleanBaseURL != "" {
		cred.BaseURL = cleanBaseURL
	}
	if err := s.store.UpdateProviderCredential(ctx, cred); err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, cred.OrgID, "credential.rotated", "provider_credential", cred.ID, map[string]any{
			fieldProvider: cred.Provider,
			"key_version": cred.KeyVersion,
		}, &beforeCred, cred)
	}
	if s.invalidator != nil {
		s.invalidator.InvalidateRoutingCaches(ctx, storage.InvalidationEvent{EntityType: "credential", EntityID: cred.ID, OrgID: cred.OrgID})
	}
	return SanitizeCredentialForResponse(cred), nil
}

// ValidateCredential probes an already-stored provider credential against its upstream adapter.
func (s *CredentialService) ValidateCredential(ctx context.Context, op *domain.OperatorContext, cred *domain.ProviderCredential) (map[string]any, error) {
	if cred.ExpiresAt != nil && time.Now().UTC().After(*cred.ExpiresAt) {
		return map[string]any{
			"id":          cred.ID,
			fieldProvider: cred.Provider,
			"valid":       false,
			"reason":      "credential_expired",
		}, nil
	}
	adp, err := s.adapters.Get(cred.Provider)
	if err != nil {
		return nil, err
	}
	rawKey, err := s.vault.DecryptCredential(cred)
	if err != nil {
		return nil, err
	}
	cleanBaseURL, err := s.validateAndAuthorizeBaseURL(op, cred.BaseURL)
	if err != nil {
		return nil, err
	}
	credCopy := *cred
	credCopy.BaseURL = cleanBaseURL
	credCopy.DecryptedAPIKey = rawKey

	start := time.Now()
	beforeCred := *cred
	models, discErr := adp.ListModels(ctx, &credCopy)
	latencyMs := time.Since(start).Milliseconds()
	now := time.Now().UTC()
	cred.LastValidatedAt = &now
	_ = s.store.UpdateProviderCredential(ctx, cred)

	valid, validationStatus, errMsg := classifyCredentialProbeResult(discErr)
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, cred.OrgID, "credential.validated", "provider_credential", cred.ID, map[string]any{
			fieldProvider:       cred.Provider,
			"valid":             valid,
			"validation_status": validationStatus,
			"discovered_models": len(models),
			"latency_ms":        latencyMs,
		}, &beforeCred, cred)
	}
	return map[string]any{
		"id":                cred.ID,
		fieldProvider:       cred.Provider,
		"valid":             valid,
		"validation_status": validationStatus,
		"discovered_models": len(models),
		"latency_ms":        latencyMs,
		"last_validated_at": now,
		"error":             errMsg,
	}, nil
}

// PreflightCredentialInput defines parameters for preflight testing a credential before storage.
type PreflightCredentialInput struct {
	Provider domain.ProviderType
	APIKey   string
	BaseURL  string
	Headers  map[string]string
}

// PreflightValidateCredential probes an unsaved credential against its upstream adapter.
func (s *CredentialService) PreflightValidateCredential(ctx context.Context, op *domain.OperatorContext, in PreflightCredentialInput) (map[string]any, error) {
	cleanBaseURL, err := s.validateAndAuthorizeBaseURL(op, in.BaseURL)
	if err != nil {
		return nil, err
	}
	if gwErr := ValidateCredentialHeaders(in.Headers); gwErr != nil {
		return nil, gwErr
	}
	if in.Provider == "" {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: "provider is required"}
	}
	prov := config.NormalizeProvider(string(in.Provider))
	if in.APIKey == "" && prov != domain.ProviderOllama {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: "api_key is required"}
	}
	adp, err := s.adapters.Get(prov)
	if err != nil {
		return nil, err
	}
	credCopy := domain.ProviderCredential{
		Provider:        prov,
		DecryptedAPIKey: in.APIKey,
		BaseURL:         cleanBaseURL,
		Headers:         in.Headers,
	}
	start := time.Now()
	models, discErr := adp.ListModels(ctx, &credCopy)
	latencyMs := time.Since(start).Milliseconds()

	valid, validationStatus, errMsg := classifyCredentialProbeResult(discErr)
	return map[string]any{
		fieldProvider:       prov,
		"valid":             valid,
		"validation_status": validationStatus,
		"discovered_models": len(models),
		"latency_ms":        latencyMs,
		"error":             errMsg,
	}, nil
}

func (s *CredentialService) validateAndAuthorizeBaseURL(op *domain.OperatorContext, raw string) (string, error) {
	cleanBaseURL, err := ValidateCredentialBaseURL(raw, s.netPolicy)
	if err != nil {
		return "", &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_base_url",
			Message:    err.Error(),
		}
	}
	if gwErr := AuthorizeCustomBaseURL(s.cfg, op, cleanBaseURL); gwErr != nil {
		return "", gwErr
	}
	return cleanBaseURL, nil
}

func classifyCredentialProbeResult(discErr error) (valid bool, status, errMsg string) {
	if discErr == nil {
		return true, "success", ""
	}
	if gwErr, ok := errors.AsType[*domain.GatewayError](discErr); ok && gwErr.Code == "list_models_unsupported" {
		return true, "unsupported_by_provider", ""
	}
	return false, "failed", logger.ScrubSecrets(discErr.Error())
}
