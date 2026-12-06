package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	catalog "github.com/goroute-ai/ai-gateway-go/internal/modelcatalog"
	"github.com/goroute-ai/ai-gateway-go/internal/modelmgmt"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// Service orchestrates idempotent startup seeding of organizations, keys,
// catalogue models, provider credentials, model groups, and deployments.
type Service struct {
	cfg   *config.Config
	store Store
	vault CredentialEncrypter
	deps  Dependencies
}

// NewService constructs a bootstrap Service.
func NewService(cfg *config.Config, store Store, vault CredentialEncrypter, deps Dependencies) *Service {
	return &Service{
		cfg:   cfg,
		store: store,
		vault: vault,
		deps:  deps,
	}
}

// Run executes all idempotent bootstrap stages in order:
//  1. Seed global catalogue
//  2. Resolve configured and env-discovered model_list entries
//  3. Ensure default organization exists
//  4. Ensure default virtual key exists (if configured)
//  5. Seed model_list global models, subscriptions, credentials, model groups, and deployments
func (s *Service) Run(ctx context.Context) error {
	if s == nil || s.cfg == nil || s.store == nil || s.vault == nil {
		return nil
	}
	if err := s.seedCatalogue(ctx); err != nil {
		return err
	}

	entries := s.collectModelEntries()
	orgID := s.defaultOrgID()
	if err := s.ensureDefaultOrg(ctx, orgID); err != nil {
		return err
	}

	defaultVKey := config.ResolveEnvValue(s.cfg.Auth.DefaultVirtualKey)
	if len(entries) == 0 && defaultVKey == "" {
		return nil
	}
	if err := s.ensureDefaultVirtualKey(ctx, orgID, defaultVKey); err != nil {
		return err
	}
	return s.seedModelListEntries(ctx, orgID, entries)
}

func (s *Service) seedCatalogue(ctx context.Context) error {
	if s.deps.CatalogueSeeder == nil {
		return nil
	}
	if err := s.deps.CatalogueSeeder.SeedGlobalCatalogue(ctx, storage.DefaultGlobalCatalogueModels()); err != nil {
		return fmt.Errorf("bootstrap: seed global model catalogue: %w", err)
	}
	return nil
}

func (s *Service) defaultOrgID() string {
	orgID := strings.TrimSpace(s.cfg.Auth.DefaultOrgID)
	if orgID == "" {
		return "org_default"
	}
	return orgID
}

func (s *Service) collectModelEntries() []config.ModelListEntry {
	entries := make([]config.ModelListEntry, 0, len(s.cfg.ModelList))
	for _, e := range s.cfg.ModelList {
		if resolved, ok := resolveConfiguredModelEntry(e); ok {
			entries = append(entries, resolved)
		}
	}
	return append(entries, DiscoverEnvModelEntries(entries)...)
}

func resolveConfiguredModelEntry(e config.ModelListEntry) (config.ModelListEntry, bool) {
	if strings.TrimSpace(e.ModelName) == "" || strings.TrimSpace(e.ModelParams.Model) == "" {
		return config.ModelListEntry{}, false
	}
	prov, _, _ := config.ParseProviderModel(e.ModelParams.Model)
	resolvedKey := config.ResolveEnvValue(e.ModelParams.APIKey)
	if resolvedKey == "" {
		resolvedKey = ResolveProviderEnvKey(prov)
	}
	if resolvedKey == "" && prov != domain.ProviderOllama {
		return config.ModelListEntry{}, false
	}
	eCopy := e
	eCopy.ModelParams.APIKey = resolvedKey
	if prov == domain.ProviderOllama && strings.TrimSpace(eCopy.ModelParams.APIBase) == "" {
		if envBase := ResolveOllamaEnvBaseURL(); envBase != "" {
			eCopy.ModelParams.APIBase = envBase
		}
	}
	return eCopy, true
}

func (s *Service) ensureDefaultOrg(ctx context.Context, orgID string) error {
	if _, err := s.store.GetOrganization(ctx, orgID); err == nil {
		return nil
	}
	if createErr := s.store.CreateOrganization(ctx, &domain.Organization{
		ID:              orgID,
		Name:            "Default Organization",
		Slug:            "default",
		MaxBudgetMicros: 0,
		IsActive:        true,
	}); createErr != nil {
		return fmt.Errorf("bootstrap: create default organization %q: %w", orgID, createErr)
	}
	return nil
}

func (s *Service) ensureDefaultVirtualKey(ctx context.Context, orgID, defaultVKey string) error {
	if defaultVKey == "" {
		return nil
	}
	if len(defaultVKey) < 32 {
		logger.WarnContext(
			ctx,
			"Configured auth.default_virtual_key is shorter than 32 characters; use a high-entropy random key in production",
			slog.Int("length", len(defaultVKey)),
		)
	}
	keyHash := auth.HashKey(defaultVKey)
	if _, err := s.store.GetVirtualKeyByHash(ctx, keyHash); err == nil {
		return nil
	}
	prefix := defaultVKey
	if len(prefix) > 14 {
		prefix = prefix[:14]
	}
	createErr := s.store.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:                "vk_default",
		OrgID:             orgID,
		Name:              "default-virtual-key",
		KeyPrefix:         prefix,
		KeyHash:           keyHash,
		Role:              domain.RoleDeveloper,
		KeyType:           domain.KeyTypeLLMAPI,
		AllowedEndpoints:  []string{"/v1/chat/completions", "/v1/embeddings", "/v1/models", "/mcp", "/mcp/*", "/a2a/*"},
		AllowedMCPServers: []string{"*"},
		AllowedA2AAgents:  []string{"*"},
		AllowedClientApps: []string{"*"},
		IsActive:          true,
	})
	if createErr == nil {
		return nil
	}
	if errors.Is(createErr, storage.ErrConflict) {
		logger.WarnContext(ctx, "default virtual key was created concurrently by another replica", "org_id", orgID)
		return nil
	}
	return fmt.Errorf("bootstrap: create default virtual key: %w", createErr)
}

func (s *Service) seedModelListEntries(ctx context.Context, orgID string, entries []config.ModelListEntry) error {
	credCache := make(map[string]*domain.ProviderCredential)
	for idx, entry := range entries {
		if err := s.seedSingleModelEntry(ctx, orgID, entry, idx, credCache); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) seedSingleModelEntry(
	ctx context.Context,
	orgID string,
	entry config.ModelListEntry,
	idx int,
	credCache map[string]*domain.ProviderCredential,
) error {
	alias := strings.TrimSpace(entry.ModelName)
	prov, bareModel, globalModelID := config.ParseProviderModel(entry.ModelParams.Model)
	if prov == "" || bareModel == "" {
		return nil
	}

	if err := s.ensureGlobalModel(ctx, prov, bareModel, globalModelID); err != nil {
		return err
	}
	if err := s.store.SetOrgProviderSubscription(ctx, &domain.OrgProviderSubscription{
		OrgID:     orgID,
		Provider:  prov,
		IsEnabled: true,
	}); err != nil {
		return fmt.Errorf("bootstrap: enable %s provider subscription: %w", prov, err)
	}

	cred, err := s.ensureProviderCredential(ctx, orgID, prov, entry, idx, credCache)
	if err != nil {
		return err
	}
	mg, err := s.ensureModelGroup(ctx, orgID, alias, entry)
	if err != nil {
		return err
	}
	return s.ensureDeployment(ctx, mg.ID, globalModelID, cred.ID, alias, bareModel, idx, entry)
}

func (s *Service) ensureGlobalModel(ctx context.Context, prov domain.ProviderType, bareModel, globalModelID string) error {
	existing, err := s.store.GetGlobalModel(ctx, globalModelID)
	if err == nil && existing != nil && existing.ID == globalModelID {
		return nil
	}
	var enriched *domain.GlobalModel
	if catModel, ok := catalog.LookupByProviderAndModel(prov, bareModel); ok {
		catCopy := *catModel
		catCopy.LifecycleStatus = domain.ModelStatusActive
		enriched = &catCopy
	} else {
		enriched = modelmgmt.EnrichDiscoveredModel(domain.DiscoveredModel{
			Provider:    prov,
			ModelName:   bareModel,
			DisplayName: bareModel,
		}, true)
	}
	if err := s.store.UpsertGlobalModel(ctx, enriched); err != nil {
		return fmt.Errorf("bootstrap: upsert global model %q: %w", globalModelID, err)
	}
	return nil
}

func (s *Service) ensureProviderCredential(
	ctx context.Context,
	orgID string,
	prov domain.ProviderType,
	entry config.ModelListEntry,
	idx int,
	credCache map[string]*domain.ProviderCredential,
) (*domain.ProviderCredential, error) {
	apiBase := config.ResolveEnvValue(entry.ModelParams.APIBase)
	apiKey := entry.ModelParams.APIKey
	credCacheKey := fmt.Sprintf("%s|%s|%s", prov, apiBase, apiKey)
	if cached, ok := credCache[credCacheKey]; ok {
		return cached, nil
	}

	credName := fmt.Sprintf("%s-bootstrap-%d", prov, idx+1)
	cred := &domain.ProviderCredential{
		ID:       s.resolveProviderCredentialIDForUpsert(ctx, orgID, credName),
		OrgID:    orgID,
		Provider: prov,
		Name:     credName,
		BaseURL:  apiBase,
		Headers:  entry.ModelParams.Headers,
		IsActive: true,
	}
	if err := s.encryptCredentialForProvider(cred, prov, apiKey, credName); err != nil {
		return nil, err
	}
	if err := s.store.CreateProviderCredential(ctx, cred); err != nil {
		return nil, err
	}
	credCache[credCacheKey] = cred
	return cred, nil
}

func (s *Service) encryptCredentialForProvider(cred *domain.ProviderCredential, prov domain.ProviderType, apiKey, credName string) error {
	if apiKey != "" {
		return s.vault.EncryptCredential(cred, apiKey)
	}
	if prov == domain.ProviderOllama {
		return s.vault.EncryptCredential(cred, "")
	}
	if err := s.vault.EncryptCredential(cred, "none"); err != nil {
		return fmt.Errorf("bootstrap: encrypt placeholder credential %q: %w", credName, err)
	}
	return nil
}

func (s *Service) resolveProviderCredentialIDForUpsert(ctx context.Context, orgID, name string) string {
	trimmedName := strings.TrimSpace(name)
	if trimmedName != "" {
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

func (s *Service) ensureModelGroup(ctx context.Context, orgID, alias string, entry config.ModelListEntry) (*domain.ModelGroup, error) {
	strategy := domain.RoutingStrategy(strings.TrimSpace(entry.RoutingStrategy))
	if strategy == "" {
		strategy = domain.StrategyWeightedShuffle
	}
	mg, err := s.store.GetModelGroupByAlias(ctx, orgID, alias)
	if err != nil || mg == nil {
		mg = &domain.ModelGroup{
			OrgID:                  orgID,
			Alias:                  alias,
			RoutingStrategy:        strategy,
			FallbackGroupIDs:       entry.Fallbacks,
			ContextWindowFallbacks: entry.ContextWindowFallbacks,
			ContentPolicyFallbacks: entry.ContentPolicyFallbacks,
			FallbackTargets:        entry.FallbackTargets,
			SaturationFallbacks:    entry.SaturationFallbacks,
			DropUnsupportedParams:  entry.DropUnsupportedParams,
			DisableCooldowns:       entry.DisableCooldowns,
			MaxRetries:             s.cfg.Router.DefaultMaxRetries,
			CooldownSeconds:        int(s.cfg.Router.DefaultCooldown.Seconds()),
			FailureThreshold:       s.cfg.Router.FailureThreshold,
			IsActive:               true,
		}
		if createErr := s.store.CreateModelGroup(ctx, mg); createErr != nil {
			return nil, createErr
		}
		return mg, nil
	}
	if applyModelGroupOverrides(mg, entry) {
		if updErr := s.store.CreateModelGroup(ctx, mg); updErr != nil {
			return nil, fmt.Errorf("bootstrap: update model group %q: %w", alias, updErr)
		}
	}
	return mg, nil
}

func applyModelGroupOverrides(mg *domain.ModelGroup, entry config.ModelListEntry) bool {
	var changed bool
	if len(entry.Fallbacks) > 0 {
		mg.FallbackGroupIDs = entry.Fallbacks
		changed = true
	}
	if len(entry.ContextWindowFallbacks) > 0 {
		mg.ContextWindowFallbacks = entry.ContextWindowFallbacks
		changed = true
	}
	if len(entry.ContentPolicyFallbacks) > 0 {
		mg.ContentPolicyFallbacks = entry.ContentPolicyFallbacks
		changed = true
	}
	if len(entry.FallbackTargets) > 0 {
		mg.FallbackTargets = entry.FallbackTargets
		changed = true
	}
	if len(entry.SaturationFallbacks) > 0 {
		mg.SaturationFallbacks = entry.SaturationFallbacks
		changed = true
	}
	if entry.DropUnsupportedParams {
		mg.DropUnsupportedParams = true
		changed = true
	}
	if entry.DisableCooldowns {
		mg.DisableCooldowns = true
		changed = true
	}
	return changed
}

func (s *Service) ensureDeployment(
	ctx context.Context,
	mgID, globalModelID, credID, alias, bareModel string,
	idx int,
	entry config.ModelListEntry,
) error {
	depName := fmt.Sprintf("%s-%s-%d", alias, bareModel, idx+1)
	existingDeps, err := s.store.ListDeploymentsByGroup(ctx, mgID)
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return fmt.Errorf("bootstrap: list deployments for model group %q: %w", mgID, err)
	}
	for _, ed := range existingDeps {
		if ed != nil && ed.DeploymentName == depName {
			return nil
		}
	}

	weight := entry.ModelParams.Weight
	if weight <= 0 {
		weight = 100
	}
	dep := &domain.Deployment{
		ModelGroupID:        mgID,
		GlobalModelID:       globalModelID,
		CredentialID:        credID,
		DeploymentName:      depName,
		Region:              entry.ModelParams.Region,
		Weight:              weight,
		RPMCapacity:         entry.ModelParams.RPM,
		TPMCapacity:         entry.ModelParams.TPM,
		ITPMCapacity:        entry.ModelParams.ITPM,
		OTPMCapacity:        entry.ModelParams.OTPM,
		MaxParallelRequests: entry.ModelParams.MaxParallelRequests,
		Priority:            entry.ModelParams.Priority,
		Tags:                entry.ModelParams.Tags,
		MaxBudgetMicros:     entry.ModelParams.MaxBudgetMicros,
		BudgetResetPeriod:   entry.ModelParams.BudgetResetPeriod,
		Status:              domain.DeploymentStatusActive,
	}
	return s.store.CreateDeployment(ctx, dep)
}

// ResolveProviderEnvKey looks up standard upstream API key environment variables for prov.
func ResolveProviderEnvKey(prov domain.ProviderType) string {
	switch prov {
	case domain.ProviderOpenAI:
		return strings.TrimSpace(os.Getenv("OPENAI_API_KEY"))
	case domain.ProviderAnthropic:
		return strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY"))
	case domain.ProviderGroq:
		return strings.TrimSpace(os.Getenv("GROQ_API_KEY"))
	case domain.ProviderOpenRouter:
		return strings.TrimSpace(os.Getenv("OPENROUTER_API_KEY"))
	case domain.ProviderOllama:
		return strings.TrimSpace(os.Getenv("OLLAMA_API_KEY"))
	case domain.ProviderGemini:
		if k := strings.TrimSpace(os.Getenv("GEMINI_API_KEY")); k != "" {
			return k
		}
		return strings.TrimSpace(os.Getenv("GOOGLE_API_KEY"))
	default:
		return ""
	}
}

// ResolveOllamaEnvBaseURL resolves OLLAMA_BASE_URL or OLLAMA_HOST with scheme normalization.
func ResolveOllamaEnvBaseURL() string {
	raw := strings.TrimSpace(os.Getenv("OLLAMA_BASE_URL"))
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("OLLAMA_HOST"))
	}
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	return strings.TrimRight(raw, "/")
}

type envModelSpec struct {
	provider domain.ProviderType
	model    string
	aliases  []string
}

// DiscoverEnvModelEntries derives default model_list entries from standard
// provider API key environment variables without overriding explicit aliases.
func DiscoverEnvModelEntries(existing []config.ModelListEntry) []config.ModelListEntry {
	hasAlias := func(alias string) bool {
		for _, e := range existing {
			if strings.EqualFold(strings.TrimSpace(e.ModelName), alias) {
				return true
			}
		}
		return false
	}

	specs := []envModelSpec{
		{provider: domain.ProviderGroq, model: "groq/llama-3.1-8b-instant", aliases: []string{"llama-3.1-8b-instant", "fast"}},
		{provider: domain.ProviderAnthropic, model: "anthropic/claude-haiku-4-5-20251001", aliases: []string{"claude-haiku-4-5-20251001", "reasoning"}},
		{provider: domain.ProviderOpenAI, model: "openai/gpt-4o-mini", aliases: []string{"gpt-4o-mini", "fast"}},
		{provider: domain.ProviderOpenRouter, model: "openrouter/openai/gpt-4o-mini", aliases: []string{"openai/gpt-4o-mini"}},
		{provider: domain.ProviderGemini, model: "gemini/gemini-2.5-flash", aliases: []string{"gemini-2.5-flash"}},
	}

	var out []config.ModelListEntry
	for _, spec := range specs {
		key := ResolveProviderEnvKey(spec.provider)
		if key == "" {
			continue
		}
		for _, alias := range spec.aliases {
			if !hasAlias(alias) {
				out = append(out, config.ModelListEntry{
					ModelName:   alias,
					ModelParams: config.ModelParams{Model: spec.model, APIKey: key},
				})
			}
		}
	}

	ollamaBase := ResolveOllamaEnvBaseURL()
	ollamaKey := ResolveProviderEnvKey(domain.ProviderOllama)
	if ollamaBase != "" || ollamaKey != "" {
		defaultModel := strings.TrimSpace(os.Getenv("OLLAMA_DEFAULT_MODEL"))
		if defaultModel == "" {
			defaultModel = "qwen2.5:0.5b"
		}
		if !hasAlias(defaultModel) {
			out = append(out, config.ModelListEntry{
				ModelName:   defaultModel,
				ModelParams: config.ModelParams{Model: "ollama/" + defaultModel, APIKey: ollamaKey, APIBase: ollamaBase},
			})
		}
	}
	return out
}
