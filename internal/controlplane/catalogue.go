package controlplane

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	catalog "github.com/goroute-ai/ai-gateway-go/internal/modelcatalog"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// CatalogueModelRequest defines the create/update payload for global catalogue models.
type CatalogueModelRequest struct {
	ID                           string                      `json:"id,omitempty"`
	Provider                     domain.ProviderType         `json:"provider"`
	ModelName                    string                      `json:"model_name"`
	DisplayName                  string                      `json:"display_name,omitempty"`
	MaxInputTokens               int                         `json:"max_input_tokens,omitempty"`
	MaxOutputTokens              int                         `json:"max_output_tokens,omitempty"`
	InputCostMicrosPer1M         int64                       `json:"input_cost_micros_per_1m"`
	OutputCostMicrosPer1M        int64                       `json:"output_cost_micros_per_1m"`
	CachedInputCostMicrosPer1M   int64                       `json:"cached_input_cost_micros_per_1m,omitempty"`
	ReasoningCostMicrosPer1M     int64                       `json:"reasoning_cost_micros_per_1m,omitempty"`
	ImageCostMicrosBase          int64                       `json:"image_cost_micros_base,omitempty"`
	ImageCostMicrosHD            int64                       `json:"image_cost_micros_hd,omitempty"`
	AudioSTTCostMicrosPerSecond  int64                       `json:"audio_stt_cost_micros_per_second,omitempty"`
	AudioTTSCostMicrosPer1KChars int64                       `json:"audio_tts_cost_micros_per_1k_chars,omitempty"`
	PricingStatus                domain.PricingStatus        `json:"pricing_status,omitempty"`
	PricingProvenanceSource      string                      `json:"pricing_provenance_source,omitempty"`
	PricingEffectiveDate         string                      `json:"pricing_effective_date,omitempty"`
	LifecycleStatus              domain.ModelLifecycleStatus `json:"lifecycle_status,omitempty"`
	SupportedOperations          []domain.OperationType      `json:"supported_operations,omitempty"`
	SupportsStreaming            *bool                       `json:"supports_streaming,omitempty"`
	SupportsTools                *bool                       `json:"supports_tools,omitempty"`
	SupportsVision               *bool                       `json:"supports_vision,omitempty"`
	SupportsReasoning            *bool                       `json:"supports_reasoning,omitempty"`
	SupportsEmbeddings           *bool                       `json:"supports_embeddings,omitempty"`
}

// UpdatePricingInput defines parameters for versioned global model pricing updates.
type UpdatePricingInput struct {
	GlobalModelID              string               `json:"global_model_id"`
	InputCostMicrosPer1M       int64                `json:"input_cost_micros_per_1m"`
	OutputCostMicrosPer1M      int64                `json:"output_cost_micros_per_1m"`
	CachedInputCostMicrosPer1M int64                `json:"cached_input_cost_micros_per_1m"`
	ReasoningCostMicrosPer1M   int64                `json:"reasoning_cost_micros_per_1m"`
	PricingStatus              domain.PricingStatus `json:"pricing_status,omitempty"`
	PricingProvenanceSource    string               `json:"pricing_provenance_source,omitempty"`
	PricingEffectiveDate       string               `json:"pricing_effective_date,omitempty"`
	ChangedBy                  string               `json:"changed_by,omitempty"`
}

// CatalogueServiceDeps configures dependencies for CatalogueService.
type CatalogueServiceDeps struct {
	Store       CatalogueStore
	CatRepo     storage.CatalogueModelRepository
	Audit       AuditRecorder
	Invalidator CacheInvalidator
	NowUTC      func() time.Time
}

// CatalogueService orchestrates Layer 1 global catalogue models, imports, and versioned pricing.
type CatalogueService struct {
	store       CatalogueStore
	catRepo     storage.CatalogueModelRepository
	audit       AuditRecorder
	invalidator CacheInvalidator
	nowUTC      func() time.Time
}

// NewCatalogueService constructs a CatalogueService backed by a narrow CatalogueStore.
func NewCatalogueService(deps CatalogueServiceDeps) *CatalogueService {
	nowFn := deps.NowUTC
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &CatalogueService{
		store:       deps.Store,
		catRepo:     deps.CatRepo,
		audit:       deps.Audit,
		invalidator: deps.Invalidator,
		nowUTC:      nowFn,
	}
}

// Store returns the underlying CatalogueStore for dynamic test-double identity checks.
func (s *CatalogueService) Store() CatalogueStore { return s.store }

// ListModels returns all global catalogue models.
func (s *CatalogueService) ListModels(ctx context.Context) ([]*domain.GlobalModel, error) {
	return s.store.ListGlobalModels(ctx)
}

// ImportResult summarizes a built-in catalogue import run.
type ImportResult struct {
	Imported          int
	PreservedVerified int
	Provider          string
	Total             int
}

// ImportCatalogue refreshes the built-in provider registry into persistence while preserving verified overrides.
func (s *CatalogueService) ImportCatalogue(ctx context.Context, targetProv domain.ProviderType) ImportResult {
	var models []*domain.GlobalModel
	if targetProv != "" {
		models = catalog.Search(targetProv, "")
	} else {
		models = catalog.All()
	}

	existingList, _ := s.store.ListGlobalModels(ctx)
	existingMap := make(map[string]*domain.GlobalModel, len(existingList))
	for _, em := range existingList {
		if em != nil {
			existingMap[em.ID] = em
		}
	}

	imported := 0
	preservedVerified := 0
	for _, m := range models {
		merged, preserved := catalog.MergeForUpsert(existingMap[m.ID], m)
		if preserved {
			preservedVerified++
		}
		if err := s.store.UpsertGlobalModel(ctx, merged); err == nil {
			imported++
			existingMap[merged.ID] = merged
		}
	}

	if s.invalidator != nil {
		s.invalidator.InvalidateRoutingCaches(ctx, storage.InvalidationEvent{EntityType: fieldGlobalModel, EntityID: "import"})
	}
	if s.audit != nil {
		s.audit.Audit(ctx, "", "catalogue.import.completed", "catalogue", "global", map[string]any{
			"imported":           imported,
			"preserved_verified": preservedVerified,
			fieldProvider:        string(targetProv),
		})
	}
	return ImportResult{
		Imported:          imported,
		PreservedVerified: preservedVerified,
		Provider:          string(targetProv),
		Total:             catalog.Count(),
	}
}

// ValidateCatalogueModelPricing validates micro-dollar pricing rates and provenance requirements.
func ValidateCatalogueModelPricing(status domain.PricingStatus, provenance string, rates ...int64) *domain.GatewayError {
	for _, r := range rates {
		if r < 0 {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_pricing_rate",
				Message:    "Pricing cost micro-dollar fields must be non-negative",
			}
		}
	}
	if (status == domain.PricingStatusVerified || status == domain.PricingStatusCustom) && strings.TrimSpace(provenance) == "" {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_pricing_provenance",
			Message:    "pricing_provenance_source is required when pricing_status is verified or custom",
		}
	}
	return nil
}

// CreateModel validates and creates a custom global catalogue model.
func (s *CatalogueService) CreateModel(ctx context.Context, req CatalogueModelRequest, changedBy string) (*domain.GlobalModel, error) {
	req.Provider = domain.ProviderType(strings.ToLower(strings.TrimSpace(string(req.Provider))))
	req.ModelName = strings.TrimSpace(req.ModelName)
	req.ID = strings.TrimSpace(req.ID)
	if req.Provider == "" || req.ModelName == "" {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_required_fields",
			Message:    "provider and model_name are required",
		}
	}
	if req.ID == "" {
		req.ID = string(req.Provider) + "/" + req.ModelName
	}
	if req.PricingStatus == "" {
		if strings.TrimSpace(req.PricingProvenanceSource) != "" {
			req.PricingStatus = domain.PricingStatusCustom
		} else {
			req.PricingStatus = domain.PricingStatusUnknown
		}
	}
	if gwErr := ValidateCatalogueModelPricing(
		req.PricingStatus, req.PricingProvenanceSource,
		req.InputCostMicrosPer1M, req.OutputCostMicrosPer1M,
		req.CachedInputCostMicrosPer1M, req.ReasoningCostMicrosPer1M,
		req.ImageCostMicrosBase, req.ImageCostMicrosHD,
		req.AudioSTTCostMicrosPerSecond, req.AudioTTSCostMicrosPer1KChars,
	); gwErr != nil {
		return nil, gwErr
	}
	if existing, _ := s.store.GetGlobalModel(ctx, req.ID); existing != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusConflict,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "model_already_exists",
			Message:    fmt.Sprintf("Global model %q already exists; use PUT /admin/v1/catalogue/models/{id} to update it", req.ID),
		}
	}

	gm := buildNewGlobalModel(req, s.nowUTC())
	if changedBy == "" {
		changedBy = "admin"
	}
	conflictMsg := fmt.Sprintf("Global model (%s, %s) already exists; use PUT /admin/v1/catalogue/models/{id} to update it", gm.Provider, gm.ModelName)
	if s.catRepo != nil {
		saved, err := s.catRepo.CreateCatalogueModel(ctx, gm, changedBy)
		if err != nil {
			return nil, conflictGatewayError(err, "model_already_exists", conflictMsg)
		}
		gm = saved
	} else if err := s.store.UpsertGlobalModel(ctx, gm); err != nil {
		return nil, conflictGatewayError(err, "model_already_exists", conflictMsg)
	}
	if s.invalidator != nil {
		s.invalidator.InvalidateRoutingCaches(ctx, storage.InvalidationEvent{EntityType: fieldGlobalModel, EntityID: gm.ID})
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, "", "catalogue.model.created", fieldGlobalModel, gm.ID, map[string]any{
			fieldProvider:    gm.Provider,
			"model_name":     gm.ModelName,
			"pricing_status": gm.PricingStatus,
		}, nil, gm)
	}
	return gm, nil
}

func buildNewGlobalModel(req CatalogueModelRequest, now time.Time) *domain.GlobalModel {
	ops := req.SupportedOperations
	if len(ops) == 0 {
		ops = []domain.OperationType{domain.OperationChat}
	}
	lifecycle := req.LifecycleStatus
	if lifecycle == "" {
		lifecycle = domain.ModelStatusActive
	}
	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		displayName = req.ModelName
	}
	maxIn := req.MaxInputTokens
	if maxIn <= 0 {
		maxIn = 128000
	}
	maxOut := req.MaxOutputTokens
	if maxOut <= 0 {
		maxOut = 16384
	}
	effDate := strings.TrimSpace(req.PricingEffectiveDate)
	if effDate == "" && (req.PricingStatus == domain.PricingStatusVerified || req.PricingStatus == domain.PricingStatusCustom) {
		effDate = now.Format("2006-01-02")
	}
	return &domain.GlobalModel{
		ID:                           req.ID,
		Provider:                     req.Provider,
		ModelName:                    req.ModelName,
		DisplayName:                  displayName,
		MaxInputTokens:               maxIn,
		MaxOutputTokens:              maxOut,
		InputCostMicrosPer1M:         req.InputCostMicrosPer1M,
		OutputCostMicrosPer1M:        req.OutputCostMicrosPer1M,
		CachedInputCostMicrosPer1M:   req.CachedInputCostMicrosPer1M,
		ReasoningCostMicrosPer1M:     req.ReasoningCostMicrosPer1M,
		ImageCostMicrosBase:          req.ImageCostMicrosBase,
		ImageCostMicrosHD:            req.ImageCostMicrosHD,
		AudioSTTCostMicrosPerSecond:  req.AudioSTTCostMicrosPerSecond,
		AudioTTSCostMicrosPer1KChars: req.AudioTTSCostMicrosPer1KChars,
		PricingVersion:               1,
		PricingStatus:                req.PricingStatus,
		PricingProvenanceSource:      strings.TrimSpace(req.PricingProvenanceSource),
		PricingEffectiveDate:         effDate,
		SupportsInference:            lifecycle != domain.ModelStatusDeprecated,
		LifecycleStatus:              lifecycle,
		SupportedOperations:          ops,
		SupportsStreaming:            req.SupportsStreaming == nil || *req.SupportsStreaming,
		SupportsTools:                req.SupportsTools != nil && *req.SupportsTools,
		SupportsVision:               req.SupportsVision != nil && *req.SupportsVision,
		SupportsReasoning:            req.SupportsReasoning != nil && *req.SupportsReasoning,
		SupportsEmbeddings:           req.SupportsEmbeddings != nil && *req.SupportsEmbeddings,
		DiscoveredAt:                 now,
		UpdatedAt:                    now,
	}
}

// UpdateModel updates an existing global catalogue model and increments pricing version on rate changes.
func (s *CatalogueService) UpdateModel(ctx context.Context, modelID string, req CatalogueModelRequest, changedBy string) (*domain.GlobalModel, error) {
	if modelID == "" {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_model_id",
			Message:    "Global model ID is required",
		}
	}
	existing, err := s.store.GetGlobalModel(ctx, modelID)
	if err != nil || existing == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "model_not_found",
			Message:    fmt.Sprintf("Global model %q not found", modelID),
		}
	}
	before := *existing
	updated := applyCatalogueModelUpdate(existing, req)
	if gwErr := ValidateCatalogueModelPricing(
		updated.PricingStatus, updated.PricingProvenanceSource,
		updated.InputCostMicrosPer1M, updated.OutputCostMicrosPer1M,
		updated.CachedInputCostMicrosPer1M, updated.ReasoningCostMicrosPer1M,
		updated.ImageCostMicrosBase, updated.ImageCostMicrosHD,
		updated.AudioSTTCostMicrosPerSecond, updated.AudioTTSCostMicrosPer1KChars,
	); gwErr != nil {
		return nil, gwErr
	}
	updated.UpdatedAt = s.nowUTC()
	if changedBy == "" {
		changedBy = "admin"
	}
	saved, saveErr := s.saveUpdatedCatalogueModel(ctx, &before, &updated, changedBy)
	if saveErr != nil {
		return nil, conflictGatewayError(saveErr, "model_already_exists", fmt.Sprintf("Global model (%s, %s) already exists", updated.Provider, updated.ModelName))
	}
	updated = *saved
	if s.invalidator != nil {
		s.invalidator.InvalidateRoutingCaches(ctx, storage.InvalidationEvent{EntityType: fieldGlobalModel, EntityID: updated.ID})
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, "", "catalogue.model.updated", fieldGlobalModel, updated.ID, map[string]any{
			"pricing_status":  updated.PricingStatus,
			"pricing_version": updated.PricingVersion,
		}, &before, &updated)
	}
	return &updated, nil
}

func applyCatalogueModelUpdate(existing *domain.GlobalModel, req CatalogueModelRequest) domain.GlobalModel {
	updated := *existing
	if req.DisplayName != "" {
		updated.DisplayName = strings.TrimSpace(req.DisplayName)
	}
	if req.MaxInputTokens > 0 {
		updated.MaxInputTokens = req.MaxInputTokens
	}
	if req.MaxOutputTokens > 0 {
		updated.MaxOutputTokens = req.MaxOutputTokens
	}
	if req.PricingStatus != "" {
		updated.PricingStatus = req.PricingStatus
	}
	if req.PricingProvenanceSource != "" {
		updated.PricingProvenanceSource = strings.TrimSpace(req.PricingProvenanceSource)
	}
	if req.PricingEffectiveDate != "" {
		updated.PricingEffectiveDate = strings.TrimSpace(req.PricingEffectiveDate)
	}
	if req.LifecycleStatus != "" {
		updated.LifecycleStatus = req.LifecycleStatus
		updated.SupportsInference = req.LifecycleStatus != domain.ModelStatusDeprecated
	}
	if len(req.SupportedOperations) > 0 {
		updated.SupportedOperations = req.SupportedOperations
	}
	applyCatalogueCapabilities(&updated, req)
	updated.InputCostMicrosPer1M = req.InputCostMicrosPer1M
	updated.OutputCostMicrosPer1M = req.OutputCostMicrosPer1M
	updated.CachedInputCostMicrosPer1M = req.CachedInputCostMicrosPer1M
	updated.ReasoningCostMicrosPer1M = req.ReasoningCostMicrosPer1M
	updated.ImageCostMicrosBase = req.ImageCostMicrosBase
	updated.ImageCostMicrosHD = req.ImageCostMicrosHD
	updated.AudioSTTCostMicrosPerSecond = req.AudioSTTCostMicrosPerSecond
	updated.AudioTTSCostMicrosPer1KChars = req.AudioTTSCostMicrosPer1KChars
	return updated
}

func applyCatalogueCapabilities(updated *domain.GlobalModel, req CatalogueModelRequest) {
	if req.SupportsStreaming != nil {
		updated.SupportsStreaming = *req.SupportsStreaming
	}
	if req.SupportsTools != nil {
		updated.SupportsTools = *req.SupportsTools
	}
	if req.SupportsVision != nil {
		updated.SupportsVision = *req.SupportsVision
	}
	if req.SupportsReasoning != nil {
		updated.SupportsReasoning = *req.SupportsReasoning
	}
	if req.SupportsEmbeddings != nil {
		updated.SupportsEmbeddings = *req.SupportsEmbeddings
	}
}

func (s *CatalogueService) saveUpdatedCatalogueModel(ctx context.Context, before, updated *domain.GlobalModel, changedBy string) (*domain.GlobalModel, error) {
	if s.catRepo != nil {
		return s.catRepo.UpdateCatalogueModel(ctx, updated, changedBy)
	}
	if domain.PricingChanged(before, updated) {
		updated.PricingVersion++
	}
	if err := s.store.UpsertGlobalModel(ctx, updated); err != nil {
		return nil, err
	}
	return updated, nil
}

// DeprecateModel soft-deprecates a global catalogue model.
func (s *CatalogueService) DeprecateModel(ctx context.Context, modelID string) (*domain.GlobalModel, error) {
	if modelID == "" {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_model_id",
			Message:    "Global model ID is required",
		}
	}
	existing, err := s.store.GetGlobalModel(ctx, modelID)
	if err != nil || existing == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "model_not_found",
			Message:    fmt.Sprintf("Global model %q not found", modelID),
		}
	}
	before := *existing
	deprecated := *existing
	deprecated.LifecycleStatus = domain.ModelStatusDeprecated
	deprecated.SupportsInference = false
	deprecated.UpdatedAt = s.nowUTC()
	if err := s.store.UpsertGlobalModel(ctx, &deprecated); err != nil {
		return nil, err
	}
	if s.invalidator != nil {
		s.invalidator.InvalidateRoutingCaches(ctx, storage.InvalidationEvent{EntityType: fieldGlobalModel, EntityID: deprecated.ID})
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, "", "catalogue.model.deprecated", fieldGlobalModel, deprecated.ID, map[string]any{
			"lifecycle_status": deprecated.LifecycleStatus,
		}, &before, &deprecated)
	}
	return &deprecated, nil
}

// ListStaleModels returns active models with unknown/unrecorded pricing or effective dates older than days.
func (s *CatalogueService) ListStaleModels(ctx context.Context, days int) ([]*domain.GlobalModel, error) {
	models, err := s.store.ListGlobalModels(ctx)
	if err != nil {
		return nil, err
	}
	cutoff := s.nowUTC().Add(-time.Duration(days) * 24 * time.Hour)
	stale := make([]*domain.GlobalModel, 0)
	for _, m := range models {
		if isStaleCatalogueModel(m, cutoff) {
			stale = append(stale, m)
		}
	}
	return stale, nil
}

func isStaleCatalogueModel(m *domain.GlobalModel, cutoff time.Time) bool {
	if m == nil || m.LifecycleStatus == domain.ModelStatusDeprecated {
		return false
	}
	status := domain.ResolvePricingStatus(m)
	if status == domain.PricingStatusUnknown || status == domain.PricingStatusUnrecorded {
		return true
	}
	if eff := strings.TrimSpace(m.PricingEffectiveDate); eff != "" {
		if t, parseErr := time.Parse("2006-01-02", eff); parseErr == nil {
			return t.Before(cutoff)
		}
	}
	return !m.UpdatedAt.IsZero() && m.UpdatedAt.Before(cutoff)
}

// UpdatePricing updates a global model's versioned pricing and returns the updated model and history.
func (s *CatalogueService) UpdatePricing(ctx context.Context, op *domain.OperatorContext, req UpdatePricingInput) (*domain.GlobalModel, []*domain.ModelPricingHistory, error) {
	if req.ChangedBy == "" && op != nil {
		req.ChangedBy = op.ActorID
	}
	if req.PricingStatus == "" {
		req.PricingStatus = domain.PricingStatusVerified
	}
	if req.PricingProvenanceSource == "" {
		req.PricingProvenanceSource = "admin-audit-" + time.Now().UTC().Format("2006-01-02")
	}
	if req.PricingEffectiveDate == "" {
		req.PricingEffectiveDate = time.Now().UTC().Format(time.RFC3339)
	}
	beforeModel, _ := s.store.GetGlobalModel(ctx, req.GlobalModelID)
	gm, err := s.store.UpdateModelPricing(
		ctx, req.GlobalModelID, req.InputCostMicrosPer1M, req.OutputCostMicrosPer1M,
		req.CachedInputCostMicrosPer1M, req.ReasoningCostMicrosPer1M, req.PricingStatus,
		req.PricingProvenanceSource, req.PricingEffectiveDate, req.ChangedBy,
	)
	if err != nil {
		return nil, nil, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Message: err.Error()}
	}
	if s.invalidator != nil {
		s.invalidator.InvalidateRoutingCaches(ctx, storage.InvalidationEvent{EntityType: fieldGlobalModel, EntityID: gm.ID})
	}
	hist, _ := s.store.ListModelPricingHistory(ctx, req.GlobalModelID)
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, "", "catalogue.pricing.updated", fieldGlobalModel, gm.ID, map[string]any{
			"model_name":               gm.ModelName,
			"pricing_version":          gm.PricingVersion,
			"input_cost_micros_per_1m": gm.InputCostMicrosPer1M,
			"pricing_status":           gm.PricingStatus,
			"provenance_source":        gm.PricingProvenanceSource,
		}, beforeModel, gm)
	}
	return gm, hist, nil
}

// ListPricingHistory returns pricing history records for an optional global model ID.
func (s *CatalogueService) ListPricingHistory(ctx context.Context, modelID string) ([]*domain.ModelPricingHistory, error) {
	return s.store.ListModelPricingHistory(ctx, modelID)
}
