package router

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type nonIdempotentMockAdapter struct {
	mu                sync.Mutex
	calls             []string
	errByDep          map[string]error
	supportIdempotent bool
}

func (a *nonIdempotentMockAdapter) Provider() domain.ProviderType { return domain.ProviderOpenAI }
func (a *nonIdempotentMockAdapter) ChatCompletion(context.Context, *domain.Deployment, *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, error) {
	return nil, errors.New("unused")
}
func (a *nonIdempotentMockAdapter) StreamChatCompletion(context.Context, *domain.Deployment, *domain.CanonicalChatRequest, adapter.StreamChunkHandler) (*domain.TokenUsage, error) {
	return nil, errors.New("unused")
}
func (a *nonIdempotentMockAdapter) Embeddings(context.Context, *domain.Deployment, *domain.CanonicalEmbeddingRequest) (*domain.CanonicalEmbeddingResponse, error) {
	return nil, errors.New("unused")
}
func (a *nonIdempotentMockAdapter) ListModels(context.Context, *domain.ProviderCredential) ([]domain.DiscoveredModel, error) {
	return nil, nil
}
func (a *nonIdempotentMockAdapter) TranscribeAudio(context.Context, *domain.Deployment, *domain.CanonicalAudioTranscriptionRequest) (*domain.CanonicalAudioResponse, error) {
	return nil, errors.New("unused")
}

func (a *nonIdempotentMockAdapter) SupportsIdempotencyKey(_ domain.OperationType) bool {
	return a.supportIdempotent
}

func (a *nonIdempotentMockAdapter) recordAndCheck(depID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, depID)
	if a.errByDep != nil {
		return a.errByDep[depID]
	}
	return nil
}

func (a *nonIdempotentMockAdapter) recordedCalls() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]string, len(a.calls))
	copy(out, a.calls)
	return out
}

func (a *nonIdempotentMockAdapter) GenerateImage(_ context.Context, dep *domain.Deployment, _ *domain.CanonicalImageRequest) (*domain.CanonicalImageResponse, error) {
	if err := a.recordAndCheck(dep.ID); err != nil {
		return nil, err
	}
	return &domain.CanonicalImageResponse{
		Created:  1,
		Provider: domain.ProviderOpenAI,
		Model:    dep.GlobalModel.ModelName,
		Data:     []domain.ImageItem{{URL: "https://example.invalid/" + dep.ID}},
	}, nil
}

func (a *nonIdempotentMockAdapter) GenerateSpeech(_ context.Context, dep *domain.Deployment, _ *domain.CanonicalAudioSpeechRequest) (io.ReadCloser, string, error) {
	if err := a.recordAndCheck(dep.ID); err != nil {
		return nil, "", err
	}
	return io.NopCloser(strings.NewReader("audio-" + dep.ID)), "audio/mpeg", nil
}

type nonIdempotentFixture struct {
	rm    *ReliabilityManager
	idCtx *domain.IdentityContext
	adp   *nonIdempotentMockAdapter
}

func setupNonIdempotentFixture(t *testing.T, errByDep map[string]error, supportIdempotent bool) *nonIdempotentFixture {
	t.Helper()
	ctx := t.Context()
	repo := storage.NewMemoryRepository()
	if err := repo.CreateOrganization(ctx, &domain.Organization{ID: "org-nonidem", Name: "NonIdem Org", IsActive: true}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SetOrgProviderSubscription(ctx, &domain.OrgProviderSubscription{
		OrgID: "org-nonidem", Provider: domain.ProviderOpenAI, IsEnabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	gm := &domain.GlobalModel{
		ID:                "openai/media-model",
		Provider:          domain.ProviderOpenAI,
		ModelName:         "media-model",
		SupportsInference: true,
		Capabilities: domain.ModelCapabilities{
			ImageGen: domain.CapabilitySupported,
			AudioTTS: domain.CapabilitySupported,
		},
	}
	if err := repo.UpsertGlobalModel(ctx, gm); err != nil {
		t.Fatal(err)
	}

	fallbackGrp := &domain.ModelGroup{
		ID:              "mg-media-fallback",
		OrgID:           "org-nonidem",
		Alias:           "media-fallback",
		RoutingStrategy: domain.StrategyWeightedShuffle,
		MaxRetries:      2,
		IsActive:        true,
	}
	primaryGrp := &domain.ModelGroup{
		ID:              "mg-media-primary",
		OrgID:           "org-nonidem",
		Alias:           "media-primary",
		RoutingStrategy: domain.StrategyWeightedShuffle,
		MaxRetries:      2,
		FallbackTargets: []domain.FallbackTarget{{GroupAliasOrID: "media-fallback"}},
		IsActive:        true,
	}
	for _, g := range []*domain.ModelGroup{fallbackGrp, primaryGrp} {
		if err := repo.CreateModelGroup(ctx, g); err != nil {
			t.Fatal(err)
		}
	}

	deployments := []*domain.Deployment{
		{ID: "dep-primary-a", ModelGroupID: primaryGrp.ID, GlobalModelID: gm.ID, DeploymentName: "dep-primary-a", Priority: 0, Weight: 100, Status: domain.DeploymentStatusActive, GlobalModel: gm},
		{ID: "dep-primary-b", ModelGroupID: primaryGrp.ID, GlobalModelID: gm.ID, DeploymentName: "dep-primary-b", Priority: 1, Weight: 100, Status: domain.DeploymentStatusActive, GlobalModel: gm},
		{ID: "dep-fallback", ModelGroupID: fallbackGrp.ID, GlobalModelID: gm.ID, DeploymentName: "dep-fallback", Priority: 0, Weight: 100, Status: domain.DeploymentStatusActive, GlobalModel: gm},
	}
	for _, dep := range deployments {
		if err := repo.CreateDeployment(ctx, dep); err != nil {
			t.Fatal(err)
		}
	}

	adp := &nonIdempotentMockAdapter{errByDep: errByDep, supportIdempotent: supportIdempotent}
	reg := adapter.NewRegistry()
	reg.Register(adp)
	cfg := config.RouterConfig{
		DefaultMaxRetries: 2,
		MaxFallbackDepth:  2,
	}
	rm := NewReliabilityManager(repo, reg, NewIntelligentRouter(repo, cfg), NewLoadBalancer(), nil, auth.NewRBACEngine(repo), nil, cfg)
	idCtx := &domain.IdentityContext{OrgID: "org-nonidem", VirtualKeyID: "vk-nonidem", Role: domain.RoleOrgAdmin}
	return &nonIdempotentFixture{rm: rm, idCtx: idCtx, adp: adp}
}

func TestNonIdempotentModalities_AbortAmbiguousErrorsWithoutRetryOrFallback(t *testing.T) {
	ambiguousErrors := []struct {
		name string
		err  error
	}{
		{"network_error", &domain.GatewayError{StatusCode: http.StatusBadGateway, Type: domain.ErrorTypeUpstream, Code: "openai_network_error", Message: "connection reset", Retryable: true}},
		{"timeout_408", domain.ClassifyUpstreamStatus(domain.ProviderOpenAI, http.StatusRequestTimeout, "request timeout", 0)},
		{"rate_limit_429", domain.ClassifyUpstreamStatus(domain.ProviderOpenAI, http.StatusTooManyRequests, "rate limited", 0)},
		{"upstream_500", domain.ClassifyUpstreamStatus(domain.ProviderOpenAI, http.StatusInternalServerError, "internal error", 0)},
		{"upstream_502", domain.ClassifyUpstreamStatus(domain.ProviderOpenAI, http.StatusBadGateway, "bad gateway", 0)},
		{"upstream_503", domain.ClassifyUpstreamStatus(domain.ProviderOpenAI, http.StatusServiceUnavailable, "unavailable", 0)},
		{"upstream_504", domain.ClassifyUpstreamStatus(domain.ProviderOpenAI, http.StatusGatewayTimeout, "gateway timeout", 0)},
		{"body_read_error", &domain.GatewayError{StatusCode: http.StatusBadGateway, Type: domain.ErrorTypeUpstream, Code: "upstream_read_error", Message: "unexpected EOF", Retryable: true}},
		{"deadline_exceeded", context.DeadlineExceeded},
	}

	for _, tc := range ambiguousErrors {
		t.Run("image_"+tc.name, func(t *testing.T) {
			fx := setupNonIdempotentFixture(t, map[string]error{"dep-primary-a": tc.err}, false)
			// Even if caller supplies an Idempotency-Key, adapter does NOT declare idempotency support -> must still fail closed.
			_, meta, err := fx.rm.ExecuteImage(t.Context(), fx.idCtx, &domain.CanonicalImageRequest{
				Model:          "media-primary",
				Prompt:         "a lighthouse",
				IdempotencyKey: "client-key-ignored-when-unsupported",
			})
			if err == nil {
				t.Fatalf("expected ambiguous error to abort ExecuteImage")
			}
			if meta == nil || meta.RetryCount != 0 || meta.FallbackAttempted || meta.TierStepdowns != 0 {
				t.Fatalf("expected zero retries/stepdowns/fallbacks, got meta=%+v", meta)
			}
			if calls := fx.adp.recordedCalls(); len(calls) != 1 || calls[0] != "dep-primary-a" {
				t.Fatalf("expected exactly 1 upstream attempt to dep-primary-a, got %v", calls)
			}
		})

		t.Run("speech_"+tc.name, func(t *testing.T) {
			fx := setupNonIdempotentFixture(t, map[string]error{"dep-primary-a": tc.err}, false)
			rc, _, meta, err := fx.rm.ExecuteAudioSpeech(t.Context(), fx.idCtx, &domain.CanonicalAudioSpeechRequest{
				Model:          "media-primary",
				Input:          "hello world",
				Voice:          "alloy",
				IdempotencyKey: "client-key-ignored-when-unsupported",
			})
			if rc != nil {
				_ = rc.Close()
			}
			if err == nil {
				t.Fatalf("expected ambiguous error to abort ExecuteAudioSpeech")
			}
			if meta == nil || meta.RetryCount != 0 || meta.FallbackAttempted || meta.TierStepdowns != 0 {
				t.Fatalf("expected zero retries/stepdowns/fallbacks, got meta=%+v", meta)
			}
			if calls := fx.adp.recordedCalls(); len(calls) != 1 || calls[0] != "dep-primary-a" {
				t.Fatalf("expected exactly 1 upstream attempt to dep-primary-a, got %v", calls)
			}
		})
	}
}

func TestNonIdempotentModalities_AllowFailoverOnDefinitePreDispatchRejection(t *testing.T) {
	preDispatchErrs := []struct {
		name string
		err  error
	}{
		{"upstream_401_auth", domain.ClassifyUpstreamStatus(domain.ProviderOpenAI, http.StatusUnauthorized, "invalid api key", 0)},
		{"ssrf_pre_dispatch", &domain.GatewayError{StatusCode: http.StatusBadGateway, Type: domain.ErrorTypeUpstream, Code: "openai_network_error", Message: "private network blocked", Retryable: true, DefinitelyNotAccepted: true}},
	}

	for _, tc := range preDispatchErrs {
		t.Run("image_"+tc.name, func(t *testing.T) {
			fx := setupNonIdempotentFixture(t, map[string]error{
				"dep-primary-a": tc.err,
				"dep-primary-b": tc.err,
			}, false)
			resp, meta, err := fx.rm.ExecuteImage(t.Context(), fx.idCtx, &domain.CanonicalImageRequest{
				Model:  "media-primary",
				Prompt: "safe failover",
			})
			if err != nil {
				t.Fatalf("expected safe failover to fallback group, got %v", err)
			}
			if resp == nil || meta == nil || !meta.FallbackAttempted || meta.WinningDeployment.ID != "dep-fallback" {
				t.Fatalf("expected winning dep-fallback via fallback, got resp=%v meta=%+v", resp, meta)
			}
		})

		t.Run("speech_"+tc.name, func(t *testing.T) {
			fx := setupNonIdempotentFixture(t, map[string]error{
				"dep-primary-a": tc.err,
				"dep-primary-b": tc.err,
			}, false)
			rc, _, meta, err := fx.rm.ExecuteAudioSpeech(t.Context(), fx.idCtx, &domain.CanonicalAudioSpeechRequest{
				Model: "media-primary",
				Input: "safe speech failover",
				Voice: "alloy",
			})
			if rc != nil {
				_ = rc.Close()
			}
			if err != nil {
				t.Fatalf("expected safe speech failover, got %v", err)
			}
			if meta == nil || !meta.FallbackAttempted || meta.WinningDeployment.ID != "dep-fallback" {
				t.Fatalf("expected winning dep-fallback via fallback, got meta=%+v", meta)
			}
		})
	}
}

func TestNonIdempotentModalities_RetryAllowedOnlyWhenProviderSupportsIdempotencyKey(t *testing.T) {
	err503 := domain.ClassifyUpstreamStatus(domain.ProviderOpenAI, http.StatusServiceUnavailable, "transient", 0)

	// Without key: still fails closed even if provider supports idempotency keys.
	fxNoKey := setupNonIdempotentFixture(t, map[string]error{"dep-primary-a": err503}, true)
	_, metaNoKey, err := fxNoKey.rm.ExecuteImage(t.Context(), fxNoKey.idCtx, &domain.CanonicalImageRequest{
		Model:  "media-primary",
		Prompt: "no key",
	})
	if err == nil {
		t.Fatalf("expected fail-closed without IdempotencyKey")
	}
	if metaNoKey.TierStepdowns != 0 || metaNoKey.FallbackAttempted {
		t.Fatalf("expected no failover without IdempotencyKey, got %+v", metaNoKey)
	}

	// With key + provider declaring SupportsIdempotencyKey(op) == true: safe failover succeeds.
	fxWithKey := setupNonIdempotentFixture(t, map[string]error{"dep-primary-a": err503}, true)
	resp, metaWithKey, err := fxWithKey.rm.ExecuteImage(t.Context(), fxWithKey.idCtx, &domain.CanonicalImageRequest{
		Model:          "media-primary",
		Prompt:         "with key",
		IdempotencyKey: "idem-12345",
	})
	if err != nil {
		t.Fatalf("expected failover to succeed with provider-supported idempotency key, got %v", err)
	}
	if resp == nil || metaWithKey == nil || metaWithKey.WinningDeployment.ID != "dep-primary-b" {
		t.Fatalf("expected dep-primary-b to win after tier stepdown, got meta=%+v", metaWithKey)
	}
}
