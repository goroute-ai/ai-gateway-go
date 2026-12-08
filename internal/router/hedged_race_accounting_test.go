package router

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type hedgedMockAdapter struct {
	provider domain.ProviderType
	chatFn   func(ctx context.Context, dep *domain.Deployment, req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, error)
	streamFn func(ctx context.Context, dep *domain.Deployment, req *domain.CanonicalChatRequest, onChunk adapter.StreamChunkHandler) (*domain.TokenUsage, error)
}

func (m *hedgedMockAdapter) Provider() domain.ProviderType { return m.provider }
func (m *hedgedMockAdapter) ChatCompletion(ctx context.Context, dep *domain.Deployment, req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, error) {
	return m.chatFn(ctx, dep, req)
}
func (m *hedgedMockAdapter) StreamChatCompletion(ctx context.Context, dep *domain.Deployment, req *domain.CanonicalChatRequest, onChunk adapter.StreamChunkHandler) (*domain.TokenUsage, error) {
	return m.streamFn(ctx, dep, req, onChunk)
}
func (m *hedgedMockAdapter) Embeddings(context.Context, *domain.Deployment, *domain.CanonicalEmbeddingRequest) (*domain.CanonicalEmbeddingResponse, error) {
	return nil, errors.New("not implemented")
}
func (m *hedgedMockAdapter) ListModels(context.Context, *domain.ProviderCredential) ([]domain.DiscoveredModel, error) {
	return nil, nil
}

func setupHedgedRouterFixture(t *testing.T, adpOpenAI, adpAnthropic *hedgedMockAdapter) (*ReliabilityManager, *domain.IdentityContext) {
	t.Helper()
	ctx := t.Context()
	repo := storage.NewMemoryRepository()
	if err := repo.CreateOrganization(ctx, &domain.Organization{ID: "org-hedge", Name: "Hedge Org", IsActive: true}); err != nil {
		t.Fatal(err)
	}
	for _, prov := range []domain.ProviderType{domain.ProviderOpenAI, domain.ProviderAnthropic} {
		if err := repo.SetOrgProviderSubscription(ctx, &domain.OrgProviderSubscription{
			OrgID: "org-hedge", Provider: prov, IsEnabled: true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// OpenAI o3 drops temperature/top_p; Anthropic drops OpenAI-specific ExtraParams like seed.
	gmFast := &domain.GlobalModel{
		ID:                    "openai/o3",
		Provider:              domain.ProviderOpenAI,
		ModelName:             "o3",
		InputCostMicrosPer1M:  1_000_000,
		OutputCostMicrosPer1M: 2_000_000,
		PricingStatus:         domain.PricingStatusVerified,
		SupportsInference:     true,
		SupportsStreaming:     true,
		SupportsTools:         true,
	}
	gmSlow := &domain.GlobalModel{
		ID:                    "anthropic/claude-3-5-sonnet",
		Provider:              domain.ProviderAnthropic,
		ModelName:             "claude-3-5-sonnet",
		InputCostMicrosPer1M:  3_000_000,
		OutputCostMicrosPer1M: 6_000_000,
		PricingStatus:         domain.PricingStatusVerified,
		SupportsInference:     true,
		SupportsStreaming:     true,
		SupportsTools:         true,
	}
	if err := repo.UpsertGlobalModel(ctx, gmFast); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpsertGlobalModel(ctx, gmSlow); err != nil {
		t.Fatal(err)
	}
	grp := &domain.ModelGroup{
		ID:              "mg-hedge",
		OrgID:           "org-hedge",
		Alias:           "hedged-alias",
		RoutingStrategy: domain.StrategyFastestResponse,
		IsActive:        true,
	}
	if err := repo.CreateModelGroup(ctx, grp); err != nil {
		t.Fatal(err)
	}
	depFast := &domain.Deployment{
		ID:             "dep-fast",
		ModelGroupID:   grp.ID,
		GlobalModelID:  gmFast.ID,
		DeploymentName: "dep-fast",
		Weight:         100,
		Status:         domain.DeploymentStatusActive,
		GlobalModel:    gmFast,
	}
	depSlow := &domain.Deployment{
		ID:             "dep-slow",
		ModelGroupID:   grp.ID,
		GlobalModelID:  gmSlow.ID,
		DeploymentName: "dep-slow",
		Weight:         100,
		Status:         domain.DeploymentStatusActive,
		GlobalModel:    gmSlow,
	}
	if err := repo.CreateDeployment(ctx, depFast); err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateDeployment(ctx, depSlow); err != nil {
		t.Fatal(err)
	}

	reg := adapter.NewRegistry()
	reg.Register(adpOpenAI)
	reg.Register(adpAnthropic)
	lb := NewLoadBalancer()
	cfg := config.RouterConfig{
		DropUnsupportedParams: true,
		DefaultMaxRetries:     0,
		MaxHedgeConcurrency:   2,
	}
	ir := NewIntelligentRouter(repo, cfg)
	rbac := auth.NewRBACEngine(repo)
	rm := NewReliabilityManager(repo, reg, ir, lb, nil, rbac, nil, cfg)
	idCtx := &domain.IdentityContext{
		OrgID:        "org-hedge",
		VirtualKeyID: "vk-hedge",
		Role:         domain.RoleOrgAdmin,
	}
	return rm, idCtx
}

func TestHedgeChat_RaceFreeDroppedParamsAndBillableLoserAccounting(t *testing.T) {
	ctx := t.Context()

	slowStarted := make(chan struct{})
	var startOnce sync.Once
	chatHandler := func(callCtx context.Context, dep *domain.Deployment, _ *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, error) {
		if dep.ID == "dep-fast" {
			<-slowStarted
			return &domain.CanonicalChatResponse{
				ID:       "resp-fast",
				Provider: dep.GlobalModel.Provider,
				Model:    dep.GlobalModel.ModelName,
				Choices:  []domain.CanonicalChoice{{Index: 0, Message: domain.CanonicalMessage{Role: "assistant", Content: "fast"}, FinishReason: "stop"}},
				Usage:    domain.TokenUsage{PromptTokens: 100, CompletionTokens: 50, TotalTokens: 150},
			}, nil
		}
		startOnce.Do(func() { close(slowStarted) })
		select {
		case <-callCtx.Done():
		case <-time.After(10 * time.Millisecond):
		}
		return &domain.CanonicalChatResponse{
			ID:       "resp-slow",
			Provider: dep.GlobalModel.Provider,
			Model:    dep.GlobalModel.ModelName,
			Choices:  []domain.CanonicalChoice{{Index: 0, Message: domain.CanonicalMessage{Role: "assistant", Content: "slow"}, FinishReason: "stop"}},
			Usage:    domain.TokenUsage{PromptTokens: 100, CompletionTokens: 25, TotalTokens: 125},
		}, callCtx.Err()
	}

	adpOpenAI := &hedgedMockAdapter{provider: domain.ProviderOpenAI, chatFn: chatHandler}
	adpAnthropic := &hedgedMockAdapter{provider: domain.ProviderAnthropic, chatFn: chatHandler}

	rm, idCtx := setupHedgedRouterFixture(t, adpOpenAI, adpAnthropic)
	var (
		lateMu     sync.Mutex
		lateEvents []LateHedgeUsageEvent
	)
	rm.SetLateHedgeUsageRecorder(func(_ context.Context, ev LateHedgeUsageEvent) {
		lateMu.Lock()
		lateEvents = append(lateEvents, ev)
		lateMu.Unlock()
	})

	temp := 0.7
	req := &domain.CanonicalChatRequest{
		RequestID:   "req-hedge-chat",
		Model:       "hedged-alias",
		Messages:    []domain.CanonicalMessage{{Role: "user", Content: "hello"}},
		Temperature: &temp,
		ExtraParams: map[string]any{"seed": 42},
	}

	resp, meta, err := rm.ExecuteChat(ctx, idCtx, req)
	if err != nil {
		t.Fatalf("ExecuteChat failed: %v", err)
	}
	if resp == nil || meta == nil || meta.WinningDeployment == nil {
		t.Fatalf("expected non-nil resp and meta, got resp=%v meta=%v", resp, meta)
	}
	if meta.WinningDeployment.ID != "dep-fast" {
		t.Fatalf("expected dep-fast to win, got %s", meta.WinningDeployment.ID)
	}
	if !slices.Contains(meta.DroppedParams, "temperature") {
		t.Fatalf("expected winner DroppedParams to include temperature, got %v", meta.DroppedParams)
	}
	if slices.Contains(meta.DroppedParams, "seed") {
		t.Fatalf("winner DroppedParams contaminated by loser's dropped seed: %v", meta.DroppedParams)
	}

	if err := rm.WaitHedgeDrains(ctx); err != nil {
		t.Fatalf("WaitHedgeDrains: %v", err)
	}

	totalLoserTokens := sumHedgeLoserTokens(meta, &lateMu, lateEvents, "dep-slow")
	if totalLoserTokens != 125 {
		t.Fatalf("expected losing dep-slow billable usage (125 tokens) to be captured, got %d (sync=%+v late=%+v)", totalLoserTokens, meta.AdditionalBillableAttempts, lateEvents)
	}
}

func sumHedgeLoserTokens(meta *ExecutionMeta, lateMu *sync.Mutex, lateEvents []LateHedgeUsageEvent, depID string) int {
	var total int
	for _, att := range meta.AdditionalBillableAttempts {
		if att.DeploymentID == depID {
			total += att.Usage.TotalTokens
		}
	}
	lateMu.Lock()
	defer lateMu.Unlock()
	for _, ev := range lateEvents {
		if ev.Attempt.DeploymentID == depID {
			total += ev.Attempt.Usage.TotalTokens
		}
	}
	return total
}

func TestHedgeStream_RaceFreeDroppedParamsAndCanceledLoserUsage(t *testing.T) {
	ctx := t.Context()

	slowStarted := make(chan struct{})
	var startOnce sync.Once
	streamHandler := func(callCtx context.Context, dep *domain.Deployment, _ *domain.CanonicalChatRequest, onChunk adapter.StreamChunkHandler) (*domain.TokenUsage, error) {
		if dep.ID == "dep-fast" {
			<-slowStarted
			if err := onChunk(makeHedgeStreamChunk("fast-chunk")); err != nil {
				return nil, err
			}
			return &domain.TokenUsage{PromptTokens: 80, CompletionTokens: 20, TotalTokens: 100}, nil
		}
		startOnce.Do(func() { close(slowStarted) })
		<-callCtx.Done()
		return &domain.TokenUsage{PromptTokens: 80, CompletionTokens: 10, TotalTokens: 90}, callCtx.Err()
	}

	adpOpenAI := &hedgedMockAdapter{provider: domain.ProviderOpenAI, streamFn: streamHandler}
	adpAnthropic := &hedgedMockAdapter{provider: domain.ProviderAnthropic, streamFn: streamHandler}

	rm, idCtx := setupHedgedRouterFixture(t, adpOpenAI, adpAnthropic)
	var (
		lateMu     sync.Mutex
		lateEvents []LateHedgeUsageEvent
	)
	rm.SetLateHedgeUsageRecorder(func(_ context.Context, ev LateHedgeUsageEvent) {
		lateMu.Lock()
		lateEvents = append(lateEvents, ev)
		lateMu.Unlock()
	})

	temp := 0.7
	req := &domain.CanonicalChatRequest{
		RequestID:   "req-hedge-stream",
		Model:       "hedged-alias",
		Stream:      true,
		Messages:    []domain.CanonicalMessage{{Role: "user", Content: "stream hello"}},
		Temperature: &temp,
		ExtraParams: map[string]any{"seed": 42},
	}

	var gotText strings.Builder
	usage, meta, err := rm.ExecuteStream(ctx, idCtx, req, func(chunk *domain.CanonicalStreamChunk) error {
		for _, ch := range chunk.Choices {
			gotText.WriteString(ch.Delta.Content)
		}
		return nil
	}, nil)
	if err != nil {
		t.Fatalf("ExecuteStream failed: %v", err)
	}
	if gotText.String() != "fast-chunk" {
		t.Fatalf("expected fast-chunk, got %q", gotText.String())
	}
	if usage == nil || usage.TotalTokens != 100 {
		t.Fatalf("expected winner stream usage 100, got %+v", usage)
	}
	if meta == nil || meta.WinningDeployment == nil || meta.WinningDeployment.ID != "dep-fast" {
		t.Fatalf("expected dep-fast winner, got %+v", meta)
	}
	if !slices.Contains(meta.DroppedParams, "temperature") || slices.Contains(meta.DroppedParams, "seed") {
		t.Fatalf("expected winner stream DroppedParams [temperature] without seed, got %v", meta.DroppedParams)
	}

	if err := rm.WaitHedgeDrains(ctx); err != nil {
		t.Fatalf("WaitHedgeDrains: %v", err)
	}

	loserTokens := sumHedgeLoserTokens(meta, &lateMu, lateEvents, "dep-slow")
	if loserTokens != 90 {
		t.Fatalf("expected canceled losing stream attempt usage (90 tokens) to be accounted, got %d", loserTokens)
	}
}

func TestHedgeReliabilityManager_ChatPanicSurvives(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const rawPanicSentinel = "internal-adapter-boom-sentinel"

	panicked := make(chan struct{})
	var once sync.Once
	chatHandler := func(_ context.Context, dep *domain.Deployment, _ *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, error) {
		if dep.ID == "dep-slow" {
			once.Do(func() { close(panicked) })
			panic(rawPanicSentinel)
		}
		<-panicked
		return &domain.CanonicalChatResponse{
			ID:       "resp-fast",
			Provider: dep.GlobalModel.Provider,
			Model:    dep.GlobalModel.ModelName,
			Choices:  []domain.CanonicalChoice{{Index: 0, Message: domain.CanonicalMessage{Role: "assistant", Content: "ok"}, FinishReason: "stop"}},
			Usage:    domain.TokenUsage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15},
		}, nil
	}

	adpOpenAI := &hedgedMockAdapter{provider: domain.ProviderOpenAI, chatFn: chatHandler}
	adpAnthropic := &hedgedMockAdapter{provider: domain.ProviderAnthropic, chatFn: chatHandler}
	rm, idCtx := setupHedgedRouterFixture(t, adpOpenAI, adpAnthropic)
	rm.SetLateHedgeUsageRecorder(func(context.Context, LateHedgeUsageEvent) {})

	resp, meta, err := rm.ExecuteChat(ctx, idCtx, &domain.CanonicalChatRequest{
		RequestID: "req-panic-survive",
		Model:     "hedged-alias",
		Messages:  []domain.CanonicalMessage{{Role: "user", Content: "hi"}},
	})
	if err != nil {
		t.Fatalf("ExecuteChat: %v", err)
	}
	if resp == nil || meta == nil || meta.WinningDeployment == nil || meta.WinningDeployment.ID != "dep-fast" {
		t.Fatalf("expected dep-fast winner, got resp=%v meta=%+v", resp, meta)
	}
	if err := rm.WaitHedgeDrains(ctx); err != nil {
		t.Fatalf("WaitHedgeDrains: %v", err)
	}
	if got := rm.HedgePanicCount(); got != 1 {
		t.Fatalf("HedgePanicCount() = %d, want 1", got)
	}
}

func TestHedgeReliabilityManager_ChatAllRacersPanic(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const rawPanicSentinel = "internal-adapter-boom-sentinel"

	panicChat := func(_ context.Context, _ *domain.Deployment, _ *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, error) {
		panic(rawPanicSentinel)
	}
	adpOpenAI := &hedgedMockAdapter{provider: domain.ProviderOpenAI, chatFn: panicChat}
	adpAnthropic := &hedgedMockAdapter{provider: domain.ProviderAnthropic, chatFn: panicChat}
	rm, idCtx := setupHedgedRouterFixture(t, adpOpenAI, adpAnthropic)

	_, _, err := rm.ExecuteChat(ctx, idCtx, &domain.CanonicalChatRequest{
		RequestID: "req-panic-all",
		Model:     "hedged-alias",
		Messages:  []domain.CanonicalMessage{{Role: "user", Content: "hi"}},
	})
	if err == nil {
		t.Fatal("expected error when all hedged chat racers panic")
	}
	var gwErr *domain.GatewayError
	if !errors.As(err, &gwErr) || gwErr.StatusCode != http.StatusInternalServerError || gwErr.Code != "internal_error" {
		t.Fatalf("expected safe 500 internal_error GatewayError, got %v", err)
	}
	if strings.Contains(err.Error(), rawPanicSentinel) || strings.Contains(gwErr.Message, rawPanicSentinel) {
		t.Fatalf("error leaked raw panic text: %v", err)
	}
	if err := rm.WaitHedgeDrains(ctx); err != nil {
		t.Fatalf("WaitHedgeDrains: %v", err)
	}
	if got := rm.HedgePanicCount(); got != 2 {
		t.Fatalf("HedgePanicCount() = %d, want 2", got)
	}
}

func TestHedgeReliabilityManager_StreamWinnerPanicAfterChunk1(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const rawPanicSentinel = "internal-adapter-boom-sentinel"

	slowStarted := make(chan struct{})
	slowCanceled := make(chan struct{})
	var startOnce sync.Once

	streamHandler := func(callCtx context.Context, dep *domain.Deployment, _ *domain.CanonicalChatRequest, onChunk adapter.StreamChunkHandler) (*domain.TokenUsage, error) {
		if dep.ID == "dep-slow" {
			startOnce.Do(func() { close(slowStarted) })
			<-callCtx.Done()
			close(slowCanceled)
			return &domain.TokenUsage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15}, callCtx.Err()
		}
		<-slowStarted
		if err := onChunk(makeHedgeStreamChunk("partial-before-panic")); err != nil {
			return nil, err
		}
		panic(rawPanicSentinel)
	}

	adpOpenAI := &hedgedMockAdapter{provider: domain.ProviderOpenAI, streamFn: streamHandler}
	adpAnthropic := &hedgedMockAdapter{provider: domain.ProviderAnthropic, streamFn: streamHandler}
	rm, idCtx := setupHedgedRouterFixture(t, adpOpenAI, adpAnthropic)
	rm.SetLateHedgeUsageRecorder(func(_ context.Context, _ LateHedgeUsageEvent) {})

	var gotText strings.Builder
	_, _, err := rm.ExecuteStream(ctx, idCtx, &domain.CanonicalChatRequest{
		RequestID: "req-stream-winner-panic",
		Model:     "hedged-alias",
		Stream:    true,
		Messages:  []domain.CanonicalMessage{{Role: "user", Content: "hi"}},
	}, func(chunk *domain.CanonicalStreamChunk) error {
		for _, ch := range chunk.Choices {
			gotText.WriteString(ch.Delta.Content)
		}
		return nil
	}, nil)
	if err == nil {
		t.Fatal("expected error when winning stream racer panics")
	}
	var gwErr *domain.GatewayError
	if !errors.As(err, &gwErr) || gwErr.StatusCode != http.StatusInternalServerError || gwErr.Code != "internal_error" {
		t.Fatalf("expected safe 500 internal_error GatewayError, got %v", err)
	}
	if strings.Contains(err.Error(), rawPanicSentinel) {
		t.Fatalf("error leaked raw panic text: %v", err)
	}
	if gotText.String() != "partial-before-panic" {
		t.Fatalf("expected chunk 1 to be emitted before panic, got %q", gotText.String())
	}
	select {
	case <-slowCanceled:
	case <-time.After(time.Second):
		t.Fatal("expected losing stream racer to be canceled after winner panicked")
	}
	if err := rm.WaitHedgeDrains(ctx); err != nil {
		t.Fatalf("WaitHedgeDrains: %v", err)
	}
	if got := rm.HedgePanicCount(); got != 1 {
		t.Fatalf("HedgePanicCount() = %d, want 1", got)
	}
}

func TestHedgeReliabilityManager_LateLoserCallbackPanic(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	slowStarted := make(chan struct{})
	releaseSlow := make(chan struct{})
	var startOnce sync.Once

	chatHandler := func(callCtx context.Context, dep *domain.Deployment, _ *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, error) {
		if dep.ID == "dep-fast" {
			<-slowStarted
			return &domain.CanonicalChatResponse{
				ID:       "resp-fast",
				Provider: dep.GlobalModel.Provider,
				Model:    dep.GlobalModel.ModelName,
				Choices:  []domain.CanonicalChoice{{Index: 0, Message: domain.CanonicalMessage{Role: "assistant", Content: "ok"}, FinishReason: "stop"}},
				Usage:    domain.TokenUsage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15},
			}, nil
		}
		startOnce.Do(func() { close(slowStarted) })
		<-releaseSlow
		return &domain.CanonicalChatResponse{
			ID:       "resp-slow",
			Provider: dep.GlobalModel.Provider,
			Model:    dep.GlobalModel.ModelName,
			Choices:  []domain.CanonicalChoice{{Index: 0, Message: domain.CanonicalMessage{Role: "assistant", Content: "late"}, FinishReason: "stop"}},
			Usage:    domain.TokenUsage{PromptTokens: 20, CompletionTokens: 10, TotalTokens: 30},
		}, callCtx.Err()
	}

	adpOpenAI := &hedgedMockAdapter{provider: domain.ProviderOpenAI, chatFn: chatHandler}
	adpAnthropic := &hedgedMockAdapter{provider: domain.ProviderAnthropic, chatFn: chatHandler}
	rm, idCtx := setupHedgedRouterFixture(t, adpOpenAI, adpAnthropic)
	rm.SetLateHedgeUsageRecorder(func(_ context.Context, _ LateHedgeUsageEvent) {
		panic("late-recorder-panic-sentinel")
	})

	resp, _, err := rm.ExecuteChat(ctx, idCtx, &domain.CanonicalChatRequest{
		RequestID: "req-late-panic",
		Model:     "hedged-alias",
		Messages:  []domain.CanonicalMessage{{Role: "user", Content: "hi"}},
	})
	if err != nil || resp == nil {
		t.Fatalf("ExecuteChat: resp=%v err=%v", resp, err)
	}
	close(releaseSlow)

	if err := rm.WaitHedgeDrains(ctx); err != nil {
		t.Fatalf("WaitHedgeDrains: %v", err)
	}
	if got := rm.HedgePanicCount(); got != 1 {
		t.Fatalf("HedgePanicCount() = %d, want 1", got)
	}
}
