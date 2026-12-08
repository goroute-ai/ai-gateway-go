package server

import (
	"context"
	"errors"
	"math"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type spendTestContextKey struct{}

type interceptSpendRepo struct {
	*storage.MemoryRepository
	onEnqueue func(ctx context.Context, ev domain.SpendEvent) error
}

func (r *interceptSpendRepo) EnqueueSpendEvent(ctx context.Context, ev domain.SpendEvent) error {
	if r.onEnqueue != nil {
		return r.onEnqueue(ctx, ev)
	}
	return r.MemoryRepository.EnqueueSpendEvent(ctx, ev)
}

type stubDetachedSpendAdapter struct {
	onEmbeddings func(ctx context.Context) (*domain.CanonicalEmbeddingResponse, error)
	onChat       func(ctx context.Context) (*domain.CanonicalChatResponse, error)
}

func (a *stubDetachedSpendAdapter) Provider() domain.ProviderType {
	return domain.ProviderOpenAI
}

func (a *stubDetachedSpendAdapter) ChatCompletion(ctx context.Context, _ *domain.Deployment, _ *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, error) {
	if a.onChat != nil {
		return a.onChat(ctx)
	}
	return &domain.CanonicalChatResponse{
		ID:       "chat-stub-1",
		Model:    "gpt-4o-mini",
		Provider: domain.ProviderOpenAI,
		Choices: []domain.CanonicalChoice{
			{
				Index:        0,
				Message:      domain.CanonicalMessage{Role: "assistant", Content: "ok"},
				FinishReason: "stop",
			},
		},
		Usage: domain.TokenUsage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15},
	}, nil
}

func (a *stubDetachedSpendAdapter) StreamChatCompletion(_ context.Context, _ *domain.Deployment, _ *domain.CanonicalChatRequest, _ adapter.StreamChunkHandler) (*domain.TokenUsage, error) {
	return nil, errors.New("streaming not implemented in stub adapter")
}

func (a *stubDetachedSpendAdapter) Embeddings(ctx context.Context, _ *domain.Deployment, _ *domain.CanonicalEmbeddingRequest) (*domain.CanonicalEmbeddingResponse, error) {
	if a.onEmbeddings != nil {
		return a.onEmbeddings(ctx)
	}
	return &domain.CanonicalEmbeddingResponse{
		Model:    "text-embedding-3-small",
		Provider: domain.ProviderOpenAI,
		Data: []domain.EmbeddingData{
			{Index: 0, Embedding: []float64{0.25, 0.75}},
		},
		Usage: domain.TokenUsage{PromptTokens: 8, TotalTokens: 8},
	}, nil
}

func (a *stubDetachedSpendAdapter) ListModels(_ context.Context, _ *domain.ProviderCredential) ([]domain.DiscoveredModel, error) {
	return nil, nil
}

type detachedSpendTestEnv struct {
	repo        *storage.MemoryRepository
	relMgr      *router.ReliabilityManager
	spendWorker *finops.SpendWorker
	orgID       string
}

func newDetachedSpendTestEnv(
	t *testing.T,
	adp adapter.ProviderAdapter,
	onEnqueue func(ctx context.Context, ev domain.SpendEvent) error,
) *detachedSpendTestEnv {
	t.Helper()

	ctx := t.Context()
	memRepo := storage.NewMemoryRepository()
	wrappedRepo := &interceptSpendRepo{
		MemoryRepository: memRepo,
		onEnqueue:        onEnqueue,
	}

	vault, err := auth.NewVault(defaultTestConfig().Auth.MasterEncryptionKey)
	if err != nil {
		t.Fatalf("new vault: %v", err)
	}
	rbac := auth.NewRBACEngine(memRepo)

	org := &domain.Organization{Name: "DetachedSpendOrg", Slug: "detached-spend-org", IsActive: true}
	if err := memRepo.CreateOrganization(ctx, org); err != nil {
		t.Fatalf("create org: %v", err)
	}

	cred := &domain.ProviderCredential{
		OrgID:    org.ID,
		Provider: domain.ProviderOpenAI,
		Name:     "stub-cred",
		BaseURL:  "https://api.example.com",
		IsActive: true,
	}
	if err := vault.EncryptCredential(cred, "placeholder-provider-credential"); err != nil {
		t.Fatalf("encrypt credential: %v", err)
	}
	if err := memRepo.CreateProviderCredential(ctx, cred); err != nil {
		t.Fatalf("create credential: %v", err)
	}

	models := []struct {
		id    string
		name  string
		alias string
	}{
		{id: "openai/text-embedding-3-small", name: "text-embedding-3-small", alias: "text-embedding-3-small"},
		{id: "openai/gpt-4o-mini", name: "gpt-4o-mini", alias: "gpt-4o-mini"},
	}
	for _, m := range models {
		gm := &domain.GlobalModel{
			ID:                    m.id,
			Provider:              domain.ProviderOpenAI,
			ModelName:             m.name,
			SupportsInference:     true,
			LifecycleStatus:       domain.ModelStatusActive,
			PricingStatus:         domain.PricingStatusVerified,
			InputCostMicrosPer1M:  100_000,
			OutputCostMicrosPer1M: 200_000,
		}
		if err := memRepo.UpsertGlobalModel(ctx, gm); err != nil {
			t.Fatalf("upsert global model %s: %v", m.id, err)
		}
		group := &domain.ModelGroup{
			OrgID:           org.ID,
			Alias:           m.alias,
			RoutingStrategy: domain.StrategyWeightedShuffle,
			IsActive:        true,
		}
		if err := memRepo.CreateModelGroup(ctx, group); err != nil {
			t.Fatalf("create model group %s: %v", m.alias, err)
		}
		dep := &domain.Deployment{
			ModelGroupID:   group.ID,
			GlobalModelID:  gm.ID,
			CredentialID:   cred.ID,
			DeploymentName: "dep-" + m.alias,
			Weight:         1,
			Status:         domain.DeploymentStatusActive,
		}
		if err := memRepo.CreateDeployment(ctx, dep); err != nil {
			t.Fatalf("create deployment %s: %v", m.alias, err)
		}
	}

	reg := adapter.NewRegistry()
	reg.Register(adp)
	rCfg := defaultTestConfig().Router
	rCfg.BaseRetryDelay = time.Millisecond
	rCfg.MaxRetryDelay = 5 * time.Millisecond
	relMgr := router.NewReliabilityManager(
		memRepo,
		reg,
		router.NewIntelligentRouter(memRepo, rCfg),
		router.NewLoadBalancer(),
		vault,
		rbac,
		nil,
		rCfg,
	)

	spendWorker := finops.NewSpendWorker(wrappedRepo, nil, config.FinOpsConfig{})
	return &detachedSpendTestEnv{
		repo:        memRepo,
		relMgr:      relMgr,
		spendWorker: spendWorker,
		orgID:       org.ID,
	}
}

func TestDetachedSpendContext(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		buildParent func(t *testing.T) context.Context
		timeout     time.Duration
		wantValue   any
		minRemain   time.Duration
		maxRemain   time.Duration
	}{
		{
			name: "nil parent uses default timeout",
			buildParent: func(_ *testing.T) context.Context {
				return nil
			},
			timeout:   0,
			wantValue: nil,
			minRemain: defaultDetachedSpendRecordTimeout - time.Second,
			maxRemain: defaultDetachedSpendRecordTimeout + time.Second,
		},
		{
			name: "canceled parent preserves values and arms explicit timeout",
			buildParent: func(t *testing.T) context.Context {
				t.Helper()
				parent, cancel := context.WithCancel(context.WithValue(t.Context(), spendTestContextKey{}, "preserved-value"))
				cancel()
				return parent
			},
			timeout:   150 * time.Millisecond,
			wantValue: "preserved-value",
			minRemain: 10 * time.Millisecond,
			maxRemain: 500 * time.Millisecond,
		},
		{
			name: "expired parent deadline is detached and replaced with fresh timeout",
			buildParent: func(t *testing.T) context.Context {
				t.Helper()
				parent, cancel := context.WithDeadline(context.WithValue(t.Context(), spendTestContextKey{}, "expired-parent"), time.Now().Add(-time.Second))
				t.Cleanup(cancel)
				return parent
			},
			timeout:   150 * time.Millisecond,
			wantValue: "expired-parent",
			minRemain: 10 * time.Millisecond,
			maxRemain: 500 * time.Millisecond,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := detachedSpendContext(tc.buildParent(t), tc.timeout)
			defer cancel()

			if ctx.Err() != nil {
				t.Fatalf("expected active detached context, got err=%v", ctx.Err())
			}
			if got := ctx.Value(spendTestContextKey{}); got != tc.wantValue {
				t.Fatalf("context value mismatch: got %v, want %v", got, tc.wantValue)
			}
			deadline, ok := ctx.Deadline()
			if !ok {
				t.Fatal("expected finite deadline on detached spend context")
			}
			remain := time.Until(deadline)
			if remain < tc.minRemain || remain > tc.maxRemain {
				t.Fatalf("unexpected remaining deadline %s (want within [%s, %s])", remain, tc.minRemain, tc.maxRemain)
			}

			cancel()
			if !errors.Is(ctx.Err(), context.Canceled) {
				t.Fatalf("expected context.Canceled after cancel(), got %v", ctx.Err())
			}
		})
	}
}

type spendEnqueueCapture struct {
	calls       atomic.Int32
	ctxErr      error
	ctxValue    any
	hasDeadline bool
	remain      time.Duration
	event       domain.SpendEvent
	stalledErr  error
}

func (c *spendEnqueueCapture) recordHook(stall bool) func(context.Context, domain.SpendEvent) error {
	return func(ctx context.Context, ev domain.SpendEvent) error {
		c.calls.Add(1)
		c.ctxErr = ctx.Err()
		c.ctxValue = ctx.Value(spendTestContextKey{})
		c.event = ev
		if dl, ok := ctx.Deadline(); ok {
			c.hasDeadline = true
			c.remain = time.Until(dl)
		}
		if stall {
			<-ctx.Done()
			c.stalledErr = ctx.Err()
			return c.stalledErr
		}
		return nil
	}
}

func assertDetachedSpendCapture(
	t *testing.T,
	rec *spendEnqueueCapture,
	wantValue any,
	wantEndpoint string,
	wantOrgID string,
	minRemain time.Duration,
	maxRemain time.Duration,
) {
	t.Helper()
	if rec.calls.Load() != 1 {
		t.Fatalf("expected EnqueueSpendEvent to be called once, got %d", rec.calls.Load())
	}
	if rec.ctxErr != nil {
		t.Fatalf("expected active detached context inside EnqueueSpendEvent, got %v", rec.ctxErr)
	}
	if rec.ctxValue != wantValue {
		t.Fatalf("expected context value %v, got %v", wantValue, rec.ctxValue)
	}
	if !rec.hasDeadline {
		t.Fatal("expected finite deadline on detached spend context")
	}
	if rec.remain < minRemain || rec.remain > maxRemain {
		t.Fatalf("unexpected remaining deadline %s (want within [%s, %s])", rec.remain, minRemain, maxRemain)
	}
	if rec.event.Endpoint != wantEndpoint || rec.event.OrgID != wantOrgID {
		t.Fatalf("unexpected spend event metadata: endpoint=%q org_id=%q", rec.event.Endpoint, rec.event.OrgID)
	}
}

func assertStalledSpendTimeout(t *testing.T, rec *spendEnqueueCapture, elapsed time.Duration) {
	t.Helper()
	if !errors.Is(rec.stalledErr, context.DeadlineExceeded) {
		t.Fatalf("expected stalled repository to observe context.DeadlineExceeded, got %v", rec.stalledErr)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("expected stalled spend enqueue to unblock promptly, took %s", elapsed)
	}
}

func TestBuildSemanticCacheEmbedFunc_DetachedSpendContext(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		useDefaultWrapper bool
		spendTimeout      time.Duration
		cancelAfterEmbed  bool
		stallRepo         bool
		wantMinDeadline   time.Duration
		wantMaxDeadline   time.Duration
	}{
		{
			name:             "canceled caller preserves values and finite deadline",
			spendTimeout:     250 * time.Millisecond,
			cancelAfterEmbed: true,
			stallRepo:        false,
			wantMinDeadline:  20 * time.Millisecond,
			wantMaxDeadline:  500 * time.Millisecond,
		},
		{
			name:             "stalled repository unblocks when detached timeout expires",
			spendTimeout:     50 * time.Millisecond,
			cancelAfterEmbed: false,
			stallRepo:        true,
			wantMinDeadline:  time.Millisecond,
			wantMaxDeadline:  250 * time.Millisecond,
		},
		{
			name:              "default helper arms default detached timeout",
			useDefaultWrapper: true,
			cancelAfterEmbed:  true,
			stallRepo:         false,
			wantMinDeadline:   defaultDetachedSpendRecordTimeout - time.Second,
			wantMaxDeadline:   defaultDetachedSpendRecordTimeout + time.Second,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			callerCtx, callerCancel := context.WithCancel(context.WithValue(t.Context(), spendTestContextKey{}, "semcache-trace-val"))
			defer callerCancel()

			var rec spendEnqueueCapture
			adp := &stubDetachedSpendAdapter{
				onEmbeddings: func(_ context.Context) (*domain.CanonicalEmbeddingResponse, error) {
					if tc.cancelAfterEmbed {
						callerCancel()
					}
					return &domain.CanonicalEmbeddingResponse{
						Model:    "text-embedding-3-small",
						Provider: domain.ProviderOpenAI,
						Data: []domain.EmbeddingData{
							{Index: 0, Embedding: []float64{0.25, 0.75}},
						},
						Usage: domain.TokenUsage{PromptTokens: 12, TotalTokens: 12},
					}, nil
				},
			}

			env := newDetachedSpendTestEnv(t, adp, rec.recordHook(tc.stallRepo))

			embedFn := buildSemanticCacheEmbedFuncWithSpendTimeout(env.relMgr, env.spendWorker, tc.spendTimeout)
			if tc.useDefaultWrapper {
				embedFn = buildSemanticCacheEmbedFunc(env.relMgr, env.spendWorker)
			}

			started := time.Now()
			vec, err := embedFn(callerCtx, env.orgID, "text-embedding-3-small", "hello semantic cache")
			elapsed := time.Since(started)

			if err != nil {
				t.Fatalf("embedFn returned unexpected error: %v", err)
			}
			if len(vec) != 2 || math.Abs(float64(vec[0]-0.25)) > 1e-6 || math.Abs(float64(vec[1]-0.75)) > 1e-6 {
				t.Fatalf("unexpected embedding vector: %v", vec)
			}
			assertDetachedSpendCapture(t, &rec, "semcache-trace-val", "_internal/semantic_cache", env.orgID, tc.wantMinDeadline, tc.wantMaxDeadline)
			if tc.stallRepo {
				assertStalledSpendTimeout(t, &rec, elapsed)
			}
		})
	}
}
