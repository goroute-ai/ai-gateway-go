package admission_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a"
	"github.com/goroute-ai/ai-gateway-go/internal/admission"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTokenBudgetUpperBound_VerifiedUnverifiedAndZeroCost(t *testing.T) {
	ctx := t.Context()
	repo := storage.NewMemoryRepository()

	require.NoError(t, repo.UpsertGlobalModel(ctx, &domain.GlobalModel{
		ID:                    "openai/gpt-4.1-mini",
		Provider:              domain.ProviderOpenAI,
		ModelName:             "gpt-4.1-mini",
		PricingStatus:         domain.PricingStatusVerified,
		InputCostMicrosPer1M:  1_000_000,
		OutputCostMicrosPer1M: 4_000_000,
		MaxOutputTokens:       1000,
	}))
	require.NoError(t, repo.UpsertGlobalModel(ctx, &domain.GlobalModel{
		ID:              "openai/unverified-m",
		Provider:        domain.ProviderOpenAI,
		ModelName:       "unverified-m",
		PricingStatus:   domain.PricingStatusUnknown,
		MaxOutputTokens: 1000,
	}))
	require.NoError(t, repo.UpsertGlobalModel(ctx, &domain.GlobalModel{
		ID:                      "ollama/llama3",
		Provider:                domain.ProviderOllama,
		ModelName:               "llama3",
		PricingStatus:           domain.PricingStatusVerified,
		PricingProvenanceSource: "ollama-local-zero",
		MaxOutputTokens:         1000,
	}))

	allowZero := "allow"
	svc := admission.NewService(admission.Dependencies{
		Store:        repo,
		Capabilities: func() storage.Capabilities { return storage.ResolveCapabilities(repo) },
		ConfigFunc:   func() admission.Config { return admission.Config{AttestedZeroCostAdmission: allowZero} },
	})

	bound, err := svc.TokenBudgetUpperBound(ctx, "org-1", "gpt-4.1-mini", 1000, 500)
	require.NoError(t, err)
	assert.Positive(t, bound)

	_, err = svc.TokenBudgetUpperBound(ctx, "org-1", "unverified-m", 100, 100)
	require.ErrorIs(t, err, admission.ErrBudgetPricingUnverified)

	zeroBound, err := svc.TokenBudgetUpperBound(ctx, "org-1", "llama3", 100, 100)
	require.NoError(t, err)
	assert.Equal(t, int64(0), zeroBound)

	allowZero = "deny"
	deniedZeroBound, err := svc.TokenBudgetUpperBound(ctx, "org-1", "llama3", 100, 100)
	require.NoError(t, err)
	assert.Equal(t, int64(1), deniedZeroBound)
}

func TestResolveAliasBudgetModel_CachesAndFollowsFallbacks(t *testing.T) {
	ctx := t.Context()
	repo := storage.NewMemoryRepository()
	orgID := "org-alias"

	cheap := &domain.GlobalModel{
		ID: "openai/cheap", Provider: domain.ProviderOpenAI, ModelName: "cheap",
		PricingStatus: domain.PricingStatusVerified, InputCostMicrosPer1M: 100_000, OutputCostMicrosPer1M: 200_000, MaxOutputTokens: 512,
	}
	expensive := &domain.GlobalModel{
		ID: "openai/expensive", Provider: domain.ProviderOpenAI, ModelName: "expensive",
		PricingStatus: domain.PricingStatusVerified, InputCostMicrosPer1M: 5_000_000, OutputCostMicrosPer1M: 15_000_000, MaxOutputTokens: 4096,
	}
	require.NoError(t, repo.UpsertGlobalModel(ctx, cheap))
	require.NoError(t, repo.UpsertGlobalModel(ctx, expensive))

	require.NoError(t, repo.CreateModelGroup(ctx, &domain.ModelGroup{
		ID: "mg-primary", OrgID: orgID, Alias: "prod-chat", IsActive: true,
		FallbackGroupIDs: []string{"mg-fallback"},
	}))
	require.NoError(t, repo.CreateModelGroup(ctx, &domain.ModelGroup{
		ID: "mg-fallback", OrgID: orgID, Alias: "prod-fallback", IsActive: true,
		FallbackGroupIDs: []string{"mg-primary"}, // cycle must terminate cleanly
	}))
	require.NoError(t, repo.CreateDeployment(ctx, &domain.Deployment{
		ID: "dep-1", ModelGroupID: "mg-primary", GlobalModelID: cheap.ID, Status: domain.DeploymentStatusActive,
	}))
	require.NoError(t, repo.CreateDeployment(ctx, &domain.Deployment{
		ID: "dep-2", ModelGroupID: "mg-fallback", GlobalModelID: expensive.ID, Status: domain.DeploymentStatusActive,
	}))

	svc := admission.NewService(admission.Dependencies{
		Store:        repo,
		Capabilities: func() storage.Capabilities { return storage.ResolveCapabilities(repo) },
	})

	gm, sawUnverified, found := svc.ResolveAliasBudgetModel(ctx, orgID, "prod-chat")
	require.True(t, found)
	assert.False(t, sawUnverified)
	require.NotNil(t, gm)
	assert.Equal(t, int64(5_000_000), gm.InputCostMicrosPer1M)
	assert.Equal(t, int64(15_000_000), gm.OutputCostMicrosPer1M)
	assert.Equal(t, 4096, gm.MaxOutputTokens)

	beforeHits := svc.Stats().AliasCacheHits.Load()
	gm2, _, found2 := svc.ResolveAliasBudgetModel(ctx, orgID, "prod-chat")
	require.True(t, found2)
	assert.Equal(t, gm.OutputCostMicrosPer1M, gm2.OutputCostMicrosPer1M)
	assert.Greater(t, svc.Stats().AliasCacheHits.Load(), beforeHits)

	svc.ClearAliasBudgetCache()
	beforeRes := svc.Stats().AliasResolutions.Load()
	_, _, _ = svc.ResolveAliasBudgetModel(ctx, orgID, "prod-chat")
	assert.Greater(t, svc.Stats().AliasResolutions.Load(), beforeRes)
}

func TestSettleQuotaOnReturn_PreDispatchCancelsAndPostDispatchReconciles(t *testing.T) {
	svc := admission.NewService(admission.Dependencies{})

	// 1. No provider attempt dispatched -> cancels quota.
	var canceled bool
	p1 := &admission.PostDispatchSettlement{
		ReleaseUsage: func(int, int, int64) { t.Fatal("must not reconcile when no attempt dispatched") },
		CancelQuota:  func() { canceled = true },
	}
	svc.SettleQuotaOnReturn(p1)
	assert.True(t, canceled)

	// 2. Provider attempted with partial stream usage + extra hedged attempt -> reconciles combined safe micro-dollars.
	gm := &domain.GlobalModel{
		Provider: domain.ProviderOpenAI, ModelName: "gpt-4.1",
		PricingStatus: domain.PricingStatusVerified, InputCostMicrosPer1M: 1_000_000, OutputCostMicrosPer1M: 2_000_000,
	}
	dep := &domain.Deployment{ID: "dep-1", GlobalModel: gm}
	var gotIn, gotOut int
	var gotCost int64
	p2 := &admission.PostDispatchSettlement{
		IDCtx:                &domain.IdentityContext{OrgID: "org-1"},
		RequestedModel:       "gpt-4.1",
		EstTokens:            50,
		FirstProviderAttempt: func() *domain.Deployment { return dep },
		Meta: &router.ExecutionMeta{
			WinningDeployment: dep,
			AdditionalBillableAttempts: []domain.BillableAttempt{
				{
					DeploymentID: "dep-hedge",
					GlobalModel:  gm,
					Usage:        domain.TokenUsage{PromptTokens: 20, CompletionTokens: 10, TotalTokens: 30},
				},
			},
		},
		ReleaseUsage: func(in, out int, cost int64) {
			gotIn, gotOut, gotCost = in, out, cost
		},
	}
	p2.RecordOutputChunk(&domain.CanonicalStreamChunk{
		Choices: []domain.CanonicalStreamChoice{{Delta: domain.CanonicalStreamDelta{Content: "hello world!"}}},
	})
	svc.SettleQuotaOnReturn(p2)
	assert.Equal(t, 70, gotIn)
	assert.Equal(t, 13, gotOut) // 12 runes -> 3 tokens + 10 from hedge
	assert.Positive(t, gotCost)
}

func TestProtocolAdmission_DisabledA2AReturnsNotImplemented(t *testing.T) {
	svc := admission.NewService(admission.Dependencies{
		ConfigFunc: func() admission.Config { return admission.Config{A2AEnabled: false} },
	})
	pa := svc.ProtocolAdmission()

	_, err := pa.AuthenticateA2A(t.Context(), http.Header{}, http.MethodPost)
	var gwErr *domain.GatewayError
	require.ErrorAs(t, err, &gwErr)
	assert.Equal(t, http.StatusNotImplemented, gwErr.StatusCode)
	assert.Equal(t, "a2a_disabled", gwErr.Code)

	_, err = pa.AuthorizeAndAcquireA2A(t.Context(), &domain.IdentityContext{OrgID: "org-1"}, a2a.AdmissionRequest{})
	require.ErrorAs(t, err, &gwErr)
	assert.Equal(t, http.StatusNotImplemented, gwErr.StatusCode)
}

func TestRejectBudgetedUnsupportedAndHeaders(t *testing.T) {
	stats := &admission.BudgetLookupStats{}
	rec := httptest.NewRecorder()
	assert.True(t, admission.RejectBudgetedUnsupported(rec, &domain.IdentityContext{KeyMaxBudgetMicros: 100}, stats))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, uint64(1), stats.BudgetedChecks.Load())

	assert.False(t, admission.RejectBudgetedUnsupported(httptest.NewRecorder(), &domain.IdentityContext{}))

	rec2 := httptest.NewRecorder()
	admission.ApplyBudgetPolicyHeaders(rec2, "gpt-4o", admission.BudgetPolicyAcquisition{
		EffectiveModel:  "gpt-4o-mini",
		Throttled:       true,
		FallbackApplied: true,
	})
	assert.Equal(t, "true", rec2.Header().Get("X-Gateway-Budget-Throttled"))
	assert.Equal(t, "gpt-4o-mini", rec2.Header().Get("X-Gateway-Budget-Fallback"))
	assert.Equal(t, "gpt-4o", rec2.Header().Get("X-Gateway-Original-Model"))

	// Stream accounting tracker heartbeat throttling.
	repo := storage.NewMemoryRepository()
	base := time.Now().UTC().Add(-time.Hour)
	sess := &domain.StreamAccountingSession{
		RequestID: "req-hb", OrgID: "org-hb", Endpoint: "/v1/chat/completions", RequestedModel: "m", SettlementID: "s-hb",
	}
	require.NoError(t, repo.StartStreamAccounting(context.Background(), sess))
	require.NoError(t, repo.TouchStreamAccountingSession(context.Background(), sess.RequestID, base))

	svc := admission.NewService(admission.Dependencies{Store: repo})
	tr := admission.NewStreamAccountingTracker(svc, repo, sess, base, 30*time.Second, func() time.Time { return base.Add(31 * time.Second) })
	tr.Heartbeat()
	stored, err := repo.GetStreamAccounting(context.Background(), sess.RequestID)
	require.NoError(t, err)
	assert.True(t, stored.UpdatedAt.After(base))
}
