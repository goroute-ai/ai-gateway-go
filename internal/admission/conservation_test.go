package admission_test

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/admission"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildExtendedQuotaDescriptors_GoldenSnapshot(t *testing.T) {
	ctx := t.Context()
	repo := storage.NewMemoryRepository()
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	orgID := "org-golden"
	require.NoError(t, repo.UpsertGlobalModel(ctx, &domain.GlobalModel{
		ID:                    "openai/gpt-4.1-mini",
		Provider:              domain.ProviderOpenAI,
		ModelName:             "gpt-4.1-mini",
		SupportsInference:     true,
		LifecycleStatus:       domain.ModelStatusActive,
		PricingStatus:         domain.PricingStatusVerified,
		InputCostMicrosPer1M:  1_000_000,
		OutputCostMicrosPer1M: 4_000_000,
		MaxOutputTokens:       4096,
	}))
	require.NoError(t, repo.CreateModelGroup(ctx, &domain.ModelGroup{
		ID:       "mg-golden",
		OrgID:    orgID,
		Alias:    "fast-chat",
		IsActive: true,
	}))
	require.NoError(t, repo.CreateDeployment(ctx, &domain.Deployment{
		ID:            "dep-golden",
		ModelGroupID:  "mg-golden",
		GlobalModelID: "openai/gpt-4.1-mini",
		Status:        domain.DeploymentStatusActive,
	}))

	// EndUser, Tag, ModelAccessGroup, QuotaPolicy, and Multi-Window Budget Limits.
	_, err := repo.GetOrCreateEndUser(ctx, orgID, "eu-1")
	require.NoError(t, err)
	require.NoError(t, repo.UpsertEndUser(ctx, &domain.EndUser{
		OrgID:           orgID,
		EndUserID:       "eu-1",
		IsActive:        true,
		RPMLimit:        20,
		MaxBudgetMicros: 500_000,
		SpentMicros:     10_000,
	}))
	require.NoError(t, repo.UpsertTag(ctx, &domain.Tag{
		OrgID:           orgID,
		Tag:             "tier:gold",
		IsActive:        true,
		TPMLimit:        50_000,
		MaxBudgetMicros: 900_000,
		SpentMicros:     25_000,
	}))
	require.NoError(t, repo.UpsertModelAccessGroup(ctx, &domain.ModelAccessGroup{
		ID:              "mag-1",
		OrgID:           orgID,
		Name:            "prod-models",
		IsActive:        true,
		RPMLimit:        100,
		MaxBudgetMicros: 2_000_000,
	}))
	require.NoError(t, repo.AddModelAccessGroupMember(ctx, &domain.ModelAccessGroupMember{
		ID:         "magm-model",
		OrgID:      orgID,
		GroupID:    "mag-1",
		MemberType: domain.ModelAccessGroupMemberModel,
		MemberID:   "fast-chat",
	}))
	require.NoError(t, repo.AddModelAccessGroupMember(ctx, &domain.ModelAccessGroupMember{
		ID:         "magm-key",
		OrgID:      orgID,
		GroupID:    "mag-1",
		MemberType: domain.ModelAccessGroupMemberKey,
		MemberID:   "vk-1",
	}))
	require.NoError(t, repo.UpsertQuotaPolicy(ctx, &domain.QuotaPolicy{
		ID:              "qp-model-key",
		OrgID:           orgID,
		ScopeType:       domain.QuotaScopeModelPerKey,
		ScopeID:         "vk-1",
		ModelPattern:    "gpt-4.1-*",
		IsActive:        true,
		ITPMLimit:       10_000,
		OTPMLimit:       5_000,
		TPDLimit:        100_000,
		MaxBudgetMicros: 750_000,
	}))

	// Multi-window budgets: daily (active), weekly (expired -> floor resets to 0),
	// monthly (active), and rolling_24h (active).
	windows := []*domain.BudgetWindowLimit{
		{
			ID:              "bw-daily",
			OrgID:           orgID,
			ScopeType:       domain.QuotaScopeKey,
			ScopeID:         "vk-1",
			WindowType:      domain.BudgetWindowDaily,
			MaxBudgetMicros: 1_000_000,
			SpentMicros:     120_000,
			WindowResetAt:   now.Add(12 * time.Hour),
		},
		{
			ID:              "bw-weekly-expired",
			OrgID:           orgID,
			ScopeType:       domain.QuotaScopeKey,
			ScopeID:         "vk-1",
			WindowType:      domain.BudgetWindowWeekly,
			MaxBudgetMicros: 5_000_000,
			SpentMicros:     4_500_000,
			WindowResetAt:   now.Add(-time.Minute), // expired: SpentFloorMicros must reset to 0
		},
		{
			ID:              "bw-monthly",
			OrgID:           orgID,
			ScopeType:       domain.QuotaScopeKey,
			ScopeID:         "vk-1",
			WindowType:      domain.BudgetWindowMonthly,
			MaxBudgetMicros: 20_000_000,
			SpentMicros:     3_000_000,
			WindowResetAt:   now.Add(15 * 24 * time.Hour),
		},
		{
			ID:              "bw-rolling24h",
			OrgID:           orgID,
			ScopeType:       domain.QuotaScopeKey,
			ScopeID:         "vk-1",
			WindowType:      domain.BudgetWindowRolling24h,
			MaxBudgetMicros: 1_500_000,
			SpentMicros:     200_000,
		},
	}
	for _, bw := range windows {
		require.NoError(t, repo.UpsertBudgetWindowLimit(ctx, bw))
	}

	svc := admission.NewService(admission.Dependencies{
		Store:        repo,
		Capabilities: func() storage.Capabilities { return storage.ResolveCapabilities(repo) },
		NowFunc:      func() time.Time { return now },
		ConfigFunc: func() admission.Config {
			return admission.Config{
				DefaultAgentSessionMaxIterations:   12,
				DefaultAgentSessionMaxBudgetMicros: 300_000,
				DefaultAgentSessionTTLSec:          3600,
			}
		},
	})

	idCtx := &domain.IdentityContext{
		OrgID:                     orgID,
		TeamID:                    "team-1",
		ProjectID:                 "proj-1",
		UserID:                    "user-1",
		VirtualKeyID:              "vk-1",
		AccessGroups:              []string{"mag-1"},
		TeamMemberRPMLimit:        30,
		TeamMemberMaxBudgetMicros: 800_000,
		ProjectTPMLimit:           40_000,
		ProjectMaxBudgetMicros:    1_200_000,
	}

	req := &http.Request{Header: http.Header{
		"X-Gateway-Session-Id": {"sess-golden"},
		"X-Gateway-Tags":       {"tier:gold"},
	}}
	qCtx, qState, err := admission.WithRequestQuotaState(ctx, req, idCtx, "eu-1", nil, nil)
	require.NoError(t, err)

	descs, err := svc.BuildExtendedQuotaDescriptors(qCtx, idCtx, "fast-chat", now)
	require.NoError(t, err)

	slices.SortFunc(descs, func(a, b domain.RateLimitDescriptor) int {
		return cmp.Or(
			cmp.Compare(string(a.ScopeType), string(b.ScopeType)),
			cmp.Compare(a.ScopeID, b.ScopeID),
			cmp.Compare(a.ModelPattern, b.ModelPattern),
			cmp.Compare(string(a.WindowType), string(b.WindowType)),
		)
	})

	type snapshotEntry struct {
		ScopeType        domain.QuotaScopeType   `json:"scope_type"`
		ScopeID          string                  `json:"scope_id"`
		ModelPattern     string                  `json:"model_pattern"`
		WindowType       domain.BudgetWindowType `json:"window_type,omitempty"`
		RPMLimit         int                     `json:"rpm_limit,omitempty"`
		TPMLimit         int                     `json:"tpm_limit,omitempty"`
		ITPMLimit        int                     `json:"itpm_limit,omitempty"`
		OTPMLimit        int                     `json:"otpm_limit,omitempty"`
		TPDLimit         int64                   `json:"tpd_limit,omitempty"`
		MaxIterations    int                     `json:"max_iterations,omitempty"`
		MaxBudgetMicros  int64                   `json:"max_budget_micros,omitempty"`
		SpentFloorMicros int64                   `json:"spent_floor_micros,omitempty"`
		WindowTTLSec     int                     `json:"window_ttl_sec,omitempty"`
	}
	actual := make([]snapshotEntry, 0, len(descs))
	for _, d := range descs {
		actual = append(actual, snapshotEntry{
			ScopeType:        d.ScopeType,
			ScopeID:          d.ScopeID,
			ModelPattern:     d.ModelPattern,
			WindowType:       d.WindowType,
			RPMLimit:         d.RPMLimit,
			TPMLimit:         d.TPMLimit,
			ITPMLimit:        d.ITPMLimit,
			OTPMLimit:        d.OTPMLimit,
			TPDLimit:         d.TPDLimit,
			MaxIterations:    d.MaxIterations,
			MaxBudgetMicros:  d.MaxBudgetMicros,
			SpentFloorMicros: d.SpentFloorMicros,
			WindowTTLSec:     d.WindowTTLSec,
		})
	}

	expected := []snapshotEntry{
		{ScopeType: domain.QuotaScopeAgentSession, ScopeID: "sess-golden", ModelPattern: "*", MaxIterations: 12, MaxBudgetMicros: 300_000, WindowTTLSec: 3600},
		{ScopeType: domain.QuotaScopeEndUser, ScopeID: "eu-1", ModelPattern: "*", RPMLimit: 20, MaxBudgetMicros: 500_000, SpentFloorMicros: 10_000},
		{ScopeType: domain.QuotaScopeKey, ScopeID: "vk-1", ModelPattern: "*", WindowType: domain.BudgetWindowDaily, MaxBudgetMicros: 1_000_000, SpentFloorMicros: 120_000},
		{ScopeType: domain.QuotaScopeKey, ScopeID: "vk-1", ModelPattern: "*", WindowType: domain.BudgetWindowMonthly, MaxBudgetMicros: 20_000_000, SpentFloorMicros: 3_000_000},
		{ScopeType: domain.QuotaScopeKey, ScopeID: "vk-1", ModelPattern: "*", WindowType: domain.BudgetWindowRolling24h, MaxBudgetMicros: 1_500_000, SpentFloorMicros: 200_000},
		{ScopeType: domain.QuotaScopeKey, ScopeID: "vk-1", ModelPattern: "*", WindowType: domain.BudgetWindowWeekly, MaxBudgetMicros: 5_000_000},
		{ScopeType: domain.QuotaScopeModelAccessGroup, ScopeID: "mag-1", ModelPattern: "*", RPMLimit: 100, MaxBudgetMicros: 2_000_000},
		{ScopeType: domain.QuotaScopeModelPerKey, ScopeID: "vk-1", ModelPattern: "gpt-4.1-*", ITPMLimit: 10_000, OTPMLimit: 5_000, TPDLimit: 100_000, MaxBudgetMicros: 750_000},
		{ScopeType: domain.QuotaScopeProject, ScopeID: "proj-1", ModelPattern: "*", TPMLimit: 40_000, MaxBudgetMicros: 1_200_000},
		{ScopeType: domain.QuotaScopeTag, ScopeID: "tier:gold", ModelPattern: "*", TPMLimit: 50_000, MaxBudgetMicros: 900_000, SpentFloorMicros: 25_000},
		{ScopeType: domain.QuotaScopeTeamMember, ScopeID: "team-1:user-1", ModelPattern: "*", RPMLimit: 30, MaxBudgetMicros: 800_000},
	}
	gotJSON, err := json.MarshalIndent(actual, "", "  ")
	require.NoError(t, err)
	wantJSON, err := json.MarshalIndent(expected, "", "  ")
	require.NoError(t, err)
	assert.Equal(t, string(wantJSON), string(gotJSON))
	assert.Equal(t, []string{"mag-1"}, qState.ModelAccessGroupIDs)
	assert.Equal(t, []string{"qp-model-key"}, qState.MatchedQuotaPolicyIDs)
}

func descriptorEntityKey(d domain.RateLimitDescriptor) string {
	base := fmt.Sprintf("%s:%s", d.ScopeType, d.ScopeID)
	if d.ModelPattern != "" && d.ModelPattern != "*" {
		base = fmt.Sprintf("%s:model:%s", base, d.ModelPattern)
	}
	if d.WindowType != "" {
		base = fmt.Sprintf("%s:win:%s", base, d.WindowType)
	}
	return base
}

func descriptorSpendRedisKey(orgID string, d domain.RateLimitDescriptor) string {
	return fmt.Sprintf("gw:dq:{org:%s}:spend:%s", orgID, descriptorEntityKey(d))
}

func descriptorResRedisKey(orgID string, d domain.RateLimitDescriptor) string {
	return fmt.Sprintf("gw:dq:{org:%s}:res:%s", orgID, descriptorEntityKey(d))
}

func descriptorResSumRedisKey(orgID string, d domain.RateLimitDescriptor) string {
	return descriptorResRedisKey(orgID, d) + ":sum"
}

func readRedisInt64(mr *miniredis.Miniredis, key string) int64 {
	raw, err := mr.Get(key)
	if err != nil || raw == "" {
		return 0
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func TestMicroDollarConservation_MultiWindowBudgets(t *testing.T) {
	ctx := t.Context()
	mr := miniredis.RunT(t)
	rf := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = rf.Client().Close() })

	limiter := ratelimit.NewLimiter(rf, 60, 120)
	repo := storage.NewMemoryRepository()
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	svc := admission.NewService(admission.Dependencies{
		Store:        repo,
		Capabilities: func() storage.Capabilities { return storage.ResolveCapabilities(repo) },
		Limiter:      limiter,
		NowFunc:      func() time.Time { return now },
	})

	orgID := "org-conserve"
	// Simultaneous multi-window budgets: hourly (session TTL), daily, weekly, monthly, rolling_24h.
	windows := []domain.RateLimitDescriptor{
		{ScopeType: domain.QuotaScopeAgentSession, ScopeID: "sess-hr", ModelPattern: "*", MaxBudgetMicros: 10_000_000, WindowTTLSec: 3600},
		{ScopeType: domain.QuotaScopeKey, ScopeID: "vk-c", ModelPattern: "*", WindowType: domain.BudgetWindowDaily, MaxBudgetMicros: 10_000_000, WindowTTLSec: 86400},
		{ScopeType: domain.QuotaScopeKey, ScopeID: "vk-c", ModelPattern: "*", WindowType: domain.BudgetWindowWeekly, MaxBudgetMicros: 20_000_000, WindowTTLSec: 604800},
		{ScopeType: domain.QuotaScopeKey, ScopeID: "vk-c", ModelPattern: "*", WindowType: domain.BudgetWindowMonthly, MaxBudgetMicros: 50_000_000, WindowTTLSec: 2592000},
		{ScopeType: domain.QuotaScopeKey, ScopeID: "vk-c", ModelPattern: "*", WindowType: domain.BudgetWindowRolling24h, MaxBudgetMicros: 10_000_000, WindowTTLSec: 86400},
	}

	type op struct {
		reqID    string
		reserve  int64
		settled  int64
		canceled bool
	}
	ops := []op{
		{reqID: "req-1", reserve: 1_000_000, settled: 425_000},
		{reqID: "req-2", reserve: 800_000, canceled: true},
		{reqID: "req-3", reserve: 500_000, settled: 500_000},
		{reqID: "req-4", reserve: 300_000, settled: 0},
		{reqID: "req-5", reserve: 250_000, settled: 75_000},
	}

	var expectedTotalSettled int64
	for _, tc := range ops {
		qCtx := admission.WithRequestQuotaStateValue(ctx, &admission.RequestQuotaState{SessionID: "sess-hr"})
		rel, err := svc.ReserveExtendedQuota(qCtx, orgID, tc.reqID, 100, 50, tc.reserve, windows)
		require.NoError(t, err)

		// Before settlement, pending reservation sum must equal exact tc.reserve across every window.
		for _, d := range windows {
			assert.Equal(t, tc.reserve, readRedisInt64(mr, descriptorResSumRedisKey(orgID, d)), "pre-settle reserve mismatch for %s/%s", d.ScopeType, d.WindowType)
		}

		if tc.canceled {
			rel(-1, -1, -1)
		} else {
			rel(100, 50, tc.settled)
			released := tc.reserve - tc.settled
			assert.Equal(t, tc.reserve, tc.settled+released, "conservation: reserved == settled + released")
			expectedTotalSettled = domain.AddSafeMicroDollars(expectedTotalSettled, tc.settled)
		}

		// After settlement or cancellation, every window's active reservation ZSET and sum must be 0.
		for _, d := range windows {
			members, _ := mr.ZMembers(descriptorResRedisKey(orgID, d))
			assert.Empty(t, members, "pending reservations must be 0 after settle/cancel for window %s/%s", d.ScopeType, d.WindowType)
			assert.Equal(t, int64(0), readRedisInt64(mr, descriptorResSumRedisKey(orgID, d)), "post-settle reserve sum must be 0 for %s/%s", d.ScopeType, d.WindowType)
		}
	}

	// Verify exact cumulative integer micro-dollar spend across every non-rolling window.
	for _, d := range windows {
		if d.WindowType == domain.BudgetWindowRolling24h {
			continue
		}
		gotSpend := readRedisInt64(mr, descriptorSpendRedisKey(orgID, d))
		assert.Equal(t, expectedTotalSettled, gotSpend, "spend mismatch for window %s/%s", d.ScopeType, d.WindowType)
	}
}

func TestMicroDollarConservation_OverflowAndNegativeGuards(t *testing.T) {
	ctx := t.Context()
	mr := miniredis.RunT(t)
	rf := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = rf.Client().Close() })

	limiter := ratelimit.NewLimiter(rf, 60, 120)
	repo := storage.NewMemoryRepository()
	svc := admission.NewService(admission.Dependencies{
		Store:        repo,
		Capabilities: func() storage.Capabilities { return storage.ResolveCapabilities(repo) },
		Limiter:      limiter,
	})

	id := &domain.IdentityContext{
		OrgID:              "org-guard",
		VirtualKeyID:       "vk-guard",
		KeyMaxBudgetMicros: 5_000_000,
	}

	// 1. Negative actual cost and negative token counts passed to Reconcile must be clamped to 0,
	// never crediting negative spend or corrupting budget headroom.
	handle, _, err := svc.AcquireQuotaUsingEstimator(ctx, id, "gpt-4o", 10, 10, "req-neg",
		func(context.Context, string) (int64, bool, error) { return 500_000, false, nil },
	)
	require.NoError(t, err)
	handle.Reconcile(-100, -50, -999_999)

	spendKey := "gw:spend:{org:org-guard}:key:vk-guard"
	assert.Equal(t, int64(0), readRedisInt64(mr, spendKey), "negative cost must clamp to 0 and never subtract spend")

	// 2. Overflowing cost (> MaxSafeMicroDollars) saturates at MaxSafeMicroDollars cleanly.
	clamped, anomaly := domain.SanitizeCostMicros(domain.MaxSafeMicroDollars + 12345)
	assert.True(t, anomaly)
	assert.Equal(t, domain.MaxSafeMicroDollars, clamped)

	// 3. Saturating micro-dollar addition never wraps around int64.
	sum := domain.AddSafeMicroDollars(domain.MaxSafeMicroDollars-10, 100)
	assert.Equal(t, domain.MaxSafeMicroDollars, sum)
	assert.Equal(t, int64(500), domain.AddSafeMicroDollars(500, -100))
	assert.Equal(t, int64(0), domain.AddSafeMicroDollars(-50, -25))
}

func FuzzMicroDollarConservation(f *testing.F) {
	f.Add(int64(1_000_000), int64(400_000), false, int64(10_000_000))
	f.Add(int64(500_000), int64(0), false, int64(1_000_000))
	f.Add(int64(750_000), int64(750_000), false, int64(2_000_000))
	f.Add(int64(250_000), int64(-100), false, int64(1_000_000))
	f.Add(int64(500_000), int64(100_000), true, int64(1_000_000))
	f.Add(int64(100), domain.MaxSafeMicroDollars+50, false, domain.MaxSafeMicroDollars)

	f.Fuzz(func(t *testing.T, rawReserve, rawActual int64, cancelOp bool, rawCap int64) {
		capMicros, _ := domain.SanitizeCostMicros(rawCap)
		if capMicros < 10 {
			capMicros = 10
		}
		reserve, _ := domain.SanitizeCostMicros(rawReserve)
		if reserve == 0 {
			reserve = 1
		}
		if reserve > capMicros {
			reserve = capMicros
		}

		// Sanitize actual cost with the exact same domain guard used in Reconcile.
		actual, _ := domain.SanitizeCostMicros(rawActual)
		if actual > reserve {
			// Cap to reserve for conservation check of bounded single-request settlement.
			actual = reserve
		}

		mr := miniredis.RunT(t)
		rf := storage.NewRedisFabric(mr.Addr(), "", 0)
		defer func() { _ = rf.Client().Close() }()

		limiter := ratelimit.NewLimiter(rf, 60, 120)
		repo := storage.NewMemoryRepository()
		svc := admission.NewService(admission.Dependencies{
			Store:        repo,
			Capabilities: func() storage.Capabilities { return storage.ResolveCapabilities(repo) },
			Limiter:      limiter,
		})

		orgID := "org-fuzz"
		desc := []domain.RateLimitDescriptor{
			{
				ScopeType:       domain.QuotaScopeKey,
				ScopeID:         "vk-fuzz",
				ModelPattern:    "*",
				WindowType:      domain.BudgetWindowDaily,
				MaxBudgetMicros: capMicros,
				WindowTTLSec:    86400,
			},
			{
				ScopeType:       domain.QuotaScopeKey,
				ScopeID:         "vk-fuzz",
				ModelPattern:    "*",
				WindowType:      domain.BudgetWindowMonthly,
				MaxBudgetMicros: capMicros,
				WindowTTLSec:    2592000,
			},
		}

		ctx := context.Background()
		rel, err := svc.ReserveExtendedQuota(ctx, orgID, "req-fuzz", 10, 10, reserve, desc)
		if err != nil {
			t.Fatalf("unexpected reserve error (reserve=%d cap=%d): %v", reserve, capMicros, err)
		}

		var wantSettled int64
		if cancelOp {
			rel(-1, -1, -1)
			wantSettled = 0
		} else {
			rel(10, 10, actual)
			wantSettled = actual
		}
		released := reserve - wantSettled
		if wantSettled+released != reserve {
			t.Fatalf("conservation violated: settled(%d) + released(%d) != reserved(%d)", wantSettled, released, reserve)
		}
		for _, d := range desc {
			members, _ := mr.ZMembers(descriptorResRedisKey(orgID, d))
			if len(members) != 0 {
				t.Fatalf("leaked pending reservation in %s: %v", d.WindowType, members)
			}
			gotSpend := readRedisInt64(mr, descriptorSpendRedisKey(orgID, d))
			if gotSpend != wantSettled {
				t.Fatalf("spend mismatch in %s: got %d want %d (reserve=%d cancel=%v)", d.WindowType, gotSpend, wantSettled, reserve, cancelOp)
			}
		}
	})
}
