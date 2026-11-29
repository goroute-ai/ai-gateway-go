package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestRotateKEK_FailsClosedWhenRedisUnavailable(t *testing.T) {
	ctx := context.Background()
	k1 := strings.Repeat("1", 64)
	k2 := strings.Repeat("2", 64)

	mr := miniredis.RunT(t)
	rf := storage.NewRedisFabric(mr.Addr(), "", 0)
	defer func() { _ = rf.Client().Close() }()

	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "sk-gw-master-kek-test"
	cfg.Auth.MasterEncryptionKey = k1
	cfg.Auth.PreviousMasterEncryptionKeys = []string{k2}

	repo := storage.NewMemoryRepository()
	srv, err := New(cfg, repo, rf, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Shutdown(ctx)

	// Shut down Redis to simulate transient Redis outage during KEK rotation check.
	mr.Close()

	body := `{"new_master_key":"` + k2 + `"}`

	// 1. dry_run returns 200 with verified=false, all_staged=false, check_error populated.
	reqDry := httptest.NewRequest(http.MethodPost, "/admin/v1/security/rotate-kek?dry_run=true", strings.NewReader(body))
	reqDry.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recDry := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recDry, reqDry)
	if recDry.Code != http.StatusOK {
		t.Fatalf("expected 200 on dry_run, got %d %s", recDry.Code, recDry.Body.String())
	}
	var dryResp struct {
		DryRun  bool                  `json:"dry_run"`
		Staging auth.KEKStagingReport `json:"staging"`
	}
	if err := json.Unmarshal(recDry.Body.Bytes(), &dryResp); err != nil {
		t.Fatalf("unmarshal dry_run: %v", err)
	}
	if dryResp.Staging.Verified || dryResp.Staging.AllStaged || dryResp.Staging.CheckError != "replica_heartbeats_unavailable" {
		t.Fatalf("expected unverifiable dry_run report, got %+v", dryResp.Staging)
	}

	// 2. Live rotation without force_unstaged MUST fail closed with 503 kek_staging_unverifiable.
	reqRot := httptest.NewRequest(http.MethodPost, "/admin/v1/security/rotate-kek", strings.NewReader(body))
	reqRot.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recRot := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recRot, reqRot)
	if recRot.Code != http.StatusServiceUnavailable || !strings.Contains(recRot.Body.String(), "kek_staging_unverifiable") {
		t.Fatalf("expected 503 kek_staging_unverifiable, got %d %s", recRot.Code, recRot.Body.String())
	}

	// 3. Explicit force_unstaged=true succeeds and records security.kek.rotate.forced audit entry.
	forceBody := `{"new_master_key":"` + k2 + `","force_unstaged":true}`
	reqForce := httptest.NewRequest(http.MethodPost, "/admin/v1/security/rotate-kek", strings.NewReader(forceBody))
	reqForce.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recForce := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recForce, reqForce)
	if recForce.Code != http.StatusOK {
		t.Fatalf("expected 200 with force_unstaged=true, got %d %s", recForce.Code, recForce.Body.String())
	}
	logs, err := repo.ListAuditLogs(ctx, "", 20)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	foundForced := false
	for _, l := range logs {
		if l.Action == "security.kek.rotate.forced" {
			foundForced = true
			break
		}
	}
	if !foundForced {
		t.Fatalf("expected security.kek.rotate.forced audit log entry, got %+v", logs)
	}
}

func TestBudgetAdmission_ExhaustedKeyAllowsAttestedZeroCostAndFallback(t *testing.T) {
	runCase := func(t *testing.T, admissionMode string) {
		t.Helper()
		ctx := context.Background()
		cfg := config.Default()
		cfg.Auth.MasterAdminKey = "sk-gw-master-zero-budget-test"
		cfg.FinOps.AttestedZeroCostAdmission = admissionMode
		mr := miniredis.RunT(t)
		rf := storage.NewRedisFabric(mr.Addr(), "", 0)
		defer func() { _ = rf.Client().Close() }()

		repo := storage.NewMemoryRepository()
		srv, err := New(cfg, repo, rf, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer srv.Shutdown(ctx)

		stubAdp := &stubToolAdapter{}
		srv.reg.Register(stubAdp)

		_ = repo.CreateOrganization(ctx, &domain.Organization{ID: "org-zero-budget", Name: "Zero Budget Org", IsActive: true})

		paidGM := &domain.GlobalModel{
			ID:                      "openai/gpt-4o-mini",
			Provider:                domain.ProviderOpenAI,
			ModelName:               "gpt-4o-mini",
			PricingStatus:           domain.PricingStatusVerified,
			PricingProvenanceSource: "https://openai.com/api/pricing/",
			InputCostMicrosPer1M:    150000,
			OutputCostMicrosPer1M:   600000,
			MaxOutputTokens:         4096,
			SupportedOperations:     []domain.OperationType{domain.OperationChat},
		}
		freeGM := &domain.GlobalModel{
			ID:                      "openai/free-local-stub",
			Provider:                domain.ProviderOpenAI,
			ModelName:               "free-local-stub",
			PricingStatus:           domain.PricingStatusVerified,
			PricingProvenanceSource: "local-attested-zero",
			InputCostMicrosPer1M:    0,
			OutputCostMicrosPer1M:   0,
			MaxOutputTokens:         4096,
			SupportedOperations:     []domain.OperationType{domain.OperationChat},
		}
		_ = repo.UpsertGlobalModel(ctx, paidGM)
		_ = repo.UpsertGlobalModel(ctx, freeGM)

		// Paid group, free group, and mixed (paid+free) group
		for _, g := range []struct {
			id, alias string
			gms       []*domain.GlobalModel
		}{
			{"mg_paid", "paid-alias", []*domain.GlobalModel{paidGM}},
			{"mg_free", "free-alias", []*domain.GlobalModel{freeGM}},
			{"mg_mixed", "mixed-alias", []*domain.GlobalModel{paidGM, freeGM}},
		} {
			_ = repo.CreateModelGroup(ctx, &domain.ModelGroup{ID: g.id, OrgID: "org-zero-budget", Alias: g.alias, RoutingStrategy: domain.StrategyRoundRobin, IsActive: true})
			for i, gm := range g.gms {
				_ = repo.CreateDeployment(ctx, &domain.Deployment{
					ID:             g.id + "_dep_" + string(rune('a'+i)),
					ModelGroupID:   g.id,
					GlobalModelID:  gm.ID,
					DeploymentName: gm.ModelName,
					Status:         domain.DeploymentStatusActive,
					GlobalModel:    gm,
				})
			}
		}

		// Exhausted virtual key: MaxBudgetMicros == SpentMicros == 100 (remaining == 0), RPMLimit == 2.
		rawVK := "sk-gw-zero-exhausted-key-123456"
		_ = repo.CreateVirtualKey(ctx, &domain.VirtualKey{
			ID:               "vk-zero-budget",
			OrgID:            "org-zero-budget",
			KeyHash:          auth.HashKey(rawVK),
			KeyPrefix:        "sk-gw-zero-",
			AllowedModels:    []string{"*"},
			AllowedEndpoints: []string{"*"},
			MaxBudgetMicros:  100,
			SpentMicros:      100,
			RPMLimit:         2,
			BudgetFallbacks: map[string][]string{
				"paid-alias": {"free-alias"},
			},
			IsActive:  true,
			CreatedAt: time.Now().UTC(),
		})
		// Also attach a rolling_24h budget window limit that is already exhausted (100/100).
		_ = repo.UpsertBudgetWindowLimit(ctx, &domain.BudgetWindowLimit{
			ID:              "bw-zero-budget",
			OrgID:           "org-zero-budget",
			ScopeType:       domain.QuotaScopeKey,
			ScopeID:         "vk-zero-budget",
			WindowType:      domain.BudgetWindowRolling24h,
			MaxBudgetMicros: 100,
			SpentMicros:     100,
		})

		call := func(model string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"`+model+`","messages":[{"role":"user","content":"hi"}],"max_tokens":16}`))
			req.Header.Set("Authorization", "Bearer "+rawVK)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			return rec
		}

		// 1. Mixed alias (contains a paid deployment) MUST stay budgeted and fail 429 even when allow is set.
		if recMixed := call("mixed-alias"); recMixed.Code != http.StatusTooManyRequests {
			t.Fatalf("[%s] expected 429 on mixed paid+free alias for exhausted key, got %d %s", admissionMode, recMixed.Code, recMixed.Body.String())
		}

		if admissionMode == "deny" {
			if recFree := call("free-alias"); recFree.Code != http.StatusTooManyRequests {
				t.Fatalf("[deny] expected 429 on free-alias for exhausted key, got %d %s", recFree.Code, recFree.Body.String())
			}
			return
		}

		// 2. Direct call to attested $0 model succeeds despite remaining == 0 (RPM 1/2).
		recFree := call("free-alias")
		if recFree.Code != http.StatusOK {
			t.Fatalf("[allow] expected 200 on free-alias for exhausted key, got %d %s", recFree.Code, recFree.Body.String())
		}

		// 3. Call to paid-alias falls back to free-alias via budget_fallbacks despite remaining == 0 (RPM 2/2).
		recFB := call("paid-alias")
		if recFB.Code != http.StatusOK || recFB.Header().Get("X-Gateway-Budget-Fallback") != "free-alias" {
			t.Fatalf("[allow] expected 200 + X-Gateway-Budget-Fallback=free-alias, got %d fb=%q body=%s", recFB.Code, recFB.Header().Get("X-Gateway-Budget-Fallback"), recFB.Body.String())
		}

		// 4. RPM limit (2) MUST still be enforced on the 3rd free call -> 429.
		recRPM := call("free-alias")
		if recRPM.Code != http.StatusTooManyRequests {
			t.Fatalf("[allow] expected 429 RPM exceeded on 3rd free call, got %d %s", recRPM.Code, recRPM.Body.String())
		}
	}

	t.Run("allow", func(t *testing.T) { runCase(t, "allow") })
	t.Run("deny", func(t *testing.T) { runCase(t, "deny") })
}

func TestAdminOptionalJSON_KeyRotateAndCacheInvalidateStrictDecode(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "sk-gw-master-opt-decode-test"
	repo := storage.NewMemoryRepository()
	srv, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Shutdown(ctx)

	_ = repo.CreateOrganization(ctx, &domain.Organization{ID: "org-opt-decode", Name: "Optional Decode Org", IsActive: true})
	rawVK := "sk-gw-opt-rotate-key-123456"
	_ = repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:        "vk-opt-decode",
		OrgID:     "org-opt-decode",
		KeyHash:   auth.HashKey(rawVK),
		KeyPrefix: "sk-gw-opt-",
		IsActive:  true,
		CreatedAt: time.Now().UTC(),
	})

	// 1. Typo in grace_period_seconds MUST be rejected with 400 unknown_field (and suggestion when distance <= 2).
	reqTypo := httptest.NewRequest(http.MethodPost, "/admin/v1/keys/vk-opt-decode/rotate", strings.NewReader(`{"grace_period_sec":300}`))
	reqTypo.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recTypo := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recTypo, reqTypo)
	if recTypo.Code != http.StatusBadRequest || !strings.Contains(recTypo.Body.String(), "unknown_field") {
		t.Fatalf("expected 400 unknown_field on grace_period_sec, got %d %s", recTypo.Code, recTypo.Body.String())
	}
	reqTypoClose := httptest.NewRequest(http.MethodPost, "/admin/v1/keys/vk-opt-decode/rotate", strings.NewReader(`{"grace_period_second":300}`))
	reqTypoClose.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recTypoClose := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recTypoClose, reqTypoClose)
	if recTypoClose.Code != http.StatusBadRequest || !strings.Contains(recTypoClose.Body.String(), "grace_period_seconds") {
		t.Fatalf("expected 400 unknown_field suggesting grace_period_seconds, got %d %s", recTypoClose.Code, recTypoClose.Body.String())
	}

	// 2. Oversized body (>2 MiB) MUST return 413 request_body_too_large.
	huge := `{"org_id":"` + strings.Repeat("x", maxAdminRequestBodyBytes+10) + `"}`
	reqHuge := httptest.NewRequest(http.MethodPost, "/admin/v1/keys/vk-opt-decode/rotate", strings.NewReader(huge))
	reqHuge.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recHuge := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recHuge, reqHuge)
	if recHuge.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 request_body_too_large, got %d %s", recHuge.Code, recHuge.Body.String())
	}

	// 3. Empty body rotation still succeeds (200 OK).
	reqEmpty := httptest.NewRequest(http.MethodPost, "/admin/v1/keys/vk-opt-decode/rotate", nil)
	reqEmpty.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recEmpty := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusOK {
		t.Fatalf("expected 200 on empty-body rotate, got %d %s", recEmpty.Code, recEmpty.Body.String())
	}

	// 4. Valid grace_period_seconds succeeds (200 OK).
	reqGrace := httptest.NewRequest(http.MethodPost, "/admin/v1/keys/vk-opt-decode/rotate", strings.NewReader(`{"grace_period_seconds":60}`))
	reqGrace.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recGrace := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recGrace, reqGrace)
	if recGrace.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid grace_period_seconds rotate, got %d %s", recGrace.Code, recGrace.Body.String())
	}

	// 5. Cache invalidate: empty body succeeds (200), malformed JSON fails (400).
	reqInvOK := httptest.NewRequest(http.MethodPost, "/admin/v1/cache/invalidate", nil)
	reqInvOK.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recInvOK := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recInvOK, reqInvOK)
	if recInvOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on empty-body cache invalidate, got %d %s", recInvOK.Code, recInvOK.Body.String())
	}
	reqInvBad := httptest.NewRequest(http.MethodPost, "/admin/v1/cache/invalidate", strings.NewReader(`{not-json`))
	reqInvBad.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	recInvBad := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recInvBad, reqInvBad)
	if recInvBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed cache invalidate JSON, got %d %s", recInvBad.Code, recInvBad.Body.String())
	}
}
