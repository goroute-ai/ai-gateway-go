package auth

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type ctxAwareRBACRepo struct {
	*storage.MemoryRepository
	magListCalls   atomic.Int32
	quotaListCalls atomic.Int32
	getTeamCalls   atomic.Int32
}

func (r *ctxAwareRBACRepo) ListModelAccessGroups(ctx context.Context, filter storage.ModelAccessGroupFilter) ([]*domain.ModelAccessGroup, error) {
	r.magListCalls.Add(1)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return r.MemoryRepository.ListModelAccessGroups(ctx, filter)
}

func (r *ctxAwareRBACRepo) ListQuotaPolicies(ctx context.Context, filter storage.QuotaPolicyFilter) ([]*domain.QuotaPolicy, error) {
	r.quotaListCalls.Add(1)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return r.MemoryRepository.ListQuotaPolicies(ctx, filter)
}

func (r *ctxAwareRBACRepo) GetTeam(ctx context.Context, id string) (*domain.Team, error) {
	r.getTeamCalls.Add(1)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return r.MemoryRepository.GetTeam(ctx, id)
}

func TestRBAC_AuthorizeRequestedModel_CanceledContextFailsClosed(t *testing.T) {
	t.Parallel()

	repo := &ctxAwareRBACRepo{MemoryRepository: storage.NewMemoryRepository()}
	rbac := NewRBACEngine(repo)

	idCtx := &domain.IdentityContext{
		VirtualKeyID: "vk-ctx-1",
		KeyPrefix:    "sk-gw-ctx",
		OrgID:        "org-ctx-1",
	}

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()

	err := rbac.AuthorizeRequestedModel(canceledCtx, idCtx, "gpt-4.1")
	var gwErr *domain.GatewayError
	if !errors.As(err, &gwErr) {
		t.Fatalf("expected *domain.GatewayError on canceled ctx, got %v", err)
	}
	if gwErr.StatusCode != http.StatusServiceUnavailable || gwErr.Code != "model_access_group_unavailable" {
		t.Fatalf("expected 503 model_access_group_unavailable, got status=%d code=%q", gwErr.StatusCode, gwErr.Code)
	}

	if _, evalErr := rbac.AuthorizeRequestedModelWithEval(canceledCtx, idCtx, "gpt-4.1"); !errors.As(evalErr, &gwErr) || gwErr.Code != "model_access_group_unavailable" {
		t.Fatalf("expected AuthorizeRequestedModelWithEval to fail closed on canceled ctx, got %v", evalErr)
	}

	// Nil context is normalized safely without panicking.
	//nolint:staticcheck // intentional nil-context guard verification
	if err := rbac.AuthorizeRequestedModel(nil, idCtx, "gpt-4.1"); err != nil {
		t.Fatalf("expected nil context guard to fall back safely, got %v", err)
	}
}

func TestRBAC_HasDeclaredProjectModelQuota_CanceledContextFailsClosed(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	repo := &ctxAwareRBACRepo{MemoryRepository: storage.NewMemoryRepository()}
	if err := repo.UpsertQuotaPolicy(ctx, &domain.QuotaPolicy{
		ID:           "qp-proj-1",
		OrgID:        "org-ctx-qp",
		ScopeType:    domain.QuotaScopeProject,
		ScopeID:      "proj-ctx-1",
		ModelPattern: "*",
		RPMLimit:     100,
		IsActive:     true,
	}); err != nil {
		t.Fatalf("UpsertQuotaPolicy: %v", err)
	}

	rbac := NewRBACEngine(repo)
	idCtx := &domain.IdentityContext{
		VirtualKeyID:             "vk-qp-1",
		KeyPrefix:                "sk-gw-qp",
		OrgID:                    "org-ctx-qp",
		ProjectID:                "proj-ctx-1",
		ProjectEnforceModelQuota: true,
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	if rbac.hasDeclaredProjectModelQuota(canceledCtx, idCtx, "gpt-4.1") {
		t.Fatal("expected hasDeclaredProjectModelQuota to fail closed on canceled context")
	}
	if !rbac.hasDeclaredProjectModelQuota(ctx, idCtx, "gpt-4.1") {
		t.Fatal("expected hasDeclaredProjectModelQuota to succeed with active context")
	}
}

func TestService_IdentityFromAuthBundle_HonorsCanceledContext(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	repo := &ctxAwareRBACRepo{MemoryRepository: storage.NewMemoryRepository()}
	if err := repo.CreateTeam(ctx, &domain.Team{
		ID:       "team-derived-1",
		OrgID:    "org-bundle-1",
		Name:     "Derived Team",
		IsActive: true,
	}); err != nil {
		t.Fatalf("CreateTeam: %v", err)
	}

	svc := NewService(repo, nil, "master-key", time.Minute, time.Minute)
	vk := &domain.VirtualKey{
		ID:        "vk-bundle-1",
		KeyPrefix: "sk-gw-bndl",
		OrgID:     "org-bundle-1",
		ProjectID: "proj-bundle-1",
		IsActive:  true,
	}
	bundle := &storage.VirtualKeyAuthBundle{
		Key: vk,
		Org: &domain.Organization{
			ID:       "org-bundle-1",
			IsActive: true,
		},
		Project: &domain.Project{
			ID:       "proj-bundle-1",
			OrgID:    "org-bundle-1",
			TeamID:   "team-derived-1",
			IsActive: true,
		},
		// Team is intentionally nil so identityFromAuthBundle must fetch proj.TeamID via s.repo.GetTeam(ctx, ...).
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	_, err := svc.identityFromAuthBundle(canceledCtx, vk, bundle)
	var gwErr *domain.GatewayError
	if !errors.As(err, &gwErr) {
		t.Fatalf("expected *domain.GatewayError on canceled context, got %v", err)
	}
	if gwErr.StatusCode != http.StatusServiceUnavailable || gwErr.Code != "auth_context_canceled" {
		t.Fatalf("expected 503 auth_context_canceled, got status=%d code=%q", gwErr.StatusCode, gwErr.Code)
	}

	gotID, err := svc.identityFromAuthBundle(ctx, vk, bundle)
	if err != nil {
		t.Fatalf("expected identityFromAuthBundle to succeed with live context: %v", err)
	}
	if gotID.TeamID != "team-derived-1" {
		t.Fatalf("expected derived team ID team-derived-1, got %q", gotID.TeamID)
	}
	if repo.getTeamCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 live GetTeam call, got %d", repo.getTeamCalls.Load())
	}
}
