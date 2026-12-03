package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestAdminControlPlaneMiddleware_EnforcesVirtualKeyEndpointAllowlist(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	if err := repo.CreateOrganization(ctx, &domain.Organization{ID: "org_1", Name: "Org 1", IsActive: true}); err != nil {
		t.Fatalf("create org: %v", err)
	}
	if err := repo.CreateUser(ctx, &domain.User{
		ID:       "usr_target",
		OrgID:    "org_1",
		Email:    "target@example.com",
		Role:     domain.RoleOrgAdmin,
		IsActive: true,
	}); err != nil {
		t.Fatalf("create target user: %v", err)
	}
	svc := auth.NewService(repo, nil, "sk-master-test-key-0123456789abcdef", 0, 0)

	narrowAdminKey, err := svc.IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:            "org_1",
		Name:             "narrow-admin",
		Role:             domain.RoleOrgAdmin,
		KeyType:          domain.KeyTypeManagement,
		AllowedEndpoints: []string{"/admin/v1/keys"},
		CanImpersonate:   true,
	})
	if err != nil {
		t.Fatalf("issue narrow admin key: %v", err)
	}

	denyAllAdminKey, err := svc.IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:            "org_1",
		Name:             "deny-all-admin",
		Role:             domain.RoleOrgAdmin,
		KeyType:          domain.KeyTypeManagement,
		AllowedEndpoints: []string{},
	})
	if err != nil {
		t.Fatalf("issue deny-all admin key: %v", err)
	}

	fullMgmtKey, err := svc.IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:   "org_1",
		Name:    "full-mgmt",
		Role:    domain.RoleOrgAdmin,
		KeyType: domain.KeyTypeManagement,
	})
	if err != nil {
		t.Fatalf("issue full mgmt key: %v", err)
	}

	mw := auth.AdminControlPlaneMiddleware(svc)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	cases := []struct {
		name        string
		method      string
		path        string
		token       string
		impersonate string
		wantStatus  int
	}{
		{
			name:       "narrow key allowed on exact permitted admin path",
			method:     http.MethodGet,
			path:       "/admin/v1/keys",
			token:      narrowAdminKey.RawKey,
			wantStatus: http.StatusOK,
		},
		{
			name:       "narrow key denied on excluded admin path",
			method:     http.MethodGet,
			path:       "/admin/v1/organizations",
			token:      narrowAdminKey.RawKey,
			wantStatus: http.StatusForbidden,
		},
		{
			name:        "narrow key cannot widen via impersonation header",
			method:      http.MethodGet,
			path:        "/admin/v1/organizations",
			token:       narrowAdminKey.RawKey,
			impersonate: "usr_target",
			wantStatus:  http.StatusForbidden,
		},
		{
			name:       "narrow key denied on cli complete",
			method:     http.MethodPost,
			path:       "/auth/cli/complete/login_1",
			token:      narrowAdminKey.RawKey,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "narrow key allowed on self-identity /auth/me",
			method:     http.MethodGet,
			path:       "/auth/me",
			token:      narrowAdminKey.RawKey,
			wantStatus: http.StatusOK,
		},
		{
			name:       "full management key allowed on /auth/me for UI unlock",
			method:     http.MethodGet,
			path:       "/auth/me",
			token:      fullMgmtKey.RawKey,
			wantStatus: http.StatusOK,
		},
		{
			name:       "deny-all admin key rejected on /admin/v1/keys",
			method:     http.MethodGet,
			path:       "/admin/v1/keys",
			token:      denyAllAdminKey.RawKey,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "master key remains unrestricted",
			method:     http.MethodGet,
			path:       "/admin/v1/organizations",
			token:      "sk-master-test-key-0123456789abcdef",
			wantStatus: http.StatusOK,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			req.Header.Set("Authorization", "Bearer "+tc.token)
			if tc.impersonate != "" {
				req.Header.Set("X-Gateway-Impersonate-User", tc.impersonate)
			}
			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body: %s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}
}

func TestSelfServiceMiddleware_EnforcesVirtualKeyEndpointAllowlist(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	if err := repo.CreateOrganization(ctx, &domain.Organization{ID: "org_1", Name: "Org 1", IsActive: true}); err != nil {
		t.Fatalf("create org: %v", err)
	}
	if err := repo.CreateUser(ctx, &domain.User{
		ID:       "usr_dev",
		OrgID:    "org_1",
		Email:    "dev@example.com",
		Role:     domain.RoleDeveloper,
		IsActive: true,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	svc := auth.NewService(repo, nil, "sk-master-test-key-0123456789abcdef", 0, 0)

	narrowKey, err := svc.IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:            "org_1",
		UserID:           "usr_dev",
		Name:             "narrow-dev-default",
		Role:             domain.RoleDeveloper,
		KeyType:          domain.KeyTypeDefault,
		AllowedEndpoints: []string{"/v1/models"},
	})
	if err != nil {
		t.Fatalf("issue narrow key: %v", err)
	}

	mw := auth.SelfServiceMiddleware(svc)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/v1/self/keys", nil)
	req.Header.Set("Authorization", "Bearer "+narrowKey.RawKey)
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for narrowed virtual key on /v1/self/keys, got %d (%s)", rec.Code, rec.Body.String())
	}
}
