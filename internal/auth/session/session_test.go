package session_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth/session"
	"github.com/goroute-ai/ai-gateway-go/internal/auth/vault"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestManager_IssueVerifyReWrapAndCSRF(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	repo := storage.NewMemoryRepository()
	now := time.Date(2027, 1, 15, 10, 0, 0, 0, time.UTC)

	v1, err := vault.NewVault(strings.Repeat("11", 32))
	if err != nil {
		t.Fatalf("NewVault v1: %v", err)
	}
	v2, err := vault.NewVault(strings.Repeat("22", 32))
	if err != nil {
		t.Fatalf("NewVault v2: %v", err)
	}

	sm := session.NewManager(nil, nil, session.DeriveSecret("", "master-enc-key", ""), time.Hour)
	sm.SetNowFunc(func() time.Time { return now })
	sm.SetVault(v1)

	issued, err := sm.IssueSessionWithOIDC(ctx, "usr-1", "org-1", "", "okta", "raw-oidc-id-token", domain.OperatorRoleOrgAdmin)
	if err != nil {
		t.Fatalf("IssueSessionWithOIDC: %v", err)
	}
	if !session.IsTokenAudience(issued.Token) {
		t.Fatal("expected IsTokenAudience true")
	}

	claims, sess, err := sm.VerifySession(ctx, issued.Token)
	if err != nil {
		t.Fatalf("VerifySession: %v", err)
	}
	if claims.Subject != "usr-1" || sess.ID != claims.JTI {
		t.Fatalf("unexpected verified session: claims=%+v sess=%+v", claims, sess)
	}
	if got := sm.DecryptIDTokenHint(sess); got != "raw-oidc-id-token" {
		t.Fatalf("DecryptIDTokenHint = %q, want raw-oidc-id-token", got)
	}

	rewrapped, err := sm.ReWrapLocalSessions(v1, v2)
	if err != nil || rewrapped != 1 {
		t.Fatalf("ReWrapLocalSessions: count=%d err=%v", rewrapped, err)
	}
	sm.SetVault(v2)
	_, sessAfter, err := sm.VerifySession(ctx, issued.Token)
	if err != nil {
		t.Fatalf("VerifySession after rewrap: %v", err)
	}
	if got := sm.DecryptIDTokenHint(sessAfter); got != "raw-oidc-id-token" {
		t.Fatalf("DecryptIDTokenHint after rewrap = %q, want raw-oidc-id-token", got)
	}

	req := httptest.NewRequest(http.MethodPost, "/admin/v1/keys", nil)
	op := &domain.OperatorContext{CSRFToken: issued.CSRFToken}
	if err := session.ValidateCSRF(req, op); err == nil {
		t.Fatal("expected missing CSRF header to fail closed")
	}
	req.Header.Set(session.CSRFHeaderName, issued.CSRFToken)
	if err := session.ValidateCSRF(req, op); err != nil {
		t.Fatalf("expected valid CSRF header to pass: %v", err)
	}

	if err := sm.RevokeSession(ctx, claims.JTI, issued.ExpiresAt); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if _, _, err := sm.VerifySession(ctx, issued.Token); err == nil {
		t.Fatal("expected revoked session to fail verification")
	}

	_ = repo
}
