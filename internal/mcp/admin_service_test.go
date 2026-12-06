package mcp

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestAdminServiceServerToolsetAndCredentialLifecycle(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	vault, err := auth.NewVault("mcp-admin-test-master-secret-32b")
	if err != nil {
		t.Fatalf("NewVault failed: %v", err)
	}

	user := &domain.User{
		ID:       "usr_mcp_1",
		OrgID:    "org_default",
		Email:    "dev@example.com",
		Role:     domain.RoleDeveloper,
		IsActive: true,
	}
	if err := repo.CreateUser(ctx, user); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	svc := NewAdminService(AdminServiceDeps{
		Store:        repo,
		Vault:        vault,
		DefaultOrgID: "org_default",
		RedactHeaders: func(h map[string]string) map[string]string {
			out := make(map[string]string, len(h))
			for k := range h {
				out[k] = "[REDACTED]"
			}
			return out
		},
	})

	allowAll := func(orgID string, _ bool) (*domain.OperatorContext, error) {
		return &domain.OperatorContext{
			ActorID: "admin_1",
			Role:    domain.OperatorRolePlatformAdmin,
			OrgID:   orgID,
		}, nil
	}

	srv, err := svc.CreateServer(ctx, CreateServerInput{
		Name:          "Tools Server",
		Slug:          "tools-srv",
		EndpointURL:   "https://mcp.example.com/rpc",
		AuthType:      "static",
		AuthSecret:    "synthetic-static-secret",
		StaticHeaders: map[string]string{"X-Api-Key": "synthetic-header-val"},
	}, allowAll)
	if err != nil {
		t.Fatalf("CreateServer failed: %v", err)
	}
	if srv.StaticHeaders["X-Api-Key"] != "[REDACTED]" {
		t.Fatalf("expected redacted static headers, got %+v", srv.StaticHeaders)
	}

	if _, err := svc.CreateServer(ctx, CreateServerInput{
		Name:        "Duplicate",
		Slug:        "tools-srv",
		EndpointURL: "https://mcp.example.com/rpc",
	}, allowAll); err == nil {
		t.Fatalf("expected conflict error")
	} else if gwErr, ok := errors.AsType[*domain.GatewayError](err); !ok || gwErr.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 conflict, got %v", err)
	}

	listed, err := svc.ListServers(ctx, "", allowAll)
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListServers failed: len=%d err=%v", len(listed), err)
	}

	newName := "Tools Server V2"
	updated, err := svc.UpdateServer(ctx, srv.ID, UpdateServerInput{Name: &newName}, allowAll)
	if err != nil || updated.Name != newName {
		t.Fatalf("UpdateServer failed: updated=%v err=%v", updated, err)
	}

	cred, err := svc.SetUserCredential(ctx, SetUserCredentialInput{
		ServerID: srv.ID,
		UserID:   user.ID,
		Token:    "synthetic-byok-token",
	}, allowAll)
	if err != nil || cred.ID == "" {
		t.Fatalf("SetUserCredential failed: cred=%v err=%v", cred, err)
	}

	ts, err := svc.CreateToolset(ctx, CreateToolsetInput{
		Name: "Default Set",
		Slug: "default-set",
	}, allowAll)
	if err != nil || ts.ID == "" {
		t.Fatalf("CreateToolset failed: ts=%v err=%v", ts, err)
	}
}
