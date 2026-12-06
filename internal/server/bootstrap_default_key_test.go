package server_test

import (
	"context"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/server"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestBootstrapDefaultVirtualKeyUsesLeastPrivilege(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()

	cfg := defaultTestConfig()
	cfg.Server.Environment = "test"
	cfg.Auth.DefaultVirtualKey = "sdk-bootstrap-default-key-8f2c7a1e5b8d4c6f"
	cfg.Auth.DefaultOrgID = "org_default"

	gw, err := server.New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := gw.Bootstrap(ctx); err != nil {
		t.Fatalf("server.Bootstrap: %v", err)
	}

	key, err := repo.GetVirtualKeyByHash(ctx, auth.HashKey(cfg.Auth.DefaultVirtualKey))
	if err != nil {
		t.Fatalf("lookup bootstrapped default key: %v", err)
	}
	if key == nil {
		t.Fatal("expected bootstrap to create vk_default")
	}
	if key.Role != domain.RoleDeveloper {
		t.Fatalf("expected least-privilege RoleDeveloper, got %q", key.Role)
	}
	if key.KeyType != domain.KeyTypeLLMAPI {
		t.Fatalf("expected KeyTypeLLMAPI, got %q", key.KeyType)
	}
	if key.Role == domain.RoleOrgAdmin {
		t.Fatal("bootstrapped default key must never receive RoleOrgAdmin")
	}
}
