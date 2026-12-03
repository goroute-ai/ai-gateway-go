package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestAuditM17ActiveSSEShutdown(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Environment = "test"
	cfg.Auth.MasterAdminKey = "sk-gw-synthetic-m17-admin"
	cfg.Auth.MasterEncryptionKey = strings.Repeat("a", 64)
	cfg.Auth.SessionSecret = strings.Repeat("s", 32)
	srv, err := New(cfg, storage.NewMemoryRepository(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.StartWorkers(context.Background())
	workersCtx := srv.workersCtx
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}
	if workersCtx == nil || workersCtx.Err() != context.Canceled {
		t.Fatalf("worker/warmup context was not canceled during shutdown: %+v", workersCtx)
	}
}
