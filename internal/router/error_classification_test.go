package router_test

import (
	"context"
	"errors"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type failingRoutingRepo struct {
	storage.Repository
	err error
}

func (f *failingRoutingRepo) GetModelGroupByAlias(context.Context, string, string) (*domain.ModelGroup, error) {
	return nil, f.err
}

func (f *failingRoutingRepo) ListModelGroups(context.Context, string) ([]*domain.ModelGroup, error) {
	return nil, f.err
}

func TestResolveExplicitModelMapsStorageFailureTo503(t *testing.T) {
	repo := &failingRoutingRepo{
		Repository: storage.NewMemoryRepository(),
		err:        errors.New("connection refused"),
	}
	ir := router.NewIntelligentRouter(repo, config.Default().Router)

	_, err := ir.ResolveExplicitModel(context.Background(), "org-1", "missing-model")
	var gwErr *domain.GatewayError
	if !errors.As(err, &gwErr) {
		t.Fatalf("expected GatewayError, got %v", err)
	}
	if gwErr.StatusCode != 503 {
		t.Fatalf("expected 503 for storage failure, got %d", gwErr.StatusCode)
	}
}

func TestResolveExplicitModelReturns404ForMissingModel(t *testing.T) {
	ir := router.NewIntelligentRouter(storage.NewMemoryRepository(), config.Default().Router)

	_, err := ir.ResolveExplicitModel(context.Background(), "org-1", "missing-model")
	var gwErr *domain.GatewayError
	if !errors.As(err, &gwErr) {
		t.Fatalf("expected GatewayError, got %v", err)
	}
	if gwErr.StatusCode != 404 || gwErr.Code != "model_not_found" {
		t.Fatalf("expected 404 model_not_found, got %d %q", gwErr.StatusCode, gwErr.Code)
	}
}

func TestResolveGroupMapsStorageFailureTo503(t *testing.T) {
	repo := &failingRoutingRepo{
		Repository: storage.NewMemoryRepository(),
		err:        errors.New("connection refused"),
	}
	ir := router.NewIntelligentRouter(repo, config.Default().Router)

	_, err := ir.ResolveGroup(context.Background(), "org-1", &domain.CanonicalChatRequest{Model: "missing-model"})
	var gwErr *domain.GatewayError
	if !errors.As(err, &gwErr) {
		t.Fatalf("expected GatewayError, got %v", err)
	}
	if gwErr.StatusCode != 503 {
		t.Fatalf("expected 503 for storage failure, got %d", gwErr.StatusCode)
	}
}
