package files

import (
	"context"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// Store defines the narrow persistence surface required by the files service.
type Store interface {
	CreateFile(ctx context.Context, f *domain.CanonicalFile) error
	ListFiles(ctx context.Context, orgID, purpose string) ([]*domain.CanonicalFile, error)
	GetFile(ctx context.Context, orgID, id string) (*domain.CanonicalFile, error)
	DeleteFile(ctx context.Context, orgID, id string) error
	ListBatches(ctx context.Context, orgID string, limit int) ([]*domain.CanonicalBatch, error)
}
