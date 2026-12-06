package mcp

import (
	"context"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// ProgressiveDiscoveryStore is the narrow storage contract required by ProgressiveDiscoveryManager.
type ProgressiveDiscoveryStore interface {
	GetMCPServer(ctx context.Context, id string) (*domain.MCPServer, error)
	ListMCPServers(ctx context.Context, orgID string) ([]*domain.MCPServer, error)
	GetMCPTool(ctx context.Context, id string) (*domain.MCPTool, error)
	ListMCPTools(ctx context.Context, serverID string) ([]*domain.MCPTool, error)
}

// HubStore is the narrow storage contract required by Hub.
type HubStore interface {
	ProgressiveDiscoveryStore
	GetMCPServerBySlug(ctx context.Context, orgID, slug string) (*domain.MCPServer, error)
	GetMCPToolsetBySlug(ctx context.Context, orgID, slug string) (*domain.MCPToolset, error)
	GetMCPUserCredential(ctx context.Context, serverID, userID string) (*domain.MCPUserCredential, error)
	RecordAuditLog(ctx context.Context, log *domain.AuditLog) error
}
