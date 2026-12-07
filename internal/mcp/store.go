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

// AdminStore is the narrow storage contract required by AdminService.
type AdminStore interface {
	CreateMCPServer(ctx context.Context, srv *domain.MCPServer) error
	ListMCPServers(ctx context.Context, orgID string) ([]*domain.MCPServer, error)
	GetMCPServer(ctx context.Context, id string) (*domain.MCPServer, error)
	UpdateMCPServer(ctx context.Context, srv *domain.MCPServer) error
	UpsertMCPTools(ctx context.Context, serverID, orgID string, tools []*domain.MCPTool) error
	GetMCPTool(ctx context.Context, id string) (*domain.MCPTool, error)
	CreateMCPToolset(ctx context.Context, ts *domain.MCPToolset) error
	ListMCPToolsets(ctx context.Context, orgID string) ([]*domain.MCPToolset, error)
	ListUsers(ctx context.Context, orgID string) ([]*domain.User, error)
	GetMCPUserCredential(ctx context.Context, serverID, userID string) (*domain.MCPUserCredential, error)
	SetMCPUserCredential(ctx context.Context, cred *domain.MCPUserCredential) error
}
