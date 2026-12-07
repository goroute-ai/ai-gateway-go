package mcp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
)

// Sentinel errors returned when resolving opaque progressive-discovery tool handles.
var (
	ErrHandleNotFound  = errors.New("mcp: opaque tool handle not found or expired")
	ErrStaleToolHandle = errors.New("mcp: stale tool handle (upstream schema changed)")
	ErrInvalidHandle   = errors.New("mcp: invalid tool handle format")
)

// Opaque tool handle formatting, TTL, and Redis key constants.
const (
	HandlePrefix     = "tool_hdl_"
	HandleTTL        = 1 * time.Hour
	RedisHdlPrefix   = "gw:mcp:hdl:"
	maxMemHandleSize = 10000
)

// ToolHandleRecord stores the binding between a 256-bit opaque handle and a verified tool.
type ToolHandleRecord struct {
	Handle     string    `json:"handle"`
	ToolID     string    `json:"tool_id"`
	ServerID   string    `json:"server_id"`
	ServerSlug string    `json:"server_slug"`
	ToolName   string    `json:"tool_name"`
	SchemaHash string    `json:"schema_hash"`
	OrgID      string    `json:"org_id"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// ProgressiveDiscoveryManager manages progressive tool discovery, opaque handle issuance,
// schema verification, and meta-tool execution.
type ProgressiveDiscoveryManager struct {
	repo        ProgressiveDiscoveryStore
	redisFabric *storage.RedisFabric
	rbac        *auth.RBACEngine
	ttl         time.Duration

	mu       sync.RWMutex
	memStore map[string]*ToolHandleRecord
}

// SetRBAC configures the RBAC engine for server-level and tool-level authorization checks.
func (m *ProgressiveDiscoveryManager) SetRBAC(rbac *auth.RBACEngine) {
	m.rbac = rbac
}

// NewProgressiveDiscoveryManager creates a new ProgressiveDiscoveryManager.
func NewProgressiveDiscoveryManager(repo ProgressiveDiscoveryStore, redisFabric *storage.RedisFabric, ttl time.Duration) *ProgressiveDiscoveryManager {
	if ttl <= 0 {
		ttl = HandleTTL
	}
	return &ProgressiveDiscoveryManager{
		repo:        repo,
		redisFabric: redisFabric,
		ttl:         ttl,
		memStore:    make(map[string]*ToolHandleRecord),
	}
}

// GenerateHandle issues a new 256-bit opaque handle for the given tool.
func (m *ProgressiveDiscoveryManager) GenerateHandle(ctx context.Context, tool *domain.MCPTool, serverSlug string) (*ToolHandleRecord, error) {
	if tool == nil {
		return nil, errors.New("mcp: tool cannot be nil")
	}

	rawBytes := make([]byte, 32) // 256 bits of entropy
	if _, err := rand.Read(rawBytes); err != nil {
		return nil, fmt.Errorf("mcp: generate random handle: %w", err)
	}

	hdl := HandlePrefix + hex.EncodeToString(rawBytes)
	now := time.Now().UTC()
	record := &ToolHandleRecord{
		Handle:     hdl,
		ToolID:     tool.ID,
		ServerID:   tool.ServerID,
		ServerSlug: serverSlug,
		ToolName:   tool.Name,
		SchemaHash: tool.ToolDefHash,
		OrgID:      tool.OrgID,
		CreatedAt:  now,
		ExpiresAt:  now.Add(m.ttl),
	}

	recordJSON, _ := json.Marshal(record)

	// Persist to Redis Fabric if available
	if m.redisFabric != nil {
		_, err := m.redisFabric.Execute(func(rdb redis.UniversalClient) (any, error) {
			return rdb.Set(ctx, RedisHdlPrefix+hdl, recordJSON, m.ttl).Result()
		})
		if err == nil {
			return record, nil
		}
	}

	// In-memory fallback with expired-entry cleanup and bounded capacity
	m.mu.Lock()
	nowUTC := time.Now().UTC()
	if len(m.memStore) >= maxMemHandleSize {
		for k, v := range m.memStore {
			if nowUTC.After(v.ExpiresAt) {
				delete(m.memStore, k)
			}
		}
		if len(m.memStore) >= maxMemHandleSize {
			for k := range m.memStore {
				delete(m.memStore, k)
				if len(m.memStore) < maxMemHandleSize {
					break
				}
			}
		}
	}
	m.memStore[hdl] = record
	m.mu.Unlock()

	return record, nil
}

// ResolveHandle resolves an opaque handle and verifies schema freshness against the repository.
func (m *ProgressiveDiscoveryManager) ResolveHandle(ctx context.Context, handle string) (*ToolHandleRecord, *domain.MCPTool, error) {
	handle = strings.TrimSpace(handle)
	if !strings.HasPrefix(handle, HandlePrefix) {
		return nil, nil, ErrInvalidHandle
	}

	var record *ToolHandleRecord

	// 1. Try Redis
	if m.redisFabric != nil {
		rawVal, err := m.redisFabric.Execute(func(rdb redis.UniversalClient) (any, error) {
			return rdb.Get(ctx, RedisHdlPrefix+handle).Result()
		})
		if err == nil {
			if s, ok := rawVal.(string); ok && s != "" {
				var rec ToolHandleRecord
				if err := json.Unmarshal([]byte(s), &rec); err == nil {
					record = &rec
				}
			}
		}
	}

	// 2. Fallback to memory
	if record == nil {
		m.mu.RLock()
		memRec, exists := m.memStore[handle]
		m.mu.RUnlock()
		if exists && time.Now().Before(memRec.ExpiresAt) {
			record = memRec
		}
	}

	if record == nil {
		return nil, nil, ErrHandleNotFound
	}

	// 3. Fetch tool from repository to check freshness & active status (Fail-Closed verification)
	tool, err := m.repo.GetMCPTool(ctx, record.ToolID)
	if err != nil || tool == nil || !tool.IsActive {
		return nil, nil, fmt.Errorf("%w: tool not found or inactive in repository", ErrHandleNotFound)
	}
	if record.ServerID != "" {
		srv, srvErr := m.repo.GetMCPServer(ctx, record.ServerID)
		if srvErr != nil || srv == nil || !srv.IsActive {
			return nil, nil, fmt.Errorf("%w: owning mcp server not found or inactive", ErrHandleNotFound)
		}
	}

	if tool.ToolDefHash != record.SchemaHash {
		return nil, nil, fmt.Errorf("%w: handle schema hash %s does not match repository hash %s", ErrStaleToolHandle, record.SchemaHash, tool.ToolDefHash)
	}

	return record, tool, nil
}

// ResolveHandleForIdentity resolves an opaque handle, enforcing tenant org isolation and MCP server RBAC.
func (m *ProgressiveDiscoveryManager) ResolveHandleForIdentity(ctx context.Context, idCtx *domain.IdentityContext, handle string) (*ToolHandleRecord, *domain.MCPTool, error) {
	rec, tool, err := m.ResolveHandle(ctx, handle)
	if err != nil {
		return nil, nil, err
	}
	orgID := ""
	if idCtx != nil {
		orgID = idCtx.OrgID
	}
	if rec.OrgID != orgID {
		return nil, nil, ErrHandleNotFound
	}
	if m.rbac != nil {
		if err := m.rbac.AuthorizeMCPServer(idCtx, rec.ServerSlug); err != nil {
			return nil, nil, err
		}
		if err := m.rbac.AuthorizeMCPTool(idCtx, rec.ServerSlug, rec.ToolName); err != nil {
			return nil, nil, err
		}
	}
	return rec, tool, nil
}

// ToolSummary is the lightweight metadata returned by progressive search_tools.
type ToolSummary struct {
	Name        string `json:"name"`
	ServerSlug  string `json:"server_slug"`
	Description string `json:"description"`
	ToolHandle  string `json:"tool_handle"`
}

// SearchTools searches available tools across all permitted servers and issues progressive handles.
func (m *ProgressiveDiscoveryManager) SearchTools(ctx context.Context, idCtx *domain.IdentityContext, query string, limit int) ([]ToolSummary, error) {
	return m.SearchToolsScoped(ctx, idCtx, query, limit, "")
}

func matchesToolSearchQuery(srv *domain.MCPServer, tool *domain.MCPTool, qLower string) bool {
	if qLower == "" {
		return true
	}
	return strings.Contains(strings.ToLower(tool.Name), qLower) ||
		strings.Contains(strings.ToLower(tool.Description), qLower) ||
		strings.Contains(strings.ToLower(srv.Slug), qLower)
}

func (m *ProgressiveDiscoveryManager) collectServerSearchTools(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	srv *domain.MCPServer,
	qLower string,
	remaining int,
) []ToolSummary {
	tools, err := m.repo.ListMCPTools(ctx, srv.ID)
	if err != nil {
		return nil
	}
	var out []ToolSummary
	for _, t := range tools {
		if !t.IsActive {
			continue
		}
		if m.rbac != nil && m.rbac.AuthorizeMCPTool(idCtx, srv.Slug, t.Name) != nil {
			continue
		}
		if !matchesToolSearchQuery(srv, t, qLower) {
			continue
		}
		rec, genErr := m.GenerateHandle(ctx, t, srv.Slug)
		if genErr != nil {
			continue
		}
		out = append(out, ToolSummary{
			Name:        t.Name,
			ServerSlug:  srv.Slug,
			Description: t.Description,
			ToolHandle:  rec.Handle,
		})
		if len(out) >= remaining {
			break
		}
	}
	return out
}

// SearchToolsScoped searches available tools and issues progressive handles.
// When serverSlug is non-empty, results are strictly restricted to that MCP server.
func (m *ProgressiveDiscoveryManager) SearchToolsScoped(ctx context.Context, idCtx *domain.IdentityContext, query string, limit int, serverSlug string) ([]ToolSummary, error) {
	if limit <= 0 || limit > 50 {
		limit = 10
	}

	orgID := ""
	if idCtx != nil {
		orgID = idCtx.OrgID
	}

	servers, err := m.repo.ListMCPServers(ctx, orgID)
	if err != nil {
		return nil, err
	}

	scopeSlug := strings.TrimSpace(serverSlug)
	qLower := strings.ToLower(strings.TrimSpace(query))
	var results []ToolSummary

	for _, srv := range servers {
		if !srv.IsActive || (scopeSlug != "" && srv.Slug != scopeSlug) {
			continue
		}
		if m.rbac != nil && m.rbac.AuthorizeMCPServer(idCtx, srv.Slug) != nil {
			continue
		}
		results = append(results, m.collectServerSearchTools(ctx, idCtx, srv, qLower, limit-len(results))...)
		if len(results) >= limit {
			return results, nil
		}
	}

	return results, nil
}

// RegistryFeedEntry defines an entry in the /v1/goroute/mcp/registry feed.
type RegistryFeedEntry struct {
	ServerSlug      string        `json:"server_slug"`
	ServerName      string        `json:"server_name"`
	TransportType   string        `json:"transport_type"`
	ProtocolVersion string        `json:"protocol_version"`
	GatewayPath     string        `json:"gateway_path"`
	ToolCount       int           `json:"tool_count"`
	Tools           []ToolSummary `json:"tools,omitempty"`
}

// BuildRegistryFeed compiles the enterprise catalog registry feed.
func (m *ProgressiveDiscoveryManager) BuildRegistryFeed(ctx context.Context, idCtx *domain.IdentityContext) ([]RegistryFeedEntry, error) {
	orgID := ""
	if idCtx != nil {
		orgID = idCtx.OrgID
	}

	servers, err := m.repo.ListMCPServers(ctx, orgID)
	if err != nil {
		return nil, err
	}

	var feed []RegistryFeedEntry
	for _, srv := range servers {
		if !srv.IsActive {
			continue
		}
		if m.rbac != nil && m.rbac.AuthorizeMCPServer(idCtx, srv.Slug) != nil {
			continue
		}
		tools, _ := m.repo.ListMCPTools(ctx, srv.ID)
		activeToolCount := 0
		var summaries []ToolSummary
		for _, t := range tools {
			if t.IsActive {
				if m.rbac != nil && m.rbac.AuthorizeMCPTool(idCtx, srv.Slug, t.Name) != nil {
					continue
				}
				activeToolCount++
				rec, err := m.GenerateHandle(ctx, t, srv.Slug)
				if err == nil {
					summaries = append(summaries, ToolSummary{
						Name:        t.Name,
						ServerSlug:  srv.Slug,
						Description: t.Description,
						ToolHandle:  rec.Handle,
					})
				}
			}
		}

		feed = append(feed, RegistryFeedEntry{
			ServerSlug:      srv.Slug,
			ServerName:      srv.Name,
			TransportType:   srv.TransportType,
			ProtocolVersion: srv.ProtocolVersion,
			GatewayPath:     "/mcp/" + srv.Slug,
			ToolCount:       activeToolCount,
			Tools:           summaries,
		})
	}

	return feed, nil
}
