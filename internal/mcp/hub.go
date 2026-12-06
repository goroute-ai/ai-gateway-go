package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/auth/upstream"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/mcp/spec"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
	"github.com/goroute-ai/ai-gateway-go/internal/redaction"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// HubOption configures optional capabilities on an MCP Hub instance.
type HubOption func(*Hub)

// WithLimiter attaches a rate/quota Limiter to the MCP Hub for per-server, per-key, and per-team MCP RPM enforcement.
func WithLimiter(l *ratelimit.Limiter) HubOption {
	return func(h *Hub) {
		h.SetLimiter(l)
	}
}

// Hub orchestrates multi-server MCP routing, tool aggregation, toolsets, and security enforcement.
type Hub struct {
	repo                 HubStore
	vault                *auth.Vault
	rbac                 *auth.RBACEngine
	dispatcher           *TransportDispatcher
	authResolver         *AuthResolver
	cache                *MCPCache
	mrtr                 *MRTRManager
	subs                 *SubscriptionManager
	guardrails           *guardrails.Engine
	pipeline             *guardrails.Pipeline
	limiter              *ratelimit.Limiter
	spendRecorder        SpendRecorder
	progressive          *ProgressiveDiscoveryManager
	customAuthorizer     auth.Authorizer
	instruments          *observability.Instruments
	runtimeSettings      atomic.Pointer[domain.MCPRuntimeSettings]
	scopedResourcePolicy string
	maxBatchSize         int
}

// SetInstruments attaches OpenTelemetry metric instruments to the MCP Hub.
func (h *Hub) SetInstruments(inst *observability.Instruments) { h.instruments = inst }

// SetCache attaches the response cache used for cacheable MCP tool calls and listings.
func (h *Hub) SetCache(c *MCPCache) { h.cache = c }

// SetMRTR attaches the multi-region tool routing manager to the MCP Hub.
func (h *Hub) SetMRTR(m *MRTRManager) { h.mrtr = m }

// SetSubscriptions attaches the MCP resource subscription manager to the Hub.
func (h *Hub) SetSubscriptions(s *SubscriptionManager) { h.subs = s }

// SetGuardrails attaches the built-in guardrail Engine to the MCP Hub.
func (h *Hub) SetGuardrails(g *guardrails.Engine) { h.guardrails = g }

// SetGuardrailPipeline attaches the unified guardrail Pipeline (Layer 0 + Layer 1 drivers) to the MCP Hub.
func (h *Hub) SetGuardrailPipeline(p *guardrails.Pipeline) {
	if h == nil {
		return
	}
	h.pipeline = p
	if h.guardrails == nil && p != nil && p.Engine() != nil {
		h.guardrails = p.Engine()
	}
}

// GuardrailPipeline returns the attached unified guardrail Pipeline, if any.
func (h *Hub) GuardrailPipeline() *guardrails.Pipeline {
	if h == nil {
		return nil
	}
	return h.pipeline
}

// SetLimiter attaches the rate and budget Limiter to the MCP Hub.
func (h *Hub) SetLimiter(l *ratelimit.Limiter) { h.limiter = l }

// ApplyOptions applies functional HubOption values to an existing Hub.
func (h *Hub) ApplyOptions(opts ...HubOption) {
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}
}

// SetSpendRecorder attaches a SpendRecorder for durable MCP tool-call cost tracking.
func (h *Hub) SetSpendRecorder(sr SpendRecorder) { h.spendRecorder = sr }

// SetProgressiveDiscovery configures the progressive tool discovery manager and wires Hub RBAC.
func (h *Hub) SetProgressiveDiscovery(p *ProgressiveDiscoveryManager) {
	if p != nil && p.rbac == nil {
		p.SetRBAC(h.rbac)
	}
	h.progressive = p
}

// Cache returns the Hub's MCP tool metadata/result cache.
func (h *Hub) Cache() *MCPCache { return h.cache }

// MRTR returns the Hub's multi-region tool routing manager.
func (h *Hub) MRTR() *MRTRManager { return h.mrtr }

// Subscriptions returns the MCP resource subscription manager.
func (h *Hub) Subscriptions() *SubscriptionManager { return h.subs }

// Guardrails returns the attached guardrail Engine, if any.
func (h *Hub) Guardrails() *guardrails.Engine { return h.guardrails }

// Limiter returns the attached rate and budget Limiter, if any.
func (h *Hub) Limiter() *ratelimit.Limiter { return h.limiter }

// SpendRecorder returns the attached MCP SpendRecorder, if any.
func (h *Hub) SpendRecorder() SpendRecorder { return h.spendRecorder }

// ProgressiveDiscovery returns the attached ProgressiveDiscoveryManager, if any.
func (h *Hub) ProgressiveDiscovery() *ProgressiveDiscoveryManager { return h.progressive }

// Dispatcher returns the underlying MCP TransportDispatcher.
func (h *Hub) Dispatcher() *TransportDispatcher { return h.dispatcher }

// HubDeps configures all dependencies and startup policy knobs for an MCP Hub.
type HubDeps struct {
	Store                HubStore
	Vault                *auth.Vault
	RBAC                 *auth.RBACEngine
	Dispatcher           *TransportDispatcher
	AuthResolver         *AuthResolver
	Cache                *MCPCache
	MRTR                 *MRTRManager
	Subscriptions        *SubscriptionManager
	Guardrails           *guardrails.Engine
	GuardrailPipeline    *guardrails.Pipeline
	Limiter              *ratelimit.Limiter
	SpendRecorder        SpendRecorder
	ProgressiveDiscovery *ProgressiveDiscoveryManager
	CustomAuthorizer     auth.Authorizer
	Instruments          *observability.Instruments
	RuntimeSettings      *domain.MCPRuntimeSettings
	ScopedResourcePolicy string
	MaxBatchSize         int
}

// NewHubWithDeps constructs a new MCP Hub with all dependencies and startup
// policy knobs wired immutably at construction time.
func NewHubWithDeps(deps HubDeps) *Hub {
	pdm := deps.ProgressiveDiscovery
	if pdm == nil {
		pdm = NewProgressiveDiscoveryManager(deps.Store, nil, HandleTTL)
	}
	if pdm.rbac == nil {
		pdm.SetRBAC(deps.RBAC)
	}
	if deps.Dispatcher != nil && deps.Vault != nil {
		deps.Dispatcher.SetVault(deps.Vault)
	}
	guardrailsEng := deps.Guardrails
	if guardrailsEng == nil && deps.GuardrailPipeline != nil && deps.GuardrailPipeline.Engine() != nil {
		guardrailsEng = deps.GuardrailPipeline.Engine()
	}
	h := &Hub{
		repo:                 deps.Store,
		vault:                deps.Vault,
		rbac:                 deps.RBAC,
		dispatcher:           deps.Dispatcher,
		authResolver:         deps.AuthResolver,
		cache:                deps.Cache,
		mrtr:                 deps.MRTR,
		subs:                 deps.Subscriptions,
		guardrails:           guardrailsEng,
		pipeline:             deps.GuardrailPipeline,
		limiter:              deps.Limiter,
		spendRecorder:        deps.SpendRecorder,
		progressive:          pdm,
		customAuthorizer:     deps.CustomAuthorizer,
		instruments:          deps.Instruments,
		scopedResourcePolicy: strings.ToLower(strings.TrimSpace(deps.ScopedResourcePolicy)),
		maxBatchSize:         deps.MaxBatchSize,
	}
	initialSettings := domain.MCPRuntimeSettings{
		ActiveProtocolVersion: spec.DefaultVersion,
	}
	if deps.RuntimeSettings != nil {
		initialSettings = *deps.RuntimeSettings
	}
	h.SetRuntimeSettings(initialSettings)
	return h
}

// NewHub constructs a new MCP Hub instance.
func NewHub(
	repo HubStore,
	vault *auth.Vault,
	rbac *auth.RBACEngine,
	dispatcher *TransportDispatcher,
	authResolver *AuthResolver,
) *Hub {
	return NewHubWithDeps(HubDeps{
		Store:        repo,
		Vault:        vault,
		RBAC:         rbac,
		Dispatcher:   dispatcher,
		AuthResolver: authResolver,
	})
}

// SetRuntimeSettings updates the active gateway-wide MCP API specification selected via Web UI.
func (h *Hub) SetRuntimeSettings(settings domain.MCPRuntimeSettings) {
	if h == nil {
		return
	}
	if !spec.IsSupported(settings.ActiveProtocolVersion) {
		settings.ActiveProtocolVersion = spec.DefaultVersion
	}
	cp := settings
	h.runtimeSettings.Store(&cp)
}

// RuntimeSettings returns the active gateway-wide MCP specification settings.
func (h *Hub) RuntimeSettings() domain.MCPRuntimeSettings {
	if h == nil {
		return domain.MCPRuntimeSettings{ActiveProtocolVersion: spec.DefaultVersion}
	}
	if ptr := h.runtimeSettings.Load(); ptr != nil {
		return *ptr
	}
	return domain.MCPRuntimeSettings{ActiveProtocolVersion: spec.DefaultVersion}
}

// ActiveSpec returns the currently active official MCP release version string.
func (h *Hub) ActiveSpec() string {
	return h.RuntimeSettings().ActiveProtocolVersion
}

// ActiveProfile returns the compiled SpecProfile driver matching the active UI-selected MCP release.
func (h *Hub) ActiveProfile() SpecProfile {
	ver := h.ActiveSpec()
	prof, err := ProfileForVersion(ver)
	if err != nil {
		prof, _ = ProfileForVersion(spec.DefaultVersion)
	}
	return prof
}

// ListTools returns the list of MCP tools available to the caller under their authorized scope.
// If serverSlug is non-empty, only tools on that specific server are returned.
// If serverSlug is empty, tools from all authorized, active servers are returned.
func (h *Hub) ListTools(ctx context.Context, idCtx *domain.IdentityContext, serverSlug string) ([]domain.MCPTool, error) {
	orgID := ""
	if idCtx != nil {
		orgID = idCtx.OrgID
	}

	serverSlug = strings.TrimSpace(serverSlug)
	if serverSlug != "" {
		server, err := h.repo.GetMCPServerBySlug(ctx, orgID, serverSlug)
		if err != nil || !server.IsActive {
			return nil, fmt.Errorf("mcp server %q not found or inactive", serverSlug)
		}
		if h.rbac != nil {
			if err := h.rbac.AuthorizeMCPServer(idCtx, server.Slug); err != nil {
				h.recordAudit(ctx, idCtx, "mcp.rbac.denied", "mcp_server", server.Slug, map[string]any{
					"operation": "tools/list",
					"reason":    err.Error(),
				})
				return nil, err
			}
		}
		tools, err := h.repo.ListMCPTools(ctx, server.ID)
		if err != nil {
			return nil, err
		}
		var activeTools []domain.MCPTool
		for _, t := range tools {
			if t != nil && t.IsActive {
				if h.authorizeToolCall(ctx, idCtx, server.Slug, t.Name, false) != nil {
					continue
				}
				activeTools = append(activeTools, *t)
			}
		}
		return activeTools, nil
	}

	// Aggregate tools across all active, authorized servers in org
	servers, err := h.repo.ListMCPServers(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("failed to list mcp servers: %w", err)
	}

	var aggregatedTools []domain.MCPTool
	for _, s := range servers {
		if !s.IsActive {
			continue
		}
		if h.rbac != nil && h.rbac.AuthorizeMCPServer(idCtx, s.Slug) != nil {
			continue
		}
		tools, err := h.repo.ListMCPTools(ctx, s.ID)
		if err != nil {
			continue
		}
		for _, t := range tools {
			if t != nil && t.IsActive {
				if h.authorizeToolCall(ctx, idCtx, s.Slug, t.Name, false) != nil {
					continue
				}
				aggregatedTools = append(aggregatedTools, *t)
			}
		}
	}
	return aggregatedTools, nil
}

// CallTool executes a tool call through the unified MCP pipeline:
// RBAC Check -> Tool Pinning Check -> Call Guardrail Scan -> Response Cache / MRTR ->
// Upstream Dispatcher -> Result Guardrail Scan -> FinOps Debit.
func (h *Hub) CallTool(ctx context.Context, idCtx *domain.IdentityContext, input ToolCallInput, meta CallMetadata) (*CallToolResponse, error) {
	if strings.TrimSpace(input.ToolName) == "" {
		return nil, errors.New("tool_name is required")
	}

	orgID := ""
	if idCtx != nil {
		orgID = idCtx.OrgID
	}

	if resp, handled, err := h.tryCallMetaTool(ctx, idCtx, orgID, input, meta); handled || err != nil {
		return resp, err
	}

	targetServer, targetTool, resolvedToolName, err := h.resolveToolTarget(ctx, idCtx, orgID, input)
	if err != nil {
		return nil, err
	}
	input.ToolName = resolvedToolName

	if err := h.authorizeToolCall(ctx, idCtx, targetServer.Slug, input.ToolName, true); err != nil {
		return nil, err
	}
	if h.customAuthorizer != nil {
		if err := auth.EvaluateAuthorizer(ctx, h.customAuthorizer, &auth.AuthzRequest{
			Identity:     idCtx,
			Action:       auth.AuthzActionMCPToolCall,
			ResourceType: "mcp_tool",
			ResourceID:   targetServer.Slug + "/" + input.ToolName,
			MCPServer:    targetServer.Slug,
			MCPTool:      input.ToolName,
		}); err != nil {
			return nil, err
		}
	}

	if err := h.verifyToolPinning(targetServer, targetTool, input.ToolName); err != nil {
		return nil, err
	}

	reqID := meta.RequestID
	if reqID == "" {
		reqID = "req_" + uuid.NewString()
	}

	releaseMCPQuota, quotaErr := h.acquireMCPToolQuota(ctx, idCtx, targetServer, reqID)
	if quotaErr != nil {
		return nil, quotaErr
	}
	defer releaseMCPQuota(0, 0, 0)

	preGuardrailOut, err := h.evaluatePreMCPGuardrails(ctx, idCtx, orgID, input.ToolName, input.Arguments)
	if err != nil {
		return nil, fmt.Errorf("guardrail blocked tool call: %w", err)
	}

	reqHeaders, authCtx, authStrategy := h.resolveUpstreamAuth(ctx, idCtx, orgID, targetServer, meta.CallerMetadata, nil)
	paramsMap := map[string]any{"name": input.ToolName}
	if input.Arguments != nil {
		paramsMap["arguments"] = input.Arguments
	} else {
		paramsMap["arguments"] = map[string]any{}
	}
	paramsBytes, _ := json.Marshal(paramsMap)
	reqBodyBytes, _ := json.Marshal(JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      reqID,
		Method:  "tools/call",
		Params:  paramsBytes,
	})

	spanCtx, toolSpan := observability.StartGenAISpan(ctx, nil, observability.GenAISpanStart{
		Operation:     "execute_tool",
		ToolName:      input.ToolName,
		MCPServerSlug: targetServer.Slug,
		ServerAddress: targetServer.EndpointURL,
		OrgID:         orgID,
	})
	resp, _, err := h.dispatcher.Dispatch(spanCtx, targetServer, authStrategy, authCtx, reqBodyBytes, reqHeaders)
	if err != nil {
		err = fmt.Errorf("upstream dispatch error: %w", err)
		observability.FinishGenAISpan(toolSpan, observability.GenAISpanEnd{Err: err, ErrorType: "mcp_dispatch_error"})
		if h.instruments != nil {
			h.instruments.RecordMCPRequest(spanCtx, "tools/call", "error")
		}
		return nil, err
	}
	if resp == nil {
		emptyErr := errors.New("upstream returned empty response")
		observability.FinishGenAISpan(toolSpan, observability.GenAISpanEnd{Err: emptyErr, ErrorType: "mcp_empty_response"})
		if h.instruments != nil {
			h.instruments.RecordMCPRequest(spanCtx, "tools/call", "error")
		}
		return nil, emptyErr
	}
	if resp.Error != nil {
		rpcErr := fmt.Errorf("upstream mcp error (%d): %s", resp.Error.Code, resp.Error.Message)
		observability.FinishGenAISpan(toolSpan, observability.GenAISpanEnd{Err: rpcErr, ErrorType: "mcp_rpc_error"})
		if h.instruments != nil {
			h.instruments.RecordMCPRequest(spanCtx, "tools/call", "error")
		}
		return nil, rpcErr
	}
	observability.FinishGenAISpan(toolSpan, observability.GenAISpanEnd{})
	if h.instruments != nil {
		h.instruments.RecordMCPRequest(spanCtx, "tools/call", "ok")
	}

	postGuardrailOut, err := h.evaluatePostMCPGuardrails(ctx, idCtx, orgID, input.ToolName, resp)
	if err != nil {
		return nil, fmt.Errorf("guardrail result inspection failed: %w", err)
	}

	if err := h.recordMCPToolSpend(ctx, idCtx, orgID, reqID, targetServer, targetTool); err != nil {
		return nil, err
	}

	callResp, err := extractCallToolResponse(resp.Result)
	if err != nil {
		return nil, fmt.Errorf("failed to parse upstream tool result: %w", err)
	}
	if preGuardrailOut != nil {
		callResp.GuardrailAction = domain.PromoteGuardrailAction(callResp.GuardrailAction, preGuardrailOut.AppliedAction)
	}
	if postGuardrailOut != nil {
		callResp.GuardrailAction = domain.PromoteGuardrailAction(callResp.GuardrailAction, postGuardrailOut.AppliedAction)
		if postGuardrailOut.Redacted {
			callResp.GuardrailOutputRedacted = true
		}
	}
	h.recordAudit(ctx, idCtx, "mcp.tool.call", "mcp_tool", targetServer.Slug+"/"+input.ToolName, map[string]any{
		"server_slug": targetServer.Slug,
		"tool_name":   input.ToolName,
		"cache_hit":   false,
		"is_error":    callResp.IsError,
	})
	return callResp, nil
}

const metaToolScopeSlug = "_meta"

func isMetaToolName(name string) bool {
	return name == "search_tools" || name == "get_tool_schema"
}

func (h *Hub) scopedServerHasActiveTool(ctx context.Context, orgID, serverSlug, toolName string) (*domain.MCPServer, bool) {
	if serverSlug == "" || h.repo == nil {
		return nil, false
	}
	srv, err := h.repo.GetMCPServerBySlug(ctx, orgID, serverSlug)
	if err != nil || srv == nil || !srv.IsActive {
		return nil, false
	}
	tools, err := h.repo.ListMCPTools(ctx, srv.ID)
	if err != nil {
		return srv, false
	}
	for _, t := range tools {
		if t != nil && t.IsActive && t.Name == toolName {
			return srv, true
		}
	}
	return srv, false
}

func (h *Hub) authorizeMetaToolCall(ctx context.Context, idCtx *domain.IdentityContext, auditScope, toolName string) error {
	if h.customAuthorizer == nil {
		return nil
	}
	return auth.EvaluateAuthorizer(ctx, h.customAuthorizer, &auth.AuthzRequest{
		Identity:     idCtx,
		Action:       auth.AuthzActionMCPToolCall,
		ResourceType: "mcp_tool",
		ResourceID:   auditScope + "/" + toolName,
		MCPServer:    auditScope,
		MCPTool:      toolName,
	})
}

func (h *Hub) applyMetaToolPostGuardrails(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	orgID, toolName string,
	preGuardrailOut *guardrails.PipelineOutcome,
	callResp *CallToolResponse,
) (*CallToolResponse, error) {
	rpcEnvelope := &JSONRPCResponse{JSONRPC: "2.0", Result: callResp}
	postGuardrailOut, postErr := h.evaluatePostMCPGuardrails(ctx, idCtx, orgID, toolName, rpcEnvelope)
	if postErr != nil {
		return nil, fmt.Errorf("guardrail result inspection failed: %w", postErr)
	}
	if postGuardrailOut != nil && postGuardrailOut.Redacted {
		if redactedResp, parseErr := extractCallToolResponse(rpcEnvelope.Result); parseErr == nil {
			callResp = redactedResp
		}
		callResp.GuardrailOutputRedacted = true
	}
	if preGuardrailOut != nil {
		callResp.GuardrailAction = domain.PromoteGuardrailAction(callResp.GuardrailAction, preGuardrailOut.AppliedAction)
	}
	if postGuardrailOut != nil {
		callResp.GuardrailAction = domain.PromoteGuardrailAction(callResp.GuardrailAction, postGuardrailOut.AppliedAction)
	}
	return callResp, nil
}

func (h *Hub) tryCallMetaTool(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	orgID string,
	input ToolCallInput,
	meta CallMetadata,
) (*CallToolResponse, bool, error) {
	if h.progressive == nil || input.DisableMetaTools || !isMetaToolName(input.ToolName) {
		return nil, false, nil
	}
	scopeSlug := strings.TrimSpace(input.ServerSlug)
	var scopedServer *domain.MCPServer
	if scopeSlug != "" {
		var hasRealTool bool
		scopedServer, hasRealTool = h.scopedServerHasActiveTool(ctx, orgID, scopeSlug, input.ToolName)
		if hasRealTool {
			// Do not hijack a real upstream tool registered with the same name on a scoped server.
			return nil, false, nil
		}
		if h.rbac != nil {
			if rbacErr := h.rbac.AuthorizeMCPServer(idCtx, scopeSlug); rbacErr != nil {
				h.recordAudit(ctx, idCtx, "mcp.rbac.denied", "mcp_server", scopeSlug, map[string]any{
					"operation": input.ToolName,
					"tool_name": input.ToolName,
					"reason":    rbacErr.Error(),
				})
				return nil, true, rbacErr
			}
		}
	}

	auditScope := scopeSlug
	if auditScope == "" {
		auditScope = metaToolScopeSlug
	}
	if err := h.authorizeMetaToolCall(ctx, idCtx, auditScope, input.ToolName); err != nil {
		return nil, true, err
	}

	reqID := meta.RequestID
	if reqID == "" {
		reqID = "req_" + uuid.NewString()
	}
	releaseMCPQuota, quotaErr := h.acquireMCPToolQuota(ctx, idCtx, scopedServer, reqID)
	if quotaErr != nil {
		return nil, true, quotaErr
	}
	defer releaseMCPQuota(0, 0, 0)

	preGuardrailOut, err := h.evaluatePreMCPGuardrails(ctx, idCtx, orgID, input.ToolName, input.Arguments)
	if err != nil {
		return nil, true, fmt.Errorf("guardrail blocked tool call: %w", err)
	}

	callResp, execErr := h.executeMetaTool(ctx, idCtx, scopeSlug, input)
	if execErr != nil {
		return nil, true, execErr
	}
	callResp, err = h.applyMetaToolPostGuardrails(ctx, idCtx, orgID, input.ToolName, preGuardrailOut, callResp)
	if err != nil {
		return nil, true, err
	}
	h.recordAudit(ctx, idCtx, "mcp.tool.call", "mcp_tool", auditScope+"/"+input.ToolName, map[string]any{
		"server_slug": auditScope,
		"tool_name":   input.ToolName,
		"meta_tool":   true,
		"is_error":    callResp.IsError,
	})
	return callResp, true, nil
}

func (h *Hub) executeMetaTool(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	scopeSlug string,
	input ToolCallInput,
) (*CallToolResponse, error) {
	switch input.ToolName {
	case "search_tools":
		q, _ := input.Arguments["query"].(string)
		lim := 10
		if lFloat, ok := input.Arguments["limit"].(float64); ok && lFloat > 0 {
			lim = int(lFloat)
		}
		summaries, err := h.progressive.SearchToolsScoped(ctx, idCtx, q, lim, scopeSlug)
		if err != nil {
			return nil, err
		}
		resJSON, _ := json.Marshal(summaries)
		return &CallToolResponse{
			Content: []ToolContent{{Type: "text", Text: string(resJSON)}},
			IsError: false,
		}, nil
	case "get_tool_schema":
		hdl, _ := input.Arguments["tool_handle"].(string)
		rec, tool, err := h.progressive.ResolveHandleForIdentity(ctx, idCtx, hdl)
		if err == nil && scopeSlug != "" && rec.ServerSlug != scopeSlug {
			err = ErrHandleNotFound
		}
		if err == nil && h.rbac != nil {
			if rbacErr := h.rbac.AuthorizeMCPServer(idCtx, rec.ServerSlug); rbacErr != nil {
				h.recordAudit(ctx, idCtx, "mcp.rbac.denied", "mcp_server", rec.ServerSlug, map[string]any{
					"operation": "get_tool_schema",
					"tool_name": rec.ToolName,
					"reason":    rbacErr.Error(),
				})
				err = rbacErr
			}
		}
		if err != nil {
			return &CallToolResponse{
				Content: []ToolContent{{Type: "text", Text: fmt.Sprintf(`{"error": %q}`, err.Error())}},
				IsError: true,
			}, nil
		}
		schemaJSON, _ := json.Marshal(map[string]any{
			"name":        tool.Name,
			"server_slug": rec.ServerSlug,
			"description": tool.Description,
			"inputSchema": tool.InputSchema,
			"tool_handle": rec.Handle,
		})
		return &CallToolResponse{
			Content: []ToolContent{{Type: "text", Text: string(schemaJSON)}},
			IsError: false,
		}, nil
	default:
		return nil, fmt.Errorf("unknown meta-tool %q", input.ToolName)
	}
}

func (h *Hub) resolveToolTarget(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	orgID string,
	input ToolCallInput,
) (*domain.MCPServer, *domain.MCPTool, string, error) {
	toolName := input.ToolName
	serverSlug := strings.TrimSpace(input.ServerSlug)

	if strings.HasPrefix(toolName, HandlePrefix) && h.progressive != nil {
		rec, _, err := h.progressive.ResolveHandleForIdentity(ctx, idCtx, toolName)
		if err != nil {
			return nil, nil, toolName, err
		}
		if rec.OrgID != orgID {
			return nil, nil, toolName, ErrHandleNotFound
		}
		if serverSlug != "" && rec.ServerSlug != serverSlug {
			return nil, nil, toolName, ErrHandleNotFound
		}
		if h.rbac != nil {
			if err := h.rbac.AuthorizeMCPServer(idCtx, rec.ServerSlug); err != nil {
				h.recordAudit(ctx, idCtx, "mcp.rbac.denied", "mcp_server", rec.ServerSlug, map[string]any{
					"operation": "tools/call",
					"tool_name": rec.ToolName,
					"reason":    err.Error(),
				})
				return nil, nil, toolName, err
			}
		}
		toolName = rec.ToolName
		serverSlug = rec.ServerSlug
	}

	if serverSlug != "" {
		server, err := h.repo.GetMCPServerBySlug(ctx, orgID, serverSlug)
		if err != nil || !server.IsActive {
			return nil, nil, toolName, fmt.Errorf("mcp server %q not found or inactive", serverSlug)
		}
		if h.rbac != nil {
			if err := h.rbac.AuthorizeMCPServer(idCtx, server.Slug); err != nil {
				h.recordAudit(ctx, idCtx, "mcp.rbac.denied", "mcp_server", server.Slug, map[string]any{
					"operation": "tools/call",
					"tool_name": toolName,
					"reason":    err.Error(),
				})
				return nil, nil, toolName, err
			}
		}
		var targetTool *domain.MCPTool
		tools, listErr := h.repo.ListMCPTools(ctx, server.ID)
		if listErr != nil {
			return nil, nil, toolName, fmt.Errorf("failed to list mcp tools for server %q: %w", server.Slug, listErr)
		}
		for _, t := range tools {
			if t != nil && t.Name == toolName && t.IsActive {
				targetTool = t
				break
			}
		}
		if targetTool == nil || !targetTool.IsActive {
			if strings.TrimSpace(server.PinnedToolHash) != "" {
				return nil, nil, toolName, fmt.Errorf("tool pinning violation: tool %q not found or inactive in catalog for server %q", toolName, server.Slug)
			}
			return nil, nil, toolName, fmt.Errorf("mcp tool %q not found or inactive on server %q", toolName, server.Slug)
		}
		return server, targetTool, toolName, nil
	}

	servers, err := h.repo.ListMCPServers(ctx, orgID)
	if err != nil {
		return nil, nil, toolName, fmt.Errorf("failed to list mcp servers: %w", err)
	}
	var matchServers []*domain.MCPServer
	var matchTools []*domain.MCPTool
	for _, s := range servers {
		if !s.IsActive {
			continue
		}
		if h.rbac != nil && h.rbac.AuthorizeMCPServer(idCtx, s.Slug) != nil {
			continue
		}
		tools, err := h.repo.ListMCPTools(ctx, s.ID)
		if err != nil {
			continue
		}
		for _, t := range tools {
			if t != nil && t.Name == toolName && t.IsActive {
				matchServers = append(matchServers, s)
				matchTools = append(matchTools, t)
				break
			}
		}
	}
	if len(matchServers) == 0 {
		return nil, nil, toolName, fmt.Errorf("tool %q not found or caller not authorized", toolName)
	}
	if len(matchServers) > 1 {
		slugs := make([]string, 0, len(matchServers))
		for _, ms := range matchServers {
			slugs = append(slugs, ms.Slug)
		}
		return nil, nil, toolName, &AmbiguousToolError{
			ToolName:        toolName,
			MatchingServers: slugs,
		}
	}
	return matchServers[0], matchTools[0], toolName, nil
}

func verifyToolDefinitionPinning(engine *guardrails.Engine, tool *domain.MCPTool, pinnedHash string) error {
	if pinnedHash == "" {
		return nil
	}
	if tool == nil {
		return errors.New("tool definition is missing")
	}
	if engine != nil {
		return engine.VerifyToolPinning(tool, pinnedHash)
	}
	actualHash := guardrails.ComputeToolDefinitionHash(tool.Name, tool.Description, tool.InputSchema)
	if actualHash != pinnedHash {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "tool_hash_mismatch",
			Message:    fmt.Sprintf("Tool %q definition hash (%s) does not match pinned security hash (%s)", tool.Name, actualHash, pinnedHash),
		}
	}
	return nil
}

func (h *Hub) verifyToolPinning(server *domain.MCPServer, tool *domain.MCPTool, toolName string) error {
	if server == nil || server.PinnedToolHash == "" {
		return nil
	}
	if tool == nil || !tool.IsActive {
		return fmt.Errorf("tool pinning violation: tool %q not found or inactive in catalog", toolName)
	}
	pinnedHash := tool.ToolDefHash
	if pinnedHash == "" {
		pinnedHash = server.PinnedToolHash
	}
	if err := verifyToolDefinitionPinning(h.guardrails, tool, pinnedHash); err != nil {
		return fmt.Errorf("tool pinning violation: %w", err)
	}
	return nil
}

func buildMCPGuardrailContext(idCtx *domain.IdentityContext, orgID, methodOrTool string) guardrails.PipelineRequestContext {
	prc := guardrails.PipelineRequestContext{
		OrgID: orgID,
		Model: "mcp:" + methodOrTool,
	}
	if idCtx != nil {
		if prc.OrgID == "" {
			prc.OrgID = idCtx.OrgID
		}
		prc.TeamID = idCtx.TeamID
		prc.VirtualKeyID = idCtx.VirtualKeyID
		prc.EndUserID = idCtx.UserID
	}
	return prc
}

func (h *Hub) evaluatePreMCPGuardrails(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	orgID, methodOrTool string,
	args map[string]any,
) (*guardrails.PipelineOutcome, error) {
	var (
		outcome *guardrails.PipelineOutcome
		err     error
	)
	if h.pipeline != nil {
		prc := buildMCPGuardrailContext(idCtx, orgID, methodOrTool)
		outcome, err = h.pipeline.EvaluateMCPToolCall(ctx, prc, methodOrTool, args)
	} else if h.guardrails != nil {
		var legacyOut *guardrails.CheckOutcome
		legacyOut, err = h.guardrails.EvaluateMCPToolCall(ctx, orgID, methodOrTool, args)
		outcome = pipelineOutcomeFromCheck(legacyOut)
	}
	h.recordMCPGuardrailAudit(ctx, idCtx, "mcp_tool_call", methodOrTool, outcome, err)
	return outcome, err
}

func (h *Hub) evaluatePostMCPGuardrails(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	orgID, methodOrTool string,
	resp *JSONRPCResponse,
) (*guardrails.PipelineOutcome, error) {
	if resp == nil || resp.Result == nil {
		return nil, nil
	}
	var (
		outcome        *guardrails.PipelineOutcome
		redactedResult any
		err            error
	)
	if h.pipeline != nil {
		prc := buildMCPGuardrailContext(idCtx, orgID, methodOrTool)
		outcome, redactedResult, err = h.pipeline.EvaluateMCPToolResult(ctx, prc, methodOrTool, resp.Result)
	} else if h.guardrails != nil {
		var legacyOut *guardrails.CheckOutcome
		legacyOut, redactedResult, err = h.guardrails.EvaluateMCPToolResult(ctx, orgID, resp.Result)
		outcome = pipelineOutcomeFromCheck(legacyOut)
	}
	h.recordMCPGuardrailAudit(ctx, idCtx, "mcp_tool_result", methodOrTool, outcome, err)
	if err != nil {
		return outcome, err
	}
	if h.pipeline != nil || h.guardrails != nil {
		resp.Result = redactedResult
	}
	return outcome, nil
}

// pipelineOutcomeFromCheck wraps a built-in Engine CheckOutcome as a PipelineOutcome.
func pipelineOutcomeFromCheck(legacy *guardrails.CheckOutcome) *guardrails.PipelineOutcome {
	if legacy == nil {
		return nil
	}
	return &guardrails.PipelineOutcome{
		LegacyOutcome: legacy,
		Redacted:      legacy.Redacted,
		AppliedAction: legacy.AppliedAction,
		Violations:    append([]string(nil), legacy.Violations...),
	}
}

// recordMCPGuardrailAudit persists a guardrail.triggered audit log entry whenever an MCP
// guardrail check flags, redacts, or blocks a request or result.
func (h *Hub) recordMCPGuardrailAudit(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	resource, resourceID string,
	outcome *guardrails.PipelineOutcome,
	evalErr error,
) {
	if h == nil || h.repo == nil {
		return
	}
	triggered := evalErr != nil || (outcome != nil && (outcome.Redacted || len(outcome.Violations) > 0 || outcome.AppliedAction != ""))
	if !triggered {
		return
	}
	var (
		action     domain.GuardrailAction
		redacted   bool
		violations []string
	)
	if outcome != nil {
		action = outcome.AppliedAction
		redacted = outcome.Redacted
		violations = outcome.Violations
	}
	if action == "" && evalErr != nil {
		action = domain.GuardrailActionBlock
	}
	safeViolations := make([]string, 0, min(len(violations), 32))
	for i, v := range violations {
		if i >= 32 {
			break
		}
		cleaned := logger.ScrubSecrets(strings.TrimSpace(v))
		if runes := []rune(cleaned); len(runes) > 160 {
			cleaned = string(runes[:160]) + "..."
		}
		if cleaned != "" {
			safeViolations = append(safeViolations, cleaned)
		}
	}
	h.recordAudit(ctx, idCtx, "guardrail.triggered", resource, resourceID, map[string]any{
		"action":          string(action),
		"violation_count": len(violations),
		"violations":      safeViolations,
		"redacted":        redacted,
	})
}

// decodeJSONWithNumbers unmarshals JSON while preserving numeric literals as json.Number.
func decodeJSONWithNumbers(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(dst)
}

// applyMCPGuardrailHeaders sets X-Gateway-Guardrail-Action (promoting by severity) and
// X-Gateway-Output-Redacted on an HTTP header map.
func applyMCPGuardrailHeaders(hdr http.Header, action domain.GuardrailAction, outputRedacted bool) http.Header {
	if action == "" && !outputRedacted {
		return hdr
	}
	if hdr == nil {
		hdr = make(http.Header)
	}
	if action != "" {
		existing := domain.GuardrailAction(strings.TrimSpace(hdr.Get("X-Gateway-Guardrail-Action")))
		promoted := domain.PromoteGuardrailAction(existing, action)
		if promoted != "" {
			hdr.Set("X-Gateway-Guardrail-Action", string(promoted))
		}
	}
	if outputRedacted {
		hdr.Set("X-Gateway-Output-Redacted", "true")
	}
	return hdr
}

// mergeMCPResponseHeaders merges allowlisted MCP HTTP headers across batch items while
// promoting guardrail action severity and preserving output-redacted flags.
func mergeMCPResponseHeaders(dst, src http.Header) http.Header {
	if len(src) == 0 {
		return dst
	}
	for k, vals := range src {
		if strings.EqualFold(k, "X-Gateway-Guardrail-Action") {
			for _, v := range vals {
				dst = applyMCPGuardrailHeaders(dst, domain.GuardrailAction(strings.TrimSpace(v)), false)
			}
			continue
		}
		if strings.EqualFold(k, "X-Gateway-Output-Redacted") {
			for _, v := range vals {
				if strings.EqualFold(strings.TrimSpace(v), "true") {
					dst = applyMCPGuardrailHeaders(dst, "", true)
				}
			}
			continue
		}
		if !strings.EqualFold(k, "Mcp-Session-Id") && !strings.EqualFold(k, "Mcp-Protocol-Version") {
			continue
		}
		if len(vals) == 0 {
			continue
		}
		val := strings.TrimSpace(vals[0])
		if val == "" || containsHeaderControlChars(val) {
			continue
		}
		if dst == nil {
			dst = make(http.Header)
		}
		if dst.Get(k) == "" {
			dst.Set(k, val)
		}
	}
	return dst
}

// guardrailBlockHeadersForError returns block guardrail headers when err is a guardrail GatewayError.
func guardrailBlockHeadersForError(err error) http.Header {
	if err == nil {
		return nil
	}
	var gwErr *domain.GatewayError
	if errors.As(err, &gwErr) && strings.HasPrefix(gwErr.Code, "guardrail_") {
		return applyMCPGuardrailHeaders(nil, domain.GuardrailActionBlock, false)
	}
	return nil
}

func (h *Hub) resolveUpstreamAuth(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	orgID string,
	server *domain.MCPServer,
	callerMeta map[string]string,
	baseHeaders http.Header,
) (http.Header, *upstream.UpstreamAuthContext, upstream.Strategy) {
	reqHeaders := baseHeaders
	if reqHeaders == nil {
		reqHeaders = make(http.Header)
		for k, v := range callerMeta {
			reqHeaders.Set(k, v)
		}
	}

	var userCred *domain.MCPUserCredential
	teamID, userID, vkID := "", "", ""
	if idCtx != nil {
		teamID = idCtx.TeamID
		userID = idCtx.UserID
		vkID = idCtx.VirtualKeyID
		if userID != "" {
			userCred, _ = h.repo.GetMCPUserCredential(ctx, server.ID, userID)
		}
	}

	authCtx := &upstream.UpstreamAuthContext{
		ServerID:          server.ID,
		ServerSlug:        server.Slug,
		TargetURL:         server.EndpointURL,
		CallingOrgID:      orgID,
		CallingTeamID:     teamID,
		CallingUserID:     userID,
		CallingVirtualKey: vkID,
		DelegatedToken:    extractDelegatedBearerFromHeaders(reqHeaders),
	}
	strat, extraHeaders := h.authResolver.ResolveStrategy(ctx, server, userCred, reqHeaders)
	authCtx.ExtraHeaders = extraHeaders
	return reqHeaders, authCtx, strat
}

// ResolveServerSyncAuth resolves server-scoped upstream auth credentials and decrypted
// static headers for admin tool-discovery sync calls (non-user-delegated auth types).
func (h *Hub) ResolveServerSyncAuth(ctx context.Context, server *domain.MCPServer) (*upstream.UpstreamAuthContext, upstream.Strategy) {
	if h == nil || h.authResolver == nil || server == nil {
		return nil, nil
	}
	authType := strings.ToLower(strings.TrimSpace(server.AuthType))
	switch authType {
	case "", "none", "static", "oauth2_client_credentials", domain.MCPAuthVaultJWT, "aws_sigv4":
		authCtx := &upstream.UpstreamAuthContext{
			ServerID:     server.ID,
			ServerSlug:   server.Slug,
			TargetURL:    server.EndpointURL,
			CallingOrgID: server.OrgID,
		}
		strategy, extraHeaders := h.authResolver.ResolveStrategy(ctx, server, nil, nil)
		authCtx.ExtraHeaders = extraHeaders
		return authCtx, strategy
	default:
		// User-delegated auth modes have no end-user token during admin sync; still
		// pass decrypted static headers when present.
		decryptedStatic, err := DecryptStaticHeaders(h.vault, server.OrgID, server.ID, server.StaticHeaders)
		if err != nil {
			return &upstream.UpstreamAuthContext{
				ServerID:     server.ID,
				ServerSlug:   server.Slug,
				TargetURL:    server.EndpointURL,
				CallingOrgID: server.OrgID,
			}, &failingStrategy{authType: server.AuthType, err: fmt.Errorf("mcp static headers: %w", err)}
		}
		if len(decryptedStatic) == 0 {
			return nil, nil
		}
		return &upstream.UpstreamAuthContext{
			ServerID:     server.ID,
			ServerSlug:   server.Slug,
			TargetURL:    server.EndpointURL,
			CallingOrgID: server.OrgID,
			ExtraHeaders: decryptedStatic,
		}, upstream.NewNoAuthStrategy(decryptedStatic)
	}
}

func (h *Hub) recordMCPToolSpend(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	orgID, reqID string,
	server *domain.MCPServer,
	tool *domain.MCPTool,
) error {
	if h.spendRecorder == nil || tool == nil || tool.CostPerCallMicros <= 0 {
		return nil
	}
	teamID, userID, vkID := "", "", ""
	if idCtx != nil {
		teamID = idCtx.TeamID
		userID = idCtx.UserID
		vkID = idCtx.VirtualKeyID
	}
	if err := h.spendRecorder.Record(ctx, domain.SpendEvent{
		ID:                      "spend_" + uuid.NewString(),
		RequestID:               reqID,
		Protocol:                "mcp",
		ProtocolTarget:          fmt.Sprintf("mcp:%s/%s", server.Slug, tool.Name),
		OrgID:                   orgID,
		TeamID:                  teamID,
		UserID:                  userID,
		VirtualKeyID:            vkID,
		Endpoint:                "/mcp",
		PricingStatus:           domain.PricingStatusCustom,
		PricingProvenanceSource: "mcp-tool-cost",
		CostMicros:              tool.CostPerCallMicros,
		CreatedAt:               time.Now().UTC(),
	}); err != nil {
		return fmt.Errorf("persist MCP spend event: %w", err)
	}
	return nil
}

// HTTPDispatchResult holds the structured output of an HTTP MCP dispatch across all official specs.
type HTTPDispatchResult struct {
	HTTPStatus      int
	ExtraHeaders    http.Header
	IsBatch         bool
	IsNotification  bool
	SingleResponse  *JSONRPCResponse
	BatchResponses  []*JSONRPCResponse
	SubscriptionReq *JSONRPCRequest // non-nil when `subscriptions/listen` SSE stream should be opened
}

// DispatchHTTP executes an incoming HTTP MCP JSON-RPC request (single, batch, or notification)
// enforcing the gateway's active UI-selected MCP specification profile.
func (h *Hub) DispatchHTTP(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	routeKind string, // "hub", "scoped", "toolset"
	targetSlug string,
	r *http.Request,
	reqBody []byte,
) (*HTTPDispatchResult, error) {
	profile := h.ActiveProfile()
	settings := h.RuntimeSettings()

	msgs, isBatch, rpcErr := profile.ParseAndValidateBodyWithLimit(r, reqBody, settings.StrictSchemaValidation, h.effectiveMaxBatchSize())
	if rpcErr != nil {
		resp := &JSONRPCResponse{
			JSONRPC: "2.0",
			Error:   rpcErr,
		}
		//nolint:nilerr // MCP JSON-RPC returns parse/validation errors inside JSONRPCResponse.Error
		return &HTTPDispatchResult{
			HTTPStatus:     profile.HTTPStatusForResponse(false, resp),
			SingleResponse: resp,
		}, nil
	}

	dispatchSingle := func(parsed ParsedRPCMessage) (*JSONRPCResponse, http.Header, error) {
		switch routeKind {
		case "scoped":
			return h.dispatchScopedRequest(ctx, idCtx, targetSlug, &parsed.Request, parsed.Raw, r.Header, profile)
		case "toolset":
			return h.dispatchToolsetRequest(ctx, idCtx, targetSlug, &parsed.Request, r.Header, profile)
		default:
			return h.dispatchVirtualRequest(ctx, idCtx, &parsed.Request, r.Header, profile)
		}
	}

	if !isBatch {
		msg := msgs[0]
		if msg.Request.Method == "subscriptions/listen" && profile.Info().SupportsSubscriptionsPost {
			if routeKind == "scoped" {
				if errResp := h.authorizeScopedSubscription(ctx, idCtx, targetSlug, &msg.Request); errResp != nil {
					return &HTTPDispatchResult{
						HTTPStatus:     profile.HTTPStatusForResponse(false, errResp),
						SingleResponse: errResp,
					}, nil
				}
			}
			return &HTTPDispatchResult{
				HTTPStatus:      http.StatusOK,
				SubscriptionReq: &msg.Request,
			}, nil
		}

		resp, extraHdrs, err := dispatchSingle(msg)
		if err != nil {
			return nil, err
		}
		if msg.IsNotification && (resp == nil || resp.Error == nil) && profile.Version() != domain.MCPProtocolVersion20241105 {
			return &HTTPDispatchResult{
				HTTPStatus:     http.StatusAccepted,
				ExtraHeaders:   extraHdrs,
				IsNotification: true,
			}, nil
		}
		return &HTTPDispatchResult{
			HTTPStatus:     profile.HTTPStatusForResponse(msg.IsNotification, resp),
			ExtraHeaders:   extraHdrs,
			SingleResponse: resp,
		}, nil
	}

	batchOut := make([]*JSONRPCResponse, 0, len(msgs))
	var combinedHeaders http.Header
	for _, msg := range msgs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		resp, extraHdrs, err := dispatchSingle(msg)
		if err != nil {
			return nil, err
		}
		combinedHeaders = mergeMCPResponseHeaders(combinedHeaders, extraHdrs)
		if !msg.IsNotification && resp != nil {
			batchOut = append(batchOut, resp)
		}
	}
	if len(batchOut) == 0 {
		return &HTTPDispatchResult{
			HTTPStatus:     http.StatusAccepted,
			ExtraHeaders:   combinedHeaders,
			IsBatch:        true,
			IsNotification: true,
		}, nil
	}
	return &HTTPDispatchResult{
		HTTPStatus:     http.StatusOK,
		ExtraHeaders:   combinedHeaders,
		IsBatch:        true,
		BatchResponses: batchOut,
	}, nil
}

// DispatchVirtualHub routes calls to the multi-server virtual hub (`POST /mcp`).
func (h *Hub) DispatchVirtualHub(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	reqBody []byte,
	reqHeaders http.Header,
) (*JSONRPCResponse, http.Header, error) {
	profile := h.ActiveProfile()
	req := &http.Request{Header: reqHeaders}
	msgs, _, rpcErr := profile.ParseAndValidateBody(req, reqBody, false)
	if rpcErr != nil {
		//nolint:nilerr // MCP JSON-RPC returns parse/validation errors inside JSONRPCResponse.Error
		return &JSONRPCResponse{
			JSONRPC: "2.0",
			Error:   rpcErr,
		}, nil, nil
	}
	return h.dispatchVirtualRequest(ctx, idCtx, &msgs[0].Request, reqHeaders, profile)
}

func (h *Hub) dispatchVirtualRequest(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	jsonReq *JSONRPCRequest,
	reqHeaders http.Header,
	profile SpecProfile,
) (*JSONRPCResponse, http.Header, error) {
	switch jsonReq.Method {
	case "server/discover":
		if !profile.Info().SupportsServerDiscover {
			return methodNotFoundRPC(jsonReq.ID, jsonReq.Method, profile.Version()), nil, nil
		}
		return &JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      jsonReq.ID,
			Result: profile.ShapeResult("server/discover", map[string]any{
				"supportedVersions": []string{profile.Version()},
				"capabilities":      gatewayServerCapabilities(profile),
				"instructions":      "GoRoute AI Gateway MCP Virtual Hub",
			}),
		}, nil, nil
	case "initialize":
		if !profile.Info().RequiresInitialize {
			return methodNotFoundRPC(jsonReq.ID, "initialize (removed in "+profile.Version()+"; use server/discover or _meta)", profile.Version()), nil, nil
		}
		return &JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      jsonReq.ID,
			Result: map[string]any{
				"protocolVersion": profile.Version(),
				"capabilities":    gatewayServerCapabilities(profile),
				"serverInfo": map[string]any{
					"name":    "GoRoute AI Gateway MCP Hub",
					"version": profile.Version(),
				},
			},
		}, nil, nil
	case "notifications/initialized":
		if !profile.Info().RequiresInitialize {
			return methodNotFoundRPC(jsonReq.ID, jsonReq.Method, profile.Version()), nil, nil
		}
		return &JSONRPCResponse{JSONRPC: "2.0", ID: jsonReq.ID, Result: map[string]any{}}, nil, nil
	case "ping":
		if !profile.SupportsMethod("ping") {
			return methodNotFoundRPC(jsonReq.ID, jsonReq.Method, profile.Version()), nil, nil
		}
		return &JSONRPCResponse{JSONRPC: "2.0", ID: jsonReq.ID, Result: map[string]any{}}, nil, nil
	case "tools/list":
		resp, hdrs, err := h.handleVirtualToolsList(ctx, idCtx, jsonReq.ID, profile)
		if h.instruments != nil {
			status := "ok"
			if err != nil || (resp != nil && resp.Error != nil) {
				status = "error"
			}
			h.instruments.RecordMCPRequest(ctx, "tools/list", status)
		}
		return resp, hdrs, err
	case "tools/call":
		return h.handleVirtualToolsCall(ctx, idCtx, jsonReq, reqHeaders, profile)
	default:
		return &JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      jsonReq.ID,
			Error: &JSONRPCError{
				Code:    CodeMethodNotFound,
				Message: fmt.Sprintf("method %q not supported on virtual hub route; use scoped /mcp/{serverSlug}", jsonReq.Method),
			},
		}, nil, nil
	}
}

func gatewayServerCapabilities(profile SpecProfile) map[string]any {
	caps := map[string]any{
		"tools": map[string]any{"listChanged": true},
	}
	if !profile.SupportsMethod("ping") {
		caps["resources"] = map[string]any{"subscribe": true, "listChanged": true}
		caps["prompts"] = map[string]any{"listChanged": true}
	}
	return caps
}

func methodNotFoundRPC(id any, method, version string) *JSONRPCResponse {
	return &JSONRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &JSONRPCError{
			Code:    CodeMethodNotFound,
			Message: fmt.Sprintf("method %q not supported in MCP specification %s", method, version),
		},
	}
}

// DispatchScopedServer routes calls directly to a specific MCP server (`POST /mcp/{serverSlug}`).
func (h *Hub) DispatchScopedServer(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	serverSlug string,
	reqBody []byte,
	reqHeaders http.Header,
) (*JSONRPCResponse, http.Header, error) {
	profile := h.ActiveProfile()
	msgs, _, rpcErr := profile.ParseAndValidateBody(&http.Request{Header: reqHeaders}, reqBody, false)
	if rpcErr != nil {
		//nolint:nilerr // MCP JSON-RPC returns parse/validation errors inside JSONRPCResponse.Error
		return &JSONRPCResponse{
			JSONRPC: "2.0",
			Error:   rpcErr,
		}, nil, nil
	}
	return h.dispatchScopedRequest(ctx, idCtx, serverSlug, &msgs[0].Request, msgs[0].Raw, reqHeaders, profile)
}

func (h *Hub) dispatchScopedRequest(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	serverSlug string,
	jsonReq *JSONRPCRequest,
	reqBody []byte,
	reqHeaders http.Header,
	profile SpecProfile,
) (*JSONRPCResponse, http.Header, error) {
	serverSlug = strings.TrimSpace(serverSlug)
	orgID := ""
	if idCtx != nil {
		orgID = idCtx.OrgID
	}

	server, err := h.repo.GetMCPServerBySlug(ctx, orgID, serverSlug)
	if err != nil || !server.IsActive {
		return &JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      jsonReq.ID,
			Error: &JSONRPCError{
				Code:    CodeInvalidRequest,
				Message: fmt.Sprintf("mcp server %q not found or inactive", serverSlug),
			},
		}, nil, nil
	}

	if h.rbac != nil {
		if err := h.rbac.AuthorizeMCPServer(idCtx, serverSlug); err != nil {
			h.recordAudit(ctx, idCtx, "mcp.rbac.denied", "mcp_server", serverSlug, map[string]any{
				"operation": "jsonrpc",
				"reason":    err.Error(),
			})
			return &JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      jsonReq.ID,
				Error: &JSONRPCError{
					Code:    CodeInvalidRequest,
					Message: fmt.Sprintf("Forbidden: %v", err),
				},
			}, nil, nil
		}
	}

	if !profile.SupportsMethod(jsonReq.Method) {
		return methodNotFoundRPC(jsonReq.ID, jsonReq.Method, profile.Version()), nil, nil
	}

	if jsonReq.Method == "tools/call" {
		return h.dispatchScopedToolsCall(ctx, idCtx, serverSlug, jsonReq, reqHeaders, profile)
	}

	if err := h.authorizeScopedProtocolMethod(ctx, idCtx, serverSlug, jsonReq.Method); err != nil {
		return scopedJSONRPCError(jsonReq.ID, fmt.Sprintf("Forbidden: %v", err)), nil, nil
	}
	if h.customAuthorizer != nil {
		if err := auth.EvaluateAuthorizer(ctx, h.customAuthorizer, &auth.AuthzRequest{
			Identity:     idCtx,
			Action:       auth.AuthzActionMCPToolCall,
			ResourceType: "mcp_method",
			ResourceID:   serverSlug + "/" + jsonReq.Method,
			MCPServer:    serverSlug,
			MCPTool:      jsonReq.Method,
			Metadata: map[string]string{
				"mcp_method": jsonReq.Method,
			},
		}); err != nil {
			return scopedJSONRPCError(jsonReq.ID, err.Error()), nil, nil
		}
	}
	scopedReqID := fmt.Sprint(jsonReq.ID)
	if scopedReqID == "" || scopedReqID == "<nil>" {
		scopedReqID = "req_" + uuid.NewString()
	}
	releaseScopedQuota, quotaErr := h.acquireMCPToolQuota(ctx, idCtx, server, scopedReqID)
	if quotaErr != nil {
		return scopedJSONRPCError(jsonReq.ID, quotaErr.Error()), nil, nil
	}
	defer releaseScopedQuota(0, 0, 0)

	var cacheKey string
	if h.cache != nil && jsonReq.Method == "tools/list" {
		keyPrefix := ""
		if idCtx != nil {
			keyPrefix = idCtx.KeyPrefix
		}
		cacheKey = h.cache.ComputeCacheKey(orgID, keyPrefix, serverSlug, "tools/list", nil, server.ConfigVersion)
		if cachedResp, ok := h.cache.Get(ctx, cacheKey); ok {
			if errResp := h.verifyCachedListPinning(ctx, server, jsonReq); errResp != nil {
				return errResp, nil, nil
			}
			shapedCopy := *cachedResp
			shapedCopy.ID = jsonReq.ID
			shapedCopy.Result = h.filterScopedToolsListResult(ctx, idCtx, serverSlug, shapedCopy.Result)
			shapedCopy.Result = profile.ShapeResult(jsonReq.Method, shapedCopy.Result)
			return &shapedCopy, nil, nil
		}
	}

	isGuardedMethod := jsonReq.Method == "resources/read" || jsonReq.Method == "prompts/get"
	var (
		preAction domain.GuardrailAction
	)
	if isGuardedMethod && (h.guardrails != nil || h.pipeline != nil) {
		var paramsMap map[string]any
		if len(jsonReq.Params) > 0 {
			_ = decodeJSONWithNumbers(jsonReq.Params, &paramsMap)
		}
		preOut, err := h.evaluatePreMCPGuardrails(ctx, idCtx, orgID, jsonReq.Method, paramsMap)
		if err != nil {
			return scopedJSONRPCError(jsonReq.ID, fmt.Sprintf("guardrail blocked %s: %v", jsonReq.Method, err)), applyMCPGuardrailHeaders(nil, domain.GuardrailActionBlock, false), nil
		}
		if preOut != nil {
			preAction = preOut.AppliedAction
		}
	}

	_, authCtx, authStrategy := h.resolveUpstreamAuth(ctx, idCtx, orgID, server, nil, reqHeaders)
	resp, rawRespHeaders, err := h.dispatcher.Dispatch(ctx, server, authStrategy, authCtx, reqBody, reqHeaders)
	respHeaders := SanitizeUpstreamResponseHeaders(rawRespHeaders)
	if h.instruments != nil {
		status := "ok"
		if err != nil || (resp != nil && resp.Error != nil) {
			status = "error"
		}
		h.instruments.RecordMCPRequest(ctx, jsonReq.Method, status)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("upstream dispatch error: %w", err)
	}
	if resp == nil {
		return nil, respHeaders, nil
	}

	respHeaders = applyMCPGuardrailHeaders(respHeaders, preAction, false)
	if isGuardedMethod && resp.Result != nil {
		postOut, err := h.evaluatePostMCPGuardrails(ctx, idCtx, orgID, jsonReq.Method, resp)
		if err != nil {
			return scopedJSONRPCError(jsonReq.ID, fmt.Sprintf("guardrail result inspection failed: %v", err)), applyMCPGuardrailHeaders(respHeaders, domain.GuardrailActionBlock, false), nil
		}
		if postOut != nil {
			respHeaders = applyMCPGuardrailHeaders(respHeaders, postOut.AppliedAction, postOut.Redacted)
		}
	}

	if cacheKey != "" && h.cache != nil && ShouldCache(jsonReq.Method, resp) {
		_ = h.cache.Set(ctx, cacheKey, resp, 5*time.Minute)
	}

	if resp.Result != nil {
		if jsonReq.Method == "tools/list" {
			resp.Result = h.filterScopedToolsListResult(ctx, idCtx, serverSlug, resp.Result)
		}
		resp.Result = profile.ShapeResult(jsonReq.Method, resp.Result)
	}
	return resp, respHeaders, nil
}

func scopedJSONRPCError(id any, message string) *JSONRPCResponse {
	return &JSONRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &JSONRPCError{
			Code:    CodeInvalidRequest,
			Message: message,
		},
	}
}

func (h *Hub) dispatchScopedToolsCall(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	serverSlug string,
	jsonReq *JSONRPCRequest,
	reqHeaders http.Header,
	profile SpecProfile,
) (*JSONRPCResponse, http.Header, error) {
	var toolCallParams struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if len(jsonReq.Params) > 0 {
		_ = decodeJSONWithNumbers(jsonReq.Params, &toolCallParams)
	}

	callerMeta := make(map[string]string, len(reqHeaders))
	for k := range reqHeaders {
		callerMeta[k] = reqHeaders.Get(k)
	}

	callResp, err := h.CallTool(ctx, idCtx, ToolCallInput{
		ServerSlug: serverSlug,
		ToolName:   toolCallParams.Name,
		Arguments:  toolCallParams.Arguments,
	}, CallMetadata{
		ProtocolVersion: profile.Version(),
		RequestID:       fmt.Sprint(jsonReq.ID),
		CallerMetadata:  callerMeta,
	})
	if err != nil {
		return scopedJSONRPCError(jsonReq.ID, err.Error()), guardrailBlockHeadersForError(err), nil
	}

	return &JSONRPCResponse{
		JSONRPC: "2.0",
		ID:      jsonReq.ID,
		Result:  buildCallToolResultMap(callResp, profile),
	}, applyMCPGuardrailHeaders(nil, callResp.GuardrailAction, callResp.GuardrailOutputRedacted), nil
}

func (h *Hub) authorizeScopedSubscription(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	serverSlug string,
	jsonReq *JSONRPCRequest,
) *JSONRPCResponse {
	serverSlug = strings.TrimSpace(serverSlug)
	orgID := ""
	if idCtx != nil {
		orgID = idCtx.OrgID
	}
	server, err := h.repo.GetMCPServerBySlug(ctx, orgID, serverSlug)
	if err != nil || server == nil || !server.IsActive {
		return scopedJSONRPCError(jsonReq.ID, fmt.Sprintf("mcp server %q not found or inactive", serverSlug))
	}
	if h.rbac != nil {
		if err := h.rbac.AuthorizeMCPServer(idCtx, serverSlug); err != nil {
			h.recordAudit(ctx, idCtx, "mcp.rbac.denied", "mcp_server", serverSlug, map[string]any{
				"operation": jsonReq.Method,
				"reason":    err.Error(),
			})
			return scopedJSONRPCError(jsonReq.ID, fmt.Sprintf("Forbidden: %v", err))
		}
	}
	if err := h.authorizeScopedProtocolMethod(ctx, idCtx, serverSlug, jsonReq.Method); err != nil {
		return scopedJSONRPCError(jsonReq.ID, fmt.Sprintf("Forbidden: %v", err))
	}
	if h.customAuthorizer != nil {
		if err := auth.EvaluateAuthorizer(ctx, h.customAuthorizer, &auth.AuthzRequest{
			Identity:     idCtx,
			Action:       auth.AuthzActionMCPToolCall,
			ResourceType: "mcp_method",
			ResourceID:   serverSlug + "/" + jsonReq.Method,
			MCPServer:    serverSlug,
			MCPTool:      jsonReq.Method,
			Metadata: map[string]string{
				"mcp_method": jsonReq.Method,
			},
		}); err != nil {
			return scopedJSONRPCError(jsonReq.ID, err.Error())
		}
	}
	reqID := fmt.Sprint(jsonReq.ID)
	if reqID == "" || reqID == "<nil>" {
		reqID = "req_" + uuid.NewString()
	}
	releaseQuota, quotaErr := h.acquireMCPToolQuota(ctx, idCtx, server, reqID)
	if quotaErr != nil {
		return scopedJSONRPCError(jsonReq.ID, quotaErr.Error())
	}
	releaseQuota(0, 0, 0)
	return nil
}

func (h *Hub) verifyCachedListPinning(ctx context.Context, server *domain.MCPServer, jsonReq *JSONRPCRequest) *JSONRPCResponse {
	if server == nil || server.PinnedToolHash == "" {
		return nil
	}
	tools, err := h.repo.ListMCPTools(ctx, server.ID)
	if err != nil {
		return scopedJSONRPCError(jsonReq.ID, fmt.Sprintf("Tool pinning violation: failed to load catalog: %v", err))
	}
	for _, t := range tools {
		if err := verifyToolDefinitionPinning(h.guardrails, t, server.PinnedToolHash); err != nil {
			return scopedJSONRPCError(jsonReq.ID, fmt.Sprintf("Tool pinning violation: %v", err))
		}
	}
	return nil
}

// DispatchToolset routes calls to a curated toolset (`POST /mcp/toolsets/{toolsetSlug}`).
func (h *Hub) DispatchToolset(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	toolsetSlug string,
	reqBody []byte,
	reqHeaders http.Header,
) (*JSONRPCResponse, http.Header, error) {
	profile := h.ActiveProfile()
	msgs, _, rpcErr := profile.ParseAndValidateBody(&http.Request{Header: reqHeaders}, reqBody, false)
	if rpcErr != nil {
		//nolint:nilerr // MCP JSON-RPC returns parse/validation errors inside JSONRPCResponse.Error
		return &JSONRPCResponse{
			JSONRPC: "2.0",
			Error:   rpcErr,
		}, nil, nil
	}
	return h.dispatchToolsetRequest(ctx, idCtx, toolsetSlug, &msgs[0].Request, reqHeaders, profile)
}

func (h *Hub) dispatchToolsetRequest(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	toolsetSlug string,
	jsonReq *JSONRPCRequest,
	reqHeaders http.Header,
	profile SpecProfile,
) (*JSONRPCResponse, http.Header, error) {
	toolsetSlug = strings.TrimSpace(toolsetSlug)
	orgID := ""
	if idCtx != nil {
		orgID = idCtx.OrgID
	}

	toolset, err := h.repo.GetMCPToolsetBySlug(ctx, orgID, toolsetSlug)
	if err != nil || toolset == nil || !toolset.IsActive {
		//nolint:nilerr // MCP JSON-RPC returns missing or inactive toolset inside JSONRPCResponse.Error
		return &JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      jsonReq.ID,
			Error: &JSONRPCError{
				Code:    CodeInvalidRequest,
				Message: fmt.Sprintf("toolset %q not found or inactive", toolsetSlug),
			},
		}, nil, nil
	}
	if h.rbac != nil {
		if rbacErr := h.rbac.AuthorizeMCPToolset(idCtx, toolsetSlug); rbacErr != nil {
			h.recordAudit(ctx, idCtx, "mcp.rbac.denied", "mcp_toolset", toolsetSlug, map[string]any{
				"operation": jsonReq.Method,
				"reason":    rbacErr.Error(),
			})
			return &JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      jsonReq.ID,
				Error: &JSONRPCError{
					Code:    CodeInvalidRequest,
					Message: fmt.Sprintf("Forbidden: %v", rbacErr),
				},
			}, nil, nil
		}
	}

	switch jsonReq.Method {
	case "server/discover":
		if !profile.Info().SupportsServerDiscover {
			return methodNotFoundRPC(jsonReq.ID, jsonReq.Method, profile.Version()), nil, nil
		}
		return &JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      jsonReq.ID,
			Result: profile.ShapeResult("server/discover", map[string]any{
				"supportedVersions": []string{profile.Version()},
				"capabilities":      map[string]any{"tools": map[string]any{"listChanged": false}},
			}),
		}, nil, nil
	case "initialize":
		if !profile.Info().RequiresInitialize {
			return methodNotFoundRPC(jsonReq.ID, jsonReq.Method, profile.Version()), nil, nil
		}
		return &JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      jsonReq.ID,
			Result: map[string]any{
				"protocolVersion": profile.Version(),
				"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
				"serverInfo":      map[string]any{"name": "GoRoute Toolset " + toolsetSlug, "version": profile.Version()},
			},
		}, nil, nil
	case "tools/list":
		allowedTools := make([]map[string]any, 0, len(toolset.ToolIDs))
		for _, toolID := range toolset.ToolIDs {
			tool, err := h.repo.GetMCPTool(ctx, toolID)
			if err != nil || !tool.IsActive {
				continue
			}
			server, err := h.repo.GetMCPServer(ctx, tool.ServerID)
			if err != nil || !server.IsActive {
				continue
			}
			if h.rbac != nil && h.rbac.AuthorizeMCPServer(idCtx, server.Slug) != nil {
				continue
			}
			if h.authorizeToolCall(ctx, idCtx, server.Slug, tool.Name, false) != nil {
				continue
			}
			inSchema := tool.InputSchema
			if inSchema == nil {
				inSchema = map[string]any{"type": "object"}
			}
			allowedTools = append(allowedTools, map[string]any{
				"name":        tool.Name,
				"description": tool.Description,
				"inputSchema": inSchema,
			})
		}
		return &JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      jsonReq.ID,
			Result: profile.ShapeResult("tools/list", map[string]any{
				"tools": allowedTools,
			}),
		}, nil, nil

	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		_ = decodeJSONWithNumbers(jsonReq.Params, &params)
		if params.Name == "" {
			return &JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      jsonReq.ID,
				Error: &JSONRPCError{
					Code:    CodeInvalidParams,
					Message: "missing tool name in tools/call",
				},
			}, nil, nil
		}

		// Find tool in toolset
		var targetServer *domain.MCPServer
		for _, toolID := range toolset.ToolIDs {
			tool, err := h.repo.GetMCPTool(ctx, toolID)
			if err == nil && tool.Name == params.Name && tool.IsActive {
				server, err := h.repo.GetMCPServer(ctx, tool.ServerID)
				if err == nil && server.IsActive {
					targetServer = server
					break
				}
			}
		}

		if targetServer == nil {
			return &JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      jsonReq.ID,
				Error: &JSONRPCError{
					Code:    CodeMethodNotFound,
					Message: fmt.Sprintf("tool %q is not member of toolset %q", params.Name, toolsetSlug),
				},
			}, nil, nil
		}

		// Scoped dispatch to target server via CallTool
		callerMeta := make(map[string]string)
		for k := range reqHeaders {
			callerMeta[k] = reqHeaders.Get(k)
		}
		callResp, err := h.CallTool(ctx, idCtx, ToolCallInput{
			ServerSlug:       targetServer.Slug,
			ToolName:         params.Name,
			Arguments:        params.Arguments,
			DisableMetaTools: true,
		}, CallMetadata{
			ProtocolVersion: profile.Version(),
			RequestID:       fmt.Sprint(jsonReq.ID),
			CallerMetadata:  callerMeta,
		})
		if err != nil {
			return &JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      jsonReq.ID,
				Error: &JSONRPCError{
					Code:    CodeInvalidRequest,
					Message: err.Error(),
				},
			}, guardrailBlockHeadersForError(err), nil
		}

		return &JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      jsonReq.ID,
			Result:  buildCallToolResultMap(callResp, profile),
		}, applyMCPGuardrailHeaders(nil, callResp.GuardrailAction, callResp.GuardrailOutputRedacted), nil

	default:
		return &JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      jsonReq.ID,
			Error: &JSONRPCError{
				Code:    CodeMethodNotFound,
				Message: fmt.Sprintf("method %q not supported on toolset route", jsonReq.Method),
			},
		}, nil, nil
	}
}

func (h *Hub) handleVirtualToolsList(ctx context.Context, idCtx *domain.IdentityContext, id any, profile SpecProfile) (*JSONRPCResponse, http.Header, error) {
	orgID := ""
	if idCtx != nil {
		orgID = idCtx.OrgID
	}

	servers, err := h.repo.ListMCPServers(ctx, orgID)
	if err != nil {
		return nil, nil, err
	}

	aggregatedTools := make([]map[string]any, 0)
	serverOutcomes := make(map[string]string)

	for _, s := range servers {
		if !s.IsActive {
			continue
		}
		if h.rbac != nil && h.rbac.AuthorizeMCPServer(idCtx, s.Slug) != nil {
			continue
		}

		tools, err := h.repo.ListMCPTools(ctx, s.ID)
		if err != nil {
			serverOutcomes[s.Slug] = "error: " + err.Error()
			continue
		}

		shownCount := 0
		for _, t := range tools {
			if t != nil && t.IsActive {
				if h.authorizeToolCall(ctx, idCtx, s.Slug, t.Name, false) != nil {
					continue
				}
				inSchema := t.InputSchema
				if inSchema == nil {
					inSchema = map[string]any{"type": "object"}
				}
				aggregatedTools = append(aggregatedTools, map[string]any{
					"name":        t.Name,
					"description": t.Description,
					"inputSchema": inSchema,
				})
				shownCount++
			}
		}
		serverOutcomes[s.Slug] = fmt.Sprintf("ok: %d tools", shownCount)
	}

	return &JSONRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: profile.ShapeResult("tools/list", map[string]any{
			"tools": aggregatedTools,
			"_meta": map[string]any{
				"goroute.ai/server_outcomes": serverOutcomes,
			},
		}),
	}, nil, nil
}

func (h *Hub) handleVirtualToolsCall(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	req *JSONRPCRequest,
	reqHeaders http.Header,
	profile SpecProfile,
) (*JSONRPCResponse, http.Header, error) {
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	_ = decodeJSONWithNumbers(req.Params, &params)
	if params.Name == "" {
		return &JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &JSONRPCError{
				Code:    CodeInvalidParams,
				Message: "missing tool name in tools/call params",
			},
		}, nil, nil
	}

	callerMeta := make(map[string]string)
	for k := range reqHeaders {
		callerMeta[k] = reqHeaders.Get(k)
	}

	callResp, err := h.CallTool(ctx, idCtx, ToolCallInput{
		ServerSlug: "", // Let CallTool perform unambiguous resolution
		ToolName:   params.Name,
		Arguments:  params.Arguments,
	}, CallMetadata{
		ProtocolVersion: profile.Version(),
		RequestID:       fmt.Sprint(req.ID),
		CallerMetadata:  callerMeta,
	})

	if err != nil {
		var ambErr *AmbiguousToolError
		code := CodeInvalidRequest
		if errors.As(err, &ambErr) {
			code = CodeInvalidParams
		} else if strings.Contains(strings.ToLower(err.Error()), "not found") {
			code = CodeMethodNotFound
		}
		return &JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &JSONRPCError{
				Code:    code,
				Message: err.Error(),
			},
		}, guardrailBlockHeadersForError(err), nil
	}

	return &JSONRPCResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  buildCallToolResultMap(callResp, profile),
	}, applyMCPGuardrailHeaders(nil, callResp.GuardrailAction, callResp.GuardrailOutputRedacted), nil
}

func buildCallToolResultMap(callResp *CallToolResponse, profile SpecProfile) map[string]any {
	content := callResp.Content
	if content == nil {
		content = []ToolContent{}
	}
	resMap := map[string]any{
		"content": content,
	}
	if callResp.IsError {
		resMap["isError"] = true
	}
	if callResp.StructuredContent != nil && profile.Info().SupportsStructuredContent {
		resMap["structuredContent"] = callResp.StructuredContent
	}
	if callResp.ResultType != "" {
		resMap["resultType"] = callResp.ResultType
	}
	if len(callResp.Meta) > 0 {
		resMap["_meta"] = callResp.Meta
	}
	if shaped, ok := profile.ShapeResult("tools/call", resMap).(map[string]any); ok {
		return shaped
	}
	return resMap
}

func extractCallToolResponse(result any) (*CallToolResponse, error) {
	if result == nil {
		return &CallToolResponse{}, nil
	}

	resMap, ok := result.(map[string]any)
	if !ok {
		return &CallToolResponse{
			Content: []ToolContent{
				{
					Type: "text",
					Text: fmt.Sprint(result),
				},
			},
		}, nil
	}

	callResp := &CallToolResponse{}

	// isError
	if ie, exists := resMap["isError"]; exists {
		if b, ok := ie.(bool); ok {
			callResp.IsError = b
		}
	} else if ie, exists := resMap["is_error"]; exists {
		if b, ok := ie.(bool); ok {
			callResp.IsError = b
		}
	}

	// _meta
	if m, exists := resMap["_meta"]; exists {
		if metaMap, ok := m.(map[string]any); ok {
			callResp.Meta = metaMap
		}
	}
	if sc, exists := resMap["structuredContent"]; exists {
		callResp.StructuredContent = sc
	}
	if rt, exists := resMap["resultType"]; exists {
		if rts, ok := rt.(string); ok {
			callResp.ResultType = rts
		}
	}

	decodeContentItem := func(itemMap map[string]any) ToolContent {
		tc := ToolContent{
			Type: fmt.Sprint(itemMap["type"]),
		}
		if txt, ok := itemMap["text"].(string); ok {
			tc.Text = txt
		}
		if data, ok := itemMap["data"].(string); ok {
			tc.Data = data
		}
		if mime, ok := itemMap["mimeType"].(string); ok {
			tc.MimeType = mime
		}
		if uri, ok := itemMap["uri"].(string); ok {
			tc.URI = uri
		}
		if name, ok := itemMap["name"].(string); ok {
			tc.Name = name
		}
		if title, ok := itemMap["title"].(string); ok {
			tc.Title = title
		}
		if desc, ok := itemMap["description"].(string); ok {
			tc.Description = desc
		}
		if res, ok := itemMap["resource"].(map[string]any); ok {
			tc.Resource = res
		}
		if ann, ok := itemMap["annotations"].(map[string]any); ok {
			tc.Annotations = ann
		}
		if m, ok := itemMap["_meta"].(map[string]any); ok {
			tc.Meta = m
		}
		return tc
	}

	// content
	if rawContent, exists := resMap["content"]; exists {
		switch c := rawContent.(type) {
		case []ToolContent:
			callResp.Content = c
		case []any:
			for _, item := range c {
				if itemMap, ok := item.(map[string]any); ok {
					callResp.Content = append(callResp.Content, decodeContentItem(itemMap))
				}
			}
		case []map[string]any:
			for _, itemMap := range c {
				callResp.Content = append(callResp.Content, decodeContentItem(itemMap))
			}
		}
	}

	return callResp, nil
}

func auditActorID(idCtx *domain.IdentityContext) string {
	if idCtx == nil {
		return ""
	}
	if idCtx.VirtualKeyID != "" {
		return idCtx.VirtualKeyID
	}
	if idCtx.UserID != "" {
		return idCtx.UserID
	}
	return idCtx.KeyPrefix
}

func minPositiveMCPInt(a, b int) int {
	if a <= 0 {
		return b
	}
	if b <= 0 || a < b {
		return a
	}
	return b
}

func matchesMCPModelPattern(pattern, serverSlug string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	slug := strings.ToLower(strings.TrimSpace(serverSlug))
	switch p {
	case "mcp", "mcp/*", "mcp:*":
		return true
	}
	if slug != "" && (p == slug || p == "mcp/"+slug || p == "mcp:"+slug) {
		return true
	}
	return false
}

func (h *Hub) acquireMCPToolQuota(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	targetServer *domain.MCPServer,
	reqID string,
) (func(actualInput, actualOutput int, actualCostMicros int64), error) {
	noop := func(int, int, int64) {}
	if h == nil || h.limiter == nil {
		return noop, nil
	}
	orgID := ""
	serverSlug := metaToolScopeSlug
	var serverDesc domain.RateLimitDescriptor
	if targetServer != nil {
		orgID = targetServer.OrgID
		serverSlug = targetServer.Slug
		serverDesc = domain.RateLimitDescriptor{
			PolicyID:     targetServer.ID,
			ScopeType:    domain.QuotaScopeMCPServer,
			ScopeID:      targetServer.ID,
			ModelPattern: "*",
			RPMLimit:     targetServer.RPMLimit,
		}
	}
	if orgID == "" && idCtx != nil {
		orgID = idCtx.OrgID
	}
	if orgID == "" && targetServer == nil {
		return noop, nil
	}

	var keyDesc, teamDesc domain.RateLimitDescriptor
	if idCtx != nil && idCtx.VirtualKeyID != "" {
		keyDesc = domain.RateLimitDescriptor{
			PolicyID:     idCtx.VirtualKeyID,
			ScopeType:    domain.QuotaScopeKey,
			ScopeID:      idCtx.VirtualKeyID,
			ModelPattern: "mcp",
			RPMLimit:     idCtx.KeyMCPRPMLimit,
		}
	}
	if idCtx != nil && idCtx.TeamID != "" {
		teamDesc = domain.RateLimitDescriptor{
			PolicyID:     idCtx.TeamID,
			ScopeType:    domain.QuotaScopeTeam,
			ScopeID:      idCtx.TeamID,
			ModelPattern: "mcp",
			RPMLimit:     idCtx.TeamMCPRPMLimit,
		}
	}

	if h.repo != nil && orgID != "" {
		if qRepo, ok := h.repo.(storage.QuotaPolicyRepository); ok && qRepo != nil {
			policies, err := qRepo.ListQuotaPolicies(ctx, storage.QuotaPolicyFilter{
				OrgID:      orgID,
				ActiveOnly: true,
			})
			if err != nil {
				return nil, &domain.GatewayError{
					StatusCode:    http.StatusServiceUnavailable,
					Type:          domain.ErrorTypeRateLimit,
					Code:          "quota_policy_unavailable",
					Message:       "Unable to evaluate MCP quota policies",
					RetryAfterSec: 5,
				}
			}
			for _, qp := range policies {
				if qp == nil || !qp.IsActive {
					continue
				}
				switch qp.ScopeType {
				case domain.QuotaScopeMCPServer:
					if targetServer != nil && (qp.ScopeID == "*" || qp.ScopeID == targetServer.ID || qp.ScopeID == targetServer.Slug) {
						serverDesc.RPMLimit = minPositiveMCPInt(serverDesc.RPMLimit, qp.RPMLimit)
						serverDesc.MaxConcurrent = minPositiveMCPInt(serverDesc.MaxConcurrent, qp.MaxConcurrent)
					}
				case domain.QuotaScopeKey, domain.QuotaScopeModelPerKey:
					if idCtx != nil && idCtx.VirtualKeyID != "" && (qp.ScopeID == idCtx.VirtualKeyID || qp.ScopeID == "*") && matchesMCPModelPattern(qp.ModelPattern, serverSlug) {
						keyDesc.RPMLimit = minPositiveMCPInt(keyDesc.RPMLimit, qp.RPMLimit)
						keyDesc.MaxConcurrent = minPositiveMCPInt(keyDesc.MaxConcurrent, qp.MaxConcurrent)
					}
				case domain.QuotaScopeTeam, domain.QuotaScopeModelPerTeam:
					if idCtx != nil && idCtx.TeamID != "" && (qp.ScopeID == idCtx.TeamID || qp.ScopeID == "*") && matchesMCPModelPattern(qp.ModelPattern, serverSlug) {
						teamDesc.RPMLimit = minPositiveMCPInt(teamDesc.RPMLimit, qp.RPMLimit)
						teamDesc.MaxConcurrent = minPositiveMCPInt(teamDesc.MaxConcurrent, qp.MaxConcurrent)
					}
				}
			}
		}
	}

	var descriptors []domain.RateLimitDescriptor
	if serverDesc.ScopeID != "" && serverDesc.HasLimits() {
		descriptors = append(descriptors, serverDesc)
	}
	if keyDesc.ScopeID != "" && keyDesc.HasLimits() {
		descriptors = append(descriptors, keyDesc)
	}
	if teamDesc.ScopeID != "" && teamDesc.HasLimits() {
		descriptors = append(descriptors, teamDesc)
	}
	if len(descriptors) == 0 {
		return noop, nil
	}
	return h.limiter.AcquireDescriptors(ctx, orgID, reqID, 0, 0, 0, descriptors)
}

func (h *Hub) recordAudit(ctx context.Context, idCtx *domain.IdentityContext, action, resource, resourceID string, details map[string]any) {
	if h == nil || h.repo == nil {
		return
	}
	orgID := ""
	if idCtx != nil {
		orgID = idCtx.OrgID
	}
	if err := h.repo.RecordAuditLog(ctx, &domain.AuditLog{
		OrgID:      orgID,
		ActorID:    auditActorID(idCtx),
		Action:     action,
		Resource:   resource,
		ResourceID: resourceID,
		Details:    details,
	}); err != nil {
		logger.WarnContext(ctx, "MCP audit persistence or SIEM enqueue failed",
			slog.String("component", "mcp"),
			slog.String("error", redaction.Error(err)),
		)
	}
}

func extractDelegatedBearerFromHeaders(h http.Header) string {
	if len(h) == 0 {
		return ""
	}
	for _, hdr := range []string{"X-GoRoute-End-User-Token", "X-End-User-Token"} {
		if val := strings.TrimSpace(h.Get(hdr)); val != "" {
			return stripBearerPrefix(val)
		}
	}
	if authHdr := strings.TrimSpace(h.Get("Authorization")); authHdr != "" {
		tok := stripBearerPrefix(authHdr)
		if strings.Count(tok, ".") == 2 && !strings.HasPrefix(tok, "sk-gw-") {
			return tok
		}
	}
	return ""
}
