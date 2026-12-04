package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/mcp"
)

// handleMCPVirtualHub serves `POST /mcp` — Virtual Hub with tools/list aggregation across authorized servers.
func (s *GatewayServer) handleMCPVirtualHub(w http.ResponseWriter, r *http.Request) {
	s.handleMCPHTTPDispatch(w, r, "hub", "")
}

// handleMCPSubscriptionsListen serves `GET /mcp/subscriptions/listen` — Client SSE multiplexed notifications.
func (s *GatewayServer) handleMCPSubscriptionsListen(w http.ResponseWriter, r *http.Request) {
	idCtx := auth.IdentityFromContext(r.Context())
	if idCtx == nil {
		writeJSONRPC(w, http.StatusOK, &mcp.JSONRPCResponse{
			JSONRPC: "2.0",
			Error: &mcp.JSONRPCError{
				Code:    mcp.CodeInvalidRequest,
				Message: "Unauthenticated: missing identity context",
			},
		}, nil)
		return
	}

	if s.mcpHub != nil && s.mcpHub.Subscriptions() != nil {
		s.mcpHub.Subscriptions().ServeSSEStream(w, r, idCtx)
		return
	}

	http.Error(w, "MCP subscriptions disabled", http.StatusServiceUnavailable)
}

// handleMCPScopedServer serves `POST /mcp/{serverSlug}` — Direct routing to a specific registered MCP server.
func (s *GatewayServer) handleMCPScopedServer(w http.ResponseWriter, r *http.Request) {
	serverSlug := chi.URLParam(r, "serverSlug")
	if serverSlug == "" {
		writeJSONRPC(w, http.StatusOK, &mcp.JSONRPCResponse{
			JSONRPC: "2.0",
			Error: &mcp.JSONRPCError{
				Code:    mcp.CodeInvalidRequest,
				Message: "missing server slug in URL path",
			},
		}, nil)
		return
	}

	s.handleMCPHTTPDispatch(w, r, "scoped", serverSlug)
}

// handleMCPToolset serves `POST /mcp/toolsets/{toolsetSlug}` — Curated subset of tools aggregated into a single route.
func (s *GatewayServer) handleMCPToolset(w http.ResponseWriter, r *http.Request) {
	toolsetSlug := chi.URLParam(r, "toolsetSlug")
	if toolsetSlug == "" {
		writeJSONRPC(w, http.StatusOK, &mcp.JSONRPCResponse{
			JSONRPC: "2.0",
			Error: &mcp.JSONRPCError{
				Code:    mcp.CodeInvalidRequest,
				Message: "missing toolset slug in URL path",
			},
		}, nil)
		return
	}

	s.handleMCPHTTPDispatch(w, r, "toolset", toolsetSlug)
}

// handleMCPHTTPDispatch handles spec-aware HTTP validation, reading body, DispatchHTTP, and rendering single/batch/SSE/202 responses.
func (s *GatewayServer) handleMCPHTTPDispatch(w http.ResponseWriter, r *http.Request, routeKind, targetSlug string) {
	reqID := gatewayRequestID(r)
	w.Header().Set("X-Gateway-Request-Id", reqID)
	if s.mcpHub != nil {
		w.Header().Set("MCP-Protocol-Version", s.mcpHub.ActiveSpec())
	}

	if status, err := mcp.ValidateHTTPRequest(r, s.cfg.Server.CORSAllowedOrigins); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{
				"code":    status,
				"message": err.Error(),
			},
		})
		return
	}

	idCtx := auth.IdentityFromContext(r.Context())
	if idCtx == nil {
		writeJSONRPC(w, http.StatusOK, &mcp.JSONRPCResponse{
			JSONRPC: "2.0",
			Error: &mcp.JSONRPCError{
				Code:    mcp.CodeInvalidRequest,
				Message: "Unauthenticated: missing virtual key identity context",
			},
		}, nil)
		return
	}

	maxPayload := s.cfg.MCP.MaxPayloadBytes
	if maxPayload <= 0 {
		maxPayload = 10 * 1024 * 1024
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxPayload)
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{
				"code":    http.StatusRequestEntityTooLarge,
				"message": fmt.Sprintf("payload exceeds max limit of %d bytes: %v", maxPayload, err),
			},
		})
		return
	}

	mcpModel := routeKind
	if targetSlug != "" {
		mcpModel = routeKind + ":" + targetSlug
	}
	logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
		Provider: "mcp",
		Model:    mcpModel,
	})

	res, err := s.mcpHub.DispatchHTTP(r.Context(), idCtx, routeKind, targetSlug, r, bodyBytes)
	if err != nil {
		writeJSONRPC(w, http.StatusOK, &mcp.JSONRPCResponse{
			JSONRPC: "2.0",
			Error: &mcp.JSONRPCError{
				Code:    mcp.CodeInternalError,
				Message: fmt.Sprintf("internal gateway error: %v", err),
			},
		}, nil)
		return
	}

	if res.SubscriptionReq != nil && s.mcpHub.Subscriptions() != nil {
		s.mcpHub.Subscriptions().Serve2026SubscriptionStream(w, r, idCtx, res.SubscriptionReq)
		return
	}

	if res.IsNotification {
		applyExtraHeaders(w, res.ExtraHeaders)
		w.WriteHeader(res.HTTPStatus)
		return
	}

	if res.IsBatch {
		applyExtraHeaders(w, res.ExtraHeaders)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(res.HTTPStatus)
		_ = json.NewEncoder(w).Encode(res.BatchResponses)
		return
	}

	writeJSONRPC(w, res.HTTPStatus, res.SingleResponse, res.ExtraHeaders)
}

func applyExtraHeaders(w http.ResponseWriter, extraHeaders http.Header) {
	for k, vals := range extraHeaders {
		if len(vals) == 0 {
			continue
		}
		val := strings.TrimSpace(vals[0])
		if val == "" || strings.ContainsAny(val, "\r\n\x00") {
			continue
		}
		switch {
		case strings.EqualFold(k, "Mcp-Session-Id"):
			w.Header().Set("Mcp-Session-Id", val)
		case strings.EqualFold(k, "MCP-Protocol-Version"):
			if w.Header().Get("MCP-Protocol-Version") == "" {
				w.Header().Set("MCP-Protocol-Version", val)
			}
		case strings.EqualFold(k, "X-Gateway-Guardrail-Action"):
			w.Header().Set("X-Gateway-Guardrail-Action", val)
		case strings.EqualFold(k, "X-Gateway-Output-Redacted"):
			w.Header().Set("X-Gateway-Output-Redacted", val)
		}
	}
}

func writeJSONRPC(w http.ResponseWriter, status int, resp *mcp.JSONRPCResponse, extraHeaders http.Header) {
	applyExtraHeaders(w, extraHeaders)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

// handleMCPRegistryFeed serves `GET /v1/goroute/mcp/registry` — Enterprise catalog feed with progressive handles.
func (s *GatewayServer) handleMCPRegistryFeed(w http.ResponseWriter, r *http.Request) {
	idCtx := auth.IdentityFromContext(r.Context())
	if s.mcpHub == nil || s.mcpHub.ProgressiveDiscovery() == nil {
		writeJSON(w, http.StatusOK, map[string]any{"servers": []any{}})
		return
	}

	feed, err := s.mcpHub.ProgressiveDiscovery().BuildRegistryFeed(r.Context(), idCtx)
	if err != nil {
		domain.WriteHTTPError(w, err)
		return
	}
	if feed == nil {
		feed = []mcp.RegistryFeedEntry{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"servers": feed,
	})
}
