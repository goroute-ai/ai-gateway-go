package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a"
	"github.com/goroute-ai/ai-gateway-go/internal/a2a/pb"
	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/mcp"
	"github.com/goroute-ai/ai-gateway-go/internal/orchestrator"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type stubToolAdapter struct {
	calls atomic.Int32
}

func (a *stubToolAdapter) Provider() domain.ProviderType { return domain.ProviderOpenAI }
func (a *stubToolAdapter) ChatCompletion(_ context.Context, _ *domain.Deployment, req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, error) {
	n := a.calls.Add(1)
	if n == 1 && len(req.Tools) > 0 {
		return &domain.CanonicalChatResponse{
			ID:       "chatcmpl-tool-1",
			Object:   "chat.completion",
			Created:  time.Now().Unix(),
			Model:    req.Model,
			Provider: domain.ProviderOpenAI,
			Choices: []domain.CanonicalChoice{{
				Index:        0,
				FinishReason: "tool_calls",
				Message: domain.CanonicalMessage{
					Role: "assistant",
					ToolCalls: []domain.CanonicalToolCall{{
						ID:   "call_1",
						Type: "function",
						Function: domain.CanonicalFunctionCall{
							Name:      "mcp__lookup_order",
							Arguments: `{"id":"42"}`,
						},
					}},
				},
			}},
			Usage: domain.TokenUsage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15},
		}, nil
	}
	return &domain.CanonicalChatResponse{
		ID:       "chatcmpl-tool-2",
		Object:   "chat.completion",
		Created:  time.Now().Unix(),
		Model:    req.Model,
		Provider: domain.ProviderOpenAI,
		Choices: []domain.CanonicalChoice{{
			Index:        0,
			FinishReason: "stop",
			Message: domain.CanonicalMessage{
				Role:    "assistant",
				Content: "Order 42 is shipped.",
			},
		}},
		Usage: domain.TokenUsage{PromptTokens: 20, CompletionTokens: 6, TotalTokens: 26},
	}, nil
}

func (a *stubToolAdapter) StreamChatCompletion(_ context.Context, _ *domain.Deployment, _ *domain.CanonicalChatRequest, _ adapter.StreamChunkHandler) (*domain.TokenUsage, error) {
	return &domain.TokenUsage{}, nil
}

func (a *stubToolAdapter) Embeddings(_ context.Context, _ *domain.Deployment, _ *domain.CanonicalEmbeddingRequest) (*domain.CanonicalEmbeddingResponse, error) {
	return nil, nil
}

func (a *stubToolAdapter) HealthCheck(_ context.Context, _ *domain.Deployment) error { return nil }
func (a *stubToolAdapter) ListModels(_ context.Context, _ *domain.ProviderCredential) ([]domain.DiscoveredModel, error) {
	return nil, nil
}

type stubMCPHub struct {
	callCount atomic.Int32
}

func (h *stubMCPHub) ListTools(_ context.Context, _ *domain.IdentityContext, _ string) ([]domain.MCPTool, error) {
	return []domain.MCPTool{{Name: "lookup_order", Description: "Look up order"}}, nil
}

func (h *stubMCPHub) CallTool(_ context.Context, _ *domain.IdentityContext, _ mcp.ToolCallInput, _ mcp.CallMetadata) (*mcp.CallToolResponse, error) {
	h.callCount.Add(1)
	return &mcp.CallToolResponse{
		Content: []mcp.ToolContent{{Type: "text", Text: `{"status":"shipped"}`}},
	}, nil
}

func TestChatCompletions_ToolExecutionClientVsServerMode(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "sk-gw-master-toolexec-test"
	repo := storage.NewMemoryRepository()
	srv, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Shutdown(ctx)

	stubAdp := &stubToolAdapter{}
	srv.reg.Register(stubAdp)
	hub := &stubMCPHub{}
	srv.orchestrator = orchestrator.NewToolLoopOrchestrator(srv.reliability, hub, orchestrator.ExecutionBudgetPolicy{
		MaxLoopRounds: 3,
	})

	_ = repo.CreateOrganization(ctx, &domain.Organization{ID: "org_tool", Name: "Tool Org", IsActive: true})
	gm := &domain.GlobalModel{
		ID:                      "openai/gpt-4o-mini",
		Provider:                domain.ProviderOpenAI,
		ModelName:               "gpt-4o-mini",
		PricingStatus:           domain.PricingStatusVerified,
		PricingProvenanceSource: "test-verified",
		InputCostMicrosPer1M:    150000,
		OutputCostMicrosPer1M:   600000,
		SupportedOperations:     []domain.OperationType{domain.OperationChat},
	}
	_ = repo.UpsertGlobalModel(ctx, gm)
	_ = repo.CreateModelGroup(ctx, &domain.ModelGroup{
		ID:              "mg_tool_1",
		OrgID:           "org_tool",
		Alias:           "gpt-4o-mini",
		RoutingStrategy: domain.StrategyRoundRobin,
		IsActive:        true,
	})
	_ = repo.CreateDeployment(ctx, &domain.Deployment{
		ID:             "dep_tool_1",
		ModelGroupID:   "mg_tool_1",
		GlobalModelID:  "openai/gpt-4o-mini",
		DeploymentName: "gpt-4o-mini",
		Status:         domain.DeploymentStatusActive,
		GlobalModel:    gm,
	})

	rawVK := "sk-gw-toolmode-vk-1234567890"
	_ = repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:               "vk_tool_1",
		OrgID:            "org_tool",
		KeyHash:          auth.HashKey(rawVK),
		KeyPrefix:        "sk-gw-tool",
		AllowedModels:    []string{"*"},
		AllowedEndpoints: []string{"*"},
		IsActive:         true,
		CreatedAt:        time.Now().UTC(),
	})

	payload := `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Check order 42"}],"tools":[{"type":"function","function":{"name":"mcp__lookup_order","parameters":{"type":"object"}}}]}`

	// 1. Invalid mode -> 400 invalid_tool_execution_mode
	reqBad := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(payload))
	reqBad.Header.Set("Authorization", "Bearer "+rawVK)
	reqBad.Header.Set("X-Gateway-Tool-Execution", "hybrid")
	recBad := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest || !strings.Contains(recBad.Body.String(), "invalid_tool_execution_mode") {
		t.Fatalf("expected 400 invalid_tool_execution_mode, got %d %s", recBad.Code, recBad.Body.String())
	}

	// 2. Client mode via header -> returns raw tool_calls without calling MCP hub
	stubAdp.calls.Store(0)
	hub.callCount.Store(0)
	reqClient := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(payload))
	reqClient.Header.Set("Authorization", "Bearer "+rawVK)
	reqClient.Header.Set("X-Gateway-Tool-Execution", "client")
	recClient := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recClient, reqClient)
	if recClient.Code != http.StatusOK {
		t.Fatalf("client mode failed: %d %s", recClient.Code, recClient.Body.String())
	}
	var clientResp domain.CanonicalChatResponse
	if err := json.Unmarshal(recClient.Body.Bytes(), &clientResp); err != nil {
		t.Fatalf("unmarshal client resp: %v", err)
	}
	if len(clientResp.Choices) == 0 || clientResp.Choices[0].FinishReason != "tool_calls" || len(clientResp.Choices[0].Message.ToolCalls) != 1 {
		t.Fatalf("expected raw tool_calls in client mode, got %+v", clientResp.Choices)
	}
	if hub.callCount.Load() != 0 {
		t.Fatalf("expected MCP hub NOT to be called in client mode, got %d", hub.callCount.Load())
	}

	// 3. Server mode (default) -> executes MCP tool and emits observability headers
	stubAdp.calls.Store(0)
	hub.callCount.Store(0)
	reqServer := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(payload))
	reqServer.Header.Set("Authorization", "Bearer "+rawVK)
	recServer := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recServer, reqServer)
	if recServer.Code != http.StatusOK {
		t.Fatalf("server mode failed: %d %s", recServer.Code, recServer.Body.String())
	}
	if hub.callCount.Load() != 1 {
		t.Fatalf("expected MCP hub called once in server mode, got %d", hub.callCount.Load())
	}
	if got := recServer.Header().Get("X-Gateway-MCP-Tools-Executed"); got != "lookup_order" {
		t.Fatalf("expected X-Gateway-MCP-Tools-Executed=lookup_order, got %q", got)
	}
	if got := recServer.Header().Get("X-Gateway-MCP-Rounds"); got != "2" {
		t.Fatalf("expected X-Gateway-MCP-Rounds=2, got %q", got)
	}
}

func TestA2A_HTTPAndJSONRPCAndStreamingRoutes(t *testing.T) {
	ctx := context.Background()
	mockUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		respObj := &pb.SendMessageResponse{
			Payload: &pb.SendMessageResponse_Task{
				Task: &pb.Task{
					Status: &pb.TaskStatus{
						State: pb.TaskState_TASK_STATE_COMPLETED,
					},
					Artifacts: []*pb.Artifact{{
						Name:  "out",
						Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "a2a-v1-ok"}}},
					}},
				},
			},
		}
		outJSON, _ := a2a.ProtoJSONMarshaler.Marshal(respObj)
		_, _ = w.Write(outJSON)
	}))
	defer mockUpstream.Close()

	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "sk-gw-master-a2a-test"
	cfg.A2A.Enabled = true
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true

	repo := storage.NewMemoryRepository()
	srv, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Shutdown(ctx)

	_ = repo.CreateOrganization(ctx, &domain.Organization{ID: "org_a2a", Name: "A2A Org", IsActive: true})
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:                 "ag_a2a_1",
		OrgID:              "org_a2a",
		Name:               "Spec Agent",
		Slug:               "spec-agent",
		EndpointURL:        mockUpstream.URL,
		AuthType:           "none",
		TaskVisibilityMode: domain.TaskVisibilityKeyStrict,
		IsActive:           true,
	})
	rawVK := "sk-gw-a2a-vk-1234567890"
	_ = repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:               "vk_a2a_1",
		OrgID:            "org_a2a",
		KeyHash:          auth.HashKey(rawVK),
		KeyPrefix:        "sk-gw-a2a-",
		AllowedEndpoints: []string{"*"},
		AllowedA2AAgents: []string{"*"},
		IsActive:         true,
		CreatedAt:        time.Now().UTC(),
	})

	msgPayload := `{"message":{"messageId":"m-1","role":"ROLE_USER","parts":[{"text":"hello spec"}]}}`

	// 1. Canonical HTTP+JSON POST /message:send
	reqSend := httptest.NewRequest(http.MethodPost, "/a2a/v1/agents/spec-agent/message:send", strings.NewReader(msgPayload))
	reqSend.Header.Set("Authorization", "Bearer "+rawVK)
	recSend := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recSend, reqSend)
	if recSend.Code != http.StatusOK || !strings.Contains(recSend.Body.String(), "a2a-v1-ok") {
		t.Fatalf("POST /message:send failed: %d %s", recSend.Code, recSend.Body.String())
	}

	// 2. Canonical HTTP+JSON SSE POST /message:stream
	reqStream := httptest.NewRequest(http.MethodPost, "/a2a/v1/agents/spec-agent/message:stream", strings.NewReader(msgPayload))
	reqStream.Header.Set("Authorization", "Bearer "+rawVK)
	recStream := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recStream, reqStream)
	if recStream.Code != http.StatusOK || !strings.HasPrefix(recStream.Header().Get("Content-Type"), "text/event-stream") || !strings.Contains(recStream.Body.String(), "data: ") {
		t.Fatalf("POST /message:stream failed: %d ct=%q body=%s", recStream.Code, recStream.Header().Get("Content-Type"), recStream.Body.String())
	}

	// 3. JSON-RPC message/send and message/stream
	rpcSend := `{"jsonrpc":"2.0","id":"req-1","method":"message/send","params":` + msgPayload + `}`
	reqRPC := httptest.NewRequest(http.MethodPost, "/a2a/v1/agents/spec-agent", strings.NewReader(rpcSend))
	reqRPC.Header.Set("Authorization", "Bearer "+rawVK)
	recRPC := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recRPC, reqRPC)
	if recRPC.Code != http.StatusOK || !strings.Contains(recRPC.Body.String(), "a2a-v1-ok") {
		t.Fatalf("JSON-RPC message/send failed: %d %s", recRPC.Code, recRPC.Body.String())
	}

	rpcStream := `{"jsonrpc":"2.0","id":"req-2","method":"message/stream","params":` + msgPayload + `}`
	reqRPCStream := httptest.NewRequest(http.MethodPost, "/a2a/v1/agents/spec-agent", strings.NewReader(rpcStream))
	reqRPCStream.Header.Set("Authorization", "Bearer "+rawVK)
	recRPCStream := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recRPCStream, reqRPCStream)
	if recRPCStream.Code != http.StatusOK || !strings.HasPrefix(recRPCStream.Header().Get("Content-Type"), "text/event-stream") || !strings.Contains(recRPCStream.Body.String(), `"jsonrpc":"2.0"`) {
		t.Fatalf("JSON-RPC message/stream failed: %d ct=%q body=%s", recRPCStream.Code, recRPCStream.Header().Get("Content-Type"), recRPCStream.Body.String())
	}

	// 4. Kill-switch blocks /message:send and /message:stream
	_ = repo.SetA2AAgentKillSwitch(ctx, "ag_a2a_1", true)
	reqKilled := httptest.NewRequest(http.MethodPost, "/a2a/v1/agents/spec-agent/message:stream", strings.NewReader(msgPayload))
	reqKilled.Header.Set("Authorization", "Bearer "+rawVK)
	recKilled := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recKilled, reqKilled)
	if recKilled.Code != http.StatusServiceUnavailable || !strings.Contains(recKilled.Body.String(), "agent_killed") {
		t.Fatalf("expected 503 agent_killed on /message:stream when killed, got %d %s", recKilled.Code, recKilled.Body.String())
	}
}
