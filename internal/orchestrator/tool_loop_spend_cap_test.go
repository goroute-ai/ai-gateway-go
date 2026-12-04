package orchestrator_test

import (
	"context"
	"errors"
	"math"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/orchestrator"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func pricedModel(inputCostMicrosPer1M int64) *domain.GlobalModel {
	return &domain.GlobalModel{
		ModelName:               "spend-cap-model",
		Provider:                domain.ProviderOpenAI,
		PricingStatus:           domain.PricingStatusVerified,
		PricingProvenanceSource: "test-fixture",
		InputCostMicrosPer1M:    inputCostMicrosPer1M,
	}
}

func spendMeta(gm *domain.GlobalModel) *router.ExecutionMeta {
	return &router.ExecutionMeta{
		WinningDeployment: &domain.Deployment{ID: "dep-spend", DeploymentName: "dep-spend", GlobalModel: gm},
	}
}

func toolCallResponse(usage domain.TokenUsage, calls ...domain.CanonicalToolCall) *domain.CanonicalChatResponse {
	return &domain.CanonicalChatResponse{
		Choices: []domain.CanonicalChoice{
			{
				Index:        0,
				FinishReason: "tool_calls",
				Message: domain.CanonicalMessage{
					Role:      "assistant",
					ToolCalls: calls,
				},
			},
		},
		Usage: usage,
	}
}

func finalResponse(content string, usage domain.TokenUsage) *domain.CanonicalChatResponse {
	return &domain.CanonicalChatResponse{
		Choices: []domain.CanonicalChoice{
			{
				Index:        0,
				FinishReason: "stop",
				Message:      domain.CanonicalMessage{Role: "assistant", Content: content},
			},
		},
		Usage: usage,
	}
}

func toolCall(id, name string) domain.CanonicalToolCall {
	return domain.CanonicalToolCall{
		ID:   id,
		Type: "function",
		Function: domain.CanonicalFunctionCall{
			Name:      name,
			Arguments: `{}`,
		},
	}
}

func countTokens(n int) domain.TokenUsage {
	return domain.TokenUsage{PromptTokens: n, TotalTokens: n}
}

func TestOrchestratorSpendCap_ToolProjectionAbortsBeforeDispatch(t *testing.T) {
	idCtx := &domain.IdentityContext{OrgID: "org_test"}
	gm := pricedModel(1_000_000)

	mcpHub := &mockMCPHubApp{
		tools: []domain.MCPTool{
			{Name: "tool_cheap", IsActive: true, CostPerCallMicros: 150},
			{Name: "tool_expensive", IsActive: true, CostPerCallMicros: 100},
		},
	}
	infApp := &mockInferenceApp{
		turns: []func(req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, *router.ExecutionMeta, error){
			func(req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, *router.ExecutionMeta, error) {
				return toolCallResponse(countTokens(300), toolCall("call_1", "tool_cheap"), toolCall("call_2", "tool_expensive")), spendMeta(gm), nil
			},
		},
	}

	orch := orchestrator.NewToolLoopOrchestrator(infApp, mcpHub, orchestrator.ExecutionBudgetPolicy{
		MaxLoopRounds:  5,
		MaxSpendMicros: 500,
	})

	chatReq := &domain.CanonicalChatRequest{
		Model:    "spend-cap-model",
		Messages: []domain.CanonicalMessage{{Role: "user", Content: "run tools"}},
		Tools: []domain.CanonicalTool{
			{Type: "function", Function: domain.CanonicalFunction{Name: "tool_cheap"}},
			{Type: "function", Function: domain.CanonicalFunction{Name: "tool_expensive"}},
		},
	}

	resp, _, err := orch.ExecuteLoop(context.Background(), idCtx, chatReq)
	require.Error(t, err)
	assert.Nil(t, resp)
	assert.True(t, errors.Is(err, orchestrator.ErrOrchestratorSpendBudgetExceeded), "expected spend budget sentinel, got %v", err)

	var gwErr *domain.GatewayError
	require.True(t, errors.As(err, &gwErr))
	assert.Equal(t, 429, gwErr.StatusCode)
	assert.Equal(t, "orchestrator_spend_budget_exceeded", gwErr.Code)

	// Only the first tool fits within the remaining budget; the second must never execute.
	require.Len(t, mcpHub.callLogs, 1)
	assert.Equal(t, "tool_cheap", mcpHub.callLogs[0].ToolName)
}

func TestOrchestratorSpendCap_StreamingTurnAbortsBeforeNextToolDispatch(t *testing.T) {
	idCtx := &domain.IdentityContext{OrgID: "org_test"}
	gm := pricedModel(1_000_000)

	mcpHub := &mockMCPHubApp{
		tools: []domain.MCPTool{
			{Name: "tool_first", IsActive: true, CostPerCallMicros: 0},
			{Name: "tool_second", IsActive: true, CostPerCallMicros: 0},
		},
	}
	infApp := &mockInferenceApp{
		turns: []func(req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, *router.ExecutionMeta, error){
			func(req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, *router.ExecutionMeta, error) {
				return toolCallResponse(countTokens(300), toolCall("call_1", "tool_first")), spendMeta(gm), nil
			},
			func(req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, *router.ExecutionMeta, error) {
				return toolCallResponse(countTokens(250), toolCall("call_2", "tool_second")), spendMeta(gm), nil
			},
		},
	}

	orch := orchestrator.NewToolLoopOrchestrator(infApp, mcpHub, orchestrator.ExecutionBudgetPolicy{
		MaxLoopRounds:  5,
		MaxSpendMicros: 500,
	})

	chatReq := &domain.CanonicalChatRequest{
		Model:    "spend-cap-model",
		Stream:   true,
		Messages: []domain.CanonicalMessage{{Role: "user", Content: "run tools"}},
		Tools: []domain.CanonicalTool{
			{Type: "function", Function: domain.CanonicalFunction{Name: "tool_first"}},
			{Type: "function", Function: domain.CanonicalFunction{Name: "tool_second"}},
		},
	}

	var chunks []*domain.CanonicalStreamChunk
	usage, _, err := orch.ExecuteStreamLoop(context.Background(), idCtx, chatReq, func(chunk *domain.CanonicalStreamChunk) error {
		chunks = append(chunks, chunk)
		return nil
	}, nil, nil)

	require.Error(t, err)
	assert.Nil(t, usage)
	assert.Empty(t, chunks, "no terminal chunks should be emitted after a spend abort")
	assert.True(t, errors.Is(err, orchestrator.ErrOrchestratorSpendBudgetExceeded), "expected spend budget sentinel, got %v", err)
	require.Len(t, mcpHub.callLogs, 1)
	assert.Equal(t, "tool_first", mcpHub.callLogs[0].ToolName)
}

func TestOrchestratorSpendCap_FailsClosedWithoutPricing(t *testing.T) {
	idCtx := &domain.IdentityContext{OrgID: "org_test"}

	mcpHub := &mockMCPHubApp{
		tools: []domain.MCPTool{{Name: "tool_any", IsActive: true}},
	}
	infApp := &mockInferenceApp{
		turns: []func(req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, *router.ExecutionMeta, error){
			func(req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, *router.ExecutionMeta, error) {
				return toolCallResponse(countTokens(10), toolCall("call_1", "tool_any")), &router.ExecutionMeta{}, nil
			},
		},
	}

	orch := orchestrator.NewToolLoopOrchestrator(infApp, mcpHub, orchestrator.ExecutionBudgetPolicy{
		MaxLoopRounds:  5,
		MaxSpendMicros: 500,
	})

	chatReq := &domain.CanonicalChatRequest{
		Model:    "unpriced",
		Messages: []domain.CanonicalMessage{{Role: "user", Content: "run tool"}},
		Tools:    []domain.CanonicalTool{{Type: "function", Function: domain.CanonicalFunction{Name: "tool_any"}}},
	}

	_, _, err := orch.ExecuteLoop(context.Background(), idCtx, chatReq)
	require.Error(t, err)
	assert.True(t, errors.Is(err, orchestrator.ErrOrchestratorPricingUnavailable), "expected pricing unavailable sentinel, got %v", err)

	var gwErr *domain.GatewayError
	require.True(t, errors.As(err, &gwErr))
	assert.Equal(t, 503, gwErr.StatusCode)
	assert.Equal(t, "orchestrator_pricing_unavailable", gwErr.Code)
	assert.Empty(t, mcpHub.callLogs)
}

func TestOrchestratorSpendCap_ZeroPreservesUnlimitedBehavior(t *testing.T) {
	idCtx := &domain.IdentityContext{OrgID: "org_test"}

	mcpHub := &mockMCPHubApp{
		tools: []domain.MCPTool{{Name: "tool_any", IsActive: true, CostPerCallMicros: math.MaxInt64}},
	}
	infApp := &mockInferenceApp{
		turns: []func(req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, *router.ExecutionMeta, error){
			func(req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, *router.ExecutionMeta, error) {
				return toolCallResponse(countTokens(10), toolCall("call_1", "tool_any")), &router.ExecutionMeta{}, nil
			},
			func(req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, *router.ExecutionMeta, error) {
				return finalResponse("done", countTokens(10)), &router.ExecutionMeta{}, nil
			},
		},
	}

	orch := orchestrator.NewToolLoopOrchestrator(infApp, mcpHub, orchestrator.ExecutionBudgetPolicy{
		MaxLoopRounds:  5,
		MaxSpendMicros: 0,
	})

	chatReq := &domain.CanonicalChatRequest{
		Model:    "unpriced",
		Messages: []domain.CanonicalMessage{{Role: "user", Content: "run tool"}},
		Tools:    []domain.CanonicalTool{{Type: "function", Function: domain.CanonicalFunction{Name: "tool_any"}}},
	}

	resp, _, err := orch.ExecuteLoop(context.Background(), idCtx, chatReq)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, "done", resp.Choices[0].Message.Content)
	require.Len(t, mcpHub.callLogs, 1)
	assert.Equal(t, "tool_any", mcpHub.callLogs[0].ToolName)
}

func TestOrchestratorSpendCap_OverflowSafety(t *testing.T) {
	idCtx := &domain.IdentityContext{OrgID: "org_test"}
	gm := pricedModel(1_000_000)

	mcpHub := &mockMCPHubApp{
		tools: []domain.MCPTool{{Name: "tool_overflow", IsActive: true, CostPerCallMicros: math.MaxInt64}},
	}
	infApp := &mockInferenceApp{
		turns: []func(req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, *router.ExecutionMeta, error){
			func(req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, *router.ExecutionMeta, error) {
				return toolCallResponse(countTokens(1), toolCall("call_1", "tool_overflow")), spendMeta(gm), nil
			},
		},
	}

	orch := orchestrator.NewToolLoopOrchestrator(infApp, mcpHub, orchestrator.ExecutionBudgetPolicy{
		MaxLoopRounds:  5,
		MaxSpendMicros: 1_000_000,
	})

	chatReq := &domain.CanonicalChatRequest{
		Model:    "spend-cap-model",
		Messages: []domain.CanonicalMessage{{Role: "user", Content: "run tool"}},
		Tools:    []domain.CanonicalTool{{Type: "function", Function: domain.CanonicalFunction{Name: "tool_overflow"}}},
	}

	_, _, err := orch.ExecuteLoop(context.Background(), idCtx, chatReq)
	require.Error(t, err)
	assert.True(t, errors.Is(err, orchestrator.ErrOrchestratorSpendBudgetExceeded), "expected spend budget sentinel, got %v", err)
	assert.Empty(t, mcpHub.callLogs, "oversized tool cost must be rejected before dispatch")
}
