package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/mcp"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
)

// InferenceApplication abstracts the inference engine for executing chat completions.
type InferenceApplication interface {
	ExecuteChat(ctx context.Context, idCtx *domain.IdentityContext, req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, *router.ExecutionMeta, error)
	ExecuteStream(ctx context.Context, idCtx *domain.IdentityContext, req *domain.CanonicalChatRequest, onChunk adapter.StreamChunkHandler, onSelected func(dep *domain.Deployment)) (*domain.TokenUsage, *router.ExecutionMeta, error)
}

// MCPHubApplication abstracts the MCP Hub for tool discovery and execution.
type MCPHubApplication interface {
	ListTools(ctx context.Context, idCtx *domain.IdentityContext, serverSlug string) ([]domain.MCPTool, error)
	CallTool(ctx context.Context, idCtx *domain.IdentityContext, input mcp.ToolCallInput, meta mcp.CallMetadata) (*mcp.CallToolResponse, error)
}

// InputGuardrailEvaluator re-checks messages appended by tool execution before another model turn.
type InputGuardrailEvaluator interface {
	EvaluateInput(ctx context.Context, orgID string, req *domain.CanonicalChatRequest) (*guardrails.CheckOutcome, error)
}

// ToolLoopOption configures optional tool-loop safety integrations.
type ToolLoopOption func(*ToolLoopOrchestrator)

// WithInputGuardrails enables fail-closed checks for newly appended tool turns.
func WithInputGuardrails(evaluator InputGuardrailEvaluator) ToolLoopOption {
	return func(o *ToolLoopOrchestrator) {
		o.inputGuardrails = evaluator
	}
}

// ExecutionBudgetPolicy defines bounds for the server-side tool orchestration loop.
type ExecutionBudgetPolicy struct {
	MaxLoopRounds      int           `json:"max_loop_rounds"`       // default: 5
	CumulativeTimeout  time.Duration `json:"cumulative_timeout"`    // e.g. 60s
	PerToolTimeout     time.Duration `json:"per_tool_timeout"`      // default: 10s
	MaxToolOutputBytes int64         `json:"max_tool_output_bytes"` // default: 512KB (524288)
	MaxSpendMicros     int64         `json:"max_spend_micros"`      // 0 = unlimited
}

// DefaultBudgetPolicy returns production-safe defaults for execution budgets.
func DefaultBudgetPolicy() ExecutionBudgetPolicy {
	return ExecutionBudgetPolicy{
		MaxLoopRounds:      5,
		CumulativeTimeout:  60 * time.Second,
		PerToolTimeout:     10 * time.Second,
		MaxToolOutputBytes: 512 * 1024, // 512KB
		MaxSpendMicros:     0,
	}
}

// ToolLoopOrchestrator coordinates multi-turn model tool execution server-side.
type ToolLoopOrchestrator struct {
	inferenceApp    InferenceApplication
	mcpHub          MCPHubApplication
	budget          ExecutionBudgetPolicy
	inputGuardrails InputGuardrailEvaluator
}

// NewToolLoopOrchestrator creates a new ToolLoopOrchestrator.
func NewToolLoopOrchestrator(
	inferenceApp InferenceApplication,
	mcpHub MCPHubApplication,
	budget ExecutionBudgetPolicy,
	options ...ToolLoopOption,
) *ToolLoopOrchestrator {
	if budget.MaxLoopRounds <= 0 {
		budget.MaxLoopRounds = 5
	}
	if budget.PerToolTimeout <= 0 {
		budget.PerToolTimeout = 10 * time.Second
	}
	if budget.MaxToolOutputBytes <= 0 {
		budget.MaxToolOutputBytes = 512 * 1024
	}
	o := &ToolLoopOrchestrator{
		inferenceApp: inferenceApp,
		mcpHub:       mcpHub,
		budget:       budget,
	}
	for _, option := range options {
		if option != nil {
			option(o)
		}
	}
	return o
}

// ExecuteLoop runs the server-side multi-turn tool calling loop for non-streaming requests.
func (o *ToolLoopOrchestrator) ExecuteLoop(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	req *domain.CanonicalChatRequest,
) (*domain.CanonicalChatResponse, *router.ExecutionMeta, error) {
	if o.budget.CumulativeTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.budget.CumulativeTimeout)
		defer cancel()
	}

	currMessages := make([]domain.CanonicalMessage, len(req.Messages))
	copy(currMessages, req.Messages)
	scannedMessages := len(currMessages)

	// Fetch authorized MCP tools for caller to detect server-side eligible tools
	mcpToolMap := make(map[string]bool)
	if o.mcpHub != nil {
		if tools, err := o.mcpHub.ListTools(ctx, idCtx, ""); err == nil {
			for _, t := range tools {
				mcpToolMap[t.Name] = true
			}
		}
	}

	round := 0
	totalToolCalls := 0
	var executedTools []string
	selfCorrectionAttempts := make(map[string]int)
	accumulatedUsage := domain.TokenUsage{}
	var lastMeta *router.ExecutionMeta
	var lastResp *domain.CanonicalChatResponse

	for round < o.budget.MaxLoopRounds {
		round++

		if o.inputGuardrails != nil && scannedMessages < len(currMessages) {
			guardReq := *req
			guardReq.Messages = currMessages[scannedMessages:]
			orgID := ""
			if idCtx != nil {
				orgID = idCtx.OrgID
			}
			if _, err := o.inputGuardrails.EvaluateInput(ctx, orgID, &guardReq); err != nil {
				return nil, lastMeta, err
			}
			scannedMessages = len(currMessages)
		}

		turnReq := *req
		turnReq.Messages = currMessages
		turnReq.Stream = false

		resp, meta, err := o.inferenceApp.ExecuteChat(ctx, idCtx, &turnReq)
		if err != nil {
			return nil, meta, err
		}
		lastMeta = meta
		lastResp = resp

		accumulatedUsage.PromptTokens += resp.Usage.PromptTokens
		accumulatedUsage.CompletionTokens += resp.Usage.CompletionTokens
		accumulatedUsage.TotalTokens += resp.Usage.TotalTokens

		if len(resp.Choices) == 0 {
			resp.Usage = accumulatedUsage
			return resp, meta, nil
		}

		choice := resp.Choices[0]
		if len(choice.Message.ToolCalls) == 0 {
			resp.Usage = accumulatedUsage
			if resp.Metadata == nil {
				resp.Metadata = make(map[string]string)
			}
			resp.Metadata["goroute.orchestrator/loop_rounds"] = fmt.Sprint(round)
			resp.Metadata["goroute.orchestrator/total_tool_calls"] = fmt.Sprint(totalToolCalls)
			if meta != nil && len(executedTools) > 0 {
				meta.MCPToolsExecuted = append([]string(nil), executedTools...)
				meta.MCPRounds = round
			}
			return resp, meta, nil
		}

		// Partition tool calls: server-side MCP tools vs client-side functions
		var serverSideCalls []domain.CanonicalToolCall
		var clientSideCalls []domain.CanonicalToolCall

		for _, tc := range choice.Message.ToolCalls {
			toolName := tc.Function.Name
			cleanName := strings.TrimPrefix(toolName, "mcp__")
			cleanName = strings.TrimPrefix(cleanName, "mcp_")

			if mcpToolMap[toolName] || mcpToolMap[cleanName] || strings.HasPrefix(toolName, "mcp_") || strings.HasPrefix(toolName, "mcp__") {
				serverSideCalls = append(serverSideCalls, tc)
			} else {
				clientSideCalls = append(clientSideCalls, tc)
			}
		}

		// If no tool calls in this batch are MCP tools, return client-side calls
		if len(serverSideCalls) == 0 {
			resp.Usage = accumulatedUsage
			return resp, meta, nil
		}

		currMessages = append(currMessages, choice.Message)

		// Execute server-side MCP tools
		for _, tc := range serverSideCalls {
			totalToolCalls++
			toolName := tc.Function.Name
			cleanName := strings.TrimPrefix(toolName, "mcp__")
			cleanName = strings.TrimPrefix(cleanName, "mcp_")
			executedTools = append(executedTools, cleanName)

			// Validate JSON arguments
			var argsMap map[string]any
			jsonErr := json.Unmarshal([]byte(tc.Function.Arguments), &argsMap)
			if jsonErr != nil {
				attempts := selfCorrectionAttempts[toolName]
				selfCorrectionAttempts[toolName] = attempts + 1
				if attempts == 0 {
					currMessages = append(currMessages, domain.CanonicalMessage{
						Role:       "tool",
						ToolCallID: tc.ID,
						Name:       toolName,
						Content:    fmt.Sprintf("{\"error\": \"Invalid JSON arguments for tool %s: %v. Please format arguments as valid JSON.\"}", toolName, jsonErr),
					})
					continue
				}
				currMessages = append(currMessages, domain.CanonicalMessage{
					Role:       "tool",
					ToolCallID: tc.ID,
					Name:       toolName,
					Content:    fmt.Sprintf("{\"error\": \"JSON parsing persistently failed for tool %s: %v\"}", toolName, jsonErr),
				})
				continue
			}

			// Execute tool via MCP Hub with per-tool timeout
			toolCtx := ctx
			var cancelTool context.CancelFunc
			if o.budget.PerToolTimeout > 0 {
				toolCtx, cancelTool = context.WithTimeout(ctx, o.budget.PerToolTimeout)
			}

			callInput := mcp.ToolCallInput{
				ToolName:  cleanName,
				Arguments: argsMap,
			}
			callMeta := mcp.CallMetadata{
				ProtocolVersion: domain.MCPProtocolVersion2026,
				RequestID:       req.RequestID,
			}

			toolResp, callErr := o.mcpHub.CallTool(toolCtx, idCtx, callInput, callMeta)
			if cancelTool != nil {
				cancelTool()
			}

			var resultText string
			if callErr != nil {
				resultText = fmt.Sprintf("{\"error\": %q}", callErr.Error())
			} else {
				var parts []string
				for _, c := range toolResp.Content {
					if c.Text != "" {
						parts = append(parts, c.Text)
					}
				}
				if len(parts) > 0 {
					resultText = strings.Join(parts, "\n")
				} else {
					resBytes, _ := json.Marshal(toolResp)
					resultText = string(resBytes)
				}
			}

			if o.budget.MaxToolOutputBytes > 0 && int64(len(resultText)) > o.budget.MaxToolOutputBytes {
				resultText = resultText[:o.budget.MaxToolOutputBytes] + "\n[Tool output truncated: exceeds 512KB limit]"
			}

			currMessages = append(currMessages, domain.CanonicalMessage{
				Role:       "tool",
				ToolCallID: tc.ID,
				Name:       toolName,
				Content:    resultText,
			})
		}

		if len(clientSideCalls) > 0 {
			resp.Choices[0].Message.ToolCalls = clientSideCalls
			resp.Choices[0].FinishReason = "tool_calls"
			resp.Usage = accumulatedUsage
			if meta != nil && len(executedTools) > 0 {
				meta.MCPToolsExecuted = append([]string(nil), executedTools...)
				meta.MCPRounds = round
			}
			return resp, meta, nil
		}
	}

	if lastResp != nil {
		lastResp.Usage = accumulatedUsage
		if lastResp.Metadata == nil {
			lastResp.Metadata = make(map[string]string)
		}
		lastResp.Metadata["goroute.orchestrator/loop_rounds"] = fmt.Sprint(round)
		lastResp.Metadata["goroute.orchestrator/total_tool_calls"] = fmt.Sprint(totalToolCalls)
		lastResp.Metadata["goroute.orchestrator/budget_exhausted"] = "true"
	}
	if lastMeta != nil && len(executedTools) > 0 {
		lastMeta.MCPToolsExecuted = append([]string(nil), executedTools...)
		lastMeta.MCPRounds = round
	}
	return lastResp, lastMeta, nil
}

// ExecuteStreamLoop executes the server-side tool orchestration loop with lookahead buffering for streaming.
// Intermediate tool turns are withheld from the client SSE stream; only the final completion is streamed.
// onToolsExecuted (when non-nil) is invoked after the tool loop finishes and BEFORE the first onChunk call
// so HTTP response headers can be set prior to flushing SSE headers on the wire.
func (o *ToolLoopOrchestrator) ExecuteStreamLoop(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	req *domain.CanonicalChatRequest,
	onChunk adapter.StreamChunkHandler,
	onSelected func(dep *domain.Deployment),
	onToolsExecuted func(tools []string, rounds int),
) (*domain.TokenUsage, *router.ExecutionMeta, error) {
	resp, meta, err := o.ExecuteLoop(ctx, idCtx, req)
	if err != nil {
		return nil, meta, err
	}
	if meta != nil && meta.WinningDeployment != nil && onSelected != nil {
		onSelected(meta.WinningDeployment)
	}
	if onToolsExecuted != nil && meta != nil && len(meta.MCPToolsExecuted) > 0 {
		onToolsExecuted(meta.MCPToolsExecuted, meta.MCPRounds)
	}
	if resp == nil || len(resp.Choices) == 0 {
		return &domain.TokenUsage{}, meta, nil
	}

	choice := resp.Choices[0]
	content := choice.Message.Content

	if len(choice.Message.ToolCalls) > 0 {
		reason := "tool_calls"
		chunk := &domain.CanonicalStreamChunk{
			ID:      resp.ID,
			Object:  "chat.completion.chunk",
			Created: resp.Created,
			Model:   resp.Model,
			Choices: []domain.CanonicalStreamChoice{
				{
					Index:        0,
					FinishReason: &reason,
					Delta: domain.CanonicalStreamDelta{
						Role:      "assistant",
						ToolCalls: choice.Message.ToolCalls,
					},
				},
			},
		}
		_ = onChunk(chunk)
		return &resp.Usage, meta, nil
	}

	words := strings.Fields(content)
	if len(words) == 0 && content != "" {
		words = []string{content}
	}

	for i, word := range words {
		delta := word
		if i > 0 {
			delta = " " + word
		}
		chunk := &domain.CanonicalStreamChunk{
			ID:      resp.ID,
			Object:  "chat.completion.chunk",
			Created: resp.Created,
			Model:   resp.Model,
			Choices: []domain.CanonicalStreamChoice{
				{
					Index:        0,
					FinishReason: nil,
					Delta: domain.CanonicalStreamDelta{
						Role:    "assistant",
						Content: delta,
					},
				},
			},
		}
		if err := onChunk(chunk); err != nil {
			return &resp.Usage, meta, err
		}
	}

	stopReason := "stop"
	stopChunk := &domain.CanonicalStreamChunk{
		ID:      resp.ID,
		Object:  "chat.completion.chunk",
		Created: resp.Created,
		Model:   resp.Model,
		Choices: []domain.CanonicalStreamChoice{
			{
				Index:        0,
				FinishReason: &stopReason,
				Delta:        domain.CanonicalStreamDelta{},
			},
		},
		Usage: &resp.Usage,
	}
	_ = onChunk(stopChunk)

	return &resp.Usage, meta, nil
}
