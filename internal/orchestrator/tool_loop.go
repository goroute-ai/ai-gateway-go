package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/mcp"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
)

// Sentinel errors returned by the tool loop when a configured spend cap cannot be
// enforced safely or has been reached.
var (
	// ErrOrchestratorSpendBudgetExceeded reports that the loop reached the configured MaxSpendMicros cap.
	ErrOrchestratorSpendBudgetExceeded = errors.New("orchestrator spend budget exceeded")
	// ErrOrchestratorPricingUnavailable reports that a spend cap was configured but the winning model has no usable pricing.
	ErrOrchestratorPricingUnavailable = errors.New("orchestrator pricing unavailable")
)

// orchestratorError carries a structured GatewayError while preserving errors.Is
// compatibility with the orchestrator sentinel errors.
type orchestratorError struct {
	gw    *domain.GatewayError
	cause error
}

func (e *orchestratorError) Error() string { return e.gw.Error() }

func (e *orchestratorError) Unwrap() error { return e.cause }

func (e *orchestratorError) As(target any) bool {
	if p, ok := target.(**domain.GatewayError); ok {
		*p = e.gw
		return true
	}
	return false
}

func newSpendBudgetExceededError(spent, limit int64) error {
	return &orchestratorError{
		cause: ErrOrchestratorSpendBudgetExceeded,
		gw: &domain.GatewayError{
			StatusCode:    http.StatusTooManyRequests,
			Type:          domain.ErrorTypeBudgetExceeded,
			Code:          "orchestrator_spend_budget_exceeded",
			Message:       fmt.Sprintf("Orchestrator spend budget exceeded: spent %d micro-dollars of %d micro-dollar limit", spent, limit),
			RetryAfterSec: 60,
		},
	}
}

func newPricingUnavailableError() error {
	return &orchestratorError{
		cause: ErrOrchestratorPricingUnavailable,
		gw: &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       "orchestrator_pricing_unavailable",
			Message:    "Orchestrator spend cap requires verified model pricing, but the winning deployment has no usable pricing",
		},
	}
}

// addSaturatedInt64 adds two non-negative micro-dollar amounts without overflowing.
func addSaturatedInt64(base, delta int64) int64 {
	return domain.AddSafeMicroDollars(base, delta)
}

// normalizeToolName strips the mcp_/mcp__ namespacing prefixes used on tool calls.
func normalizeToolName(name string) string {
	clean := strings.TrimPrefix(name, "mcp__")
	return strings.TrimPrefix(clean, "mcp_")
}

// resolveToolCost returns the declared per-call cost for a resolved tool, or zero
// when the tool is unknown or declares no cost.
func resolveToolCost(tools map[string]domain.MCPTool, name string) int64 {
	if t, ok := tools[name]; ok {
		if t.CostPerCallMicros > 0 {
			return t.CostPerCallMicros
		}
		return 0
	}
	if t, ok := tools[normalizeToolName(name)]; ok && t.CostPerCallMicros > 0 {
		return t.CostPerCallMicros
	}
	return 0
}

// modelFromMeta resolves the canonical model of the winning deployment.
func modelFromMeta(meta *router.ExecutionMeta) *domain.GlobalModel {
	if meta == nil || meta.WinningDeployment == nil {
		return nil
	}
	return meta.WinningDeployment.GlobalModel
}

func (o *ToolLoopOrchestrator) recordBudgetExceeded(reason string) {
	if o != nil && o.onBudgetExceeded != nil {
		o.onBudgetExceeded(reason)
	}
}

// turnSpendMicros computes the exact integer micro-dollar cost for one LLM turn,
// failing closed when the winning model has no usable pricing.
func turnSpendMicros(gm *domain.GlobalModel, usage domain.TokenUsage) (int64, error) {
	if gm == nil {
		return 0, newPricingUnavailableError()
	}
	status := domain.ResolvePricingStatus(gm)
	if status == domain.PricingStatusUnknown || status == domain.PricingStatusUnrecorded {
		return 0, newPricingUnavailableError()
	}
	sanitized, _ := domain.SanitizeTokenUsage(&usage)
	cost := finops.CalculateCostMicros(gm, sanitized)
	if cost == 0 && (sanitized.PromptTokens > 0 || sanitized.CompletionTokens > 0) && !finops.IsAttestedZeroCost(gm) {
		return 0, newPricingUnavailableError()
	}
	return cost, nil
}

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

// TurnInputGuardrail evaluates newly appended turn messages (such as role:"tool"
// responses from MCP servers) before they are sent back to the upstream model
// on subsequent orchestration turns. Implementations may redact message fields
// in place or return an error to block the turn.
type TurnInputGuardrail func(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	req *domain.CanonicalChatRequest,
	newMessages []domain.CanonicalMessage,
) error

// ToolLoopOrchestrator coordinates multi-turn model tool execution server-side.
type ToolLoopOrchestrator struct {
	inferenceApp     InferenceApplication
	mcpHub           MCPHubApplication
	budget           ExecutionBudgetPolicy
	turnGuardrail    TurnInputGuardrail
	onBudgetExceeded func(reason string)
}

// SetTurnInputGuardrail configures an input guardrail callback invoked on newly
// appended tool-response messages prior to every subsequent model turn.
func (o *ToolLoopOrchestrator) SetTurnInputGuardrail(fn TurnInputGuardrail) {
	if o != nil {
		o.turnGuardrail = fn
	}
}

// SetBudgetExceededObserver configures a callback invoked whenever the loop
// rejects a turn because a configured budget was exhausted.
func (o *ToolLoopOrchestrator) SetBudgetExceededObserver(fn func(reason string)) {
	if o != nil {
		o.onBudgetExceeded = fn
	}
}

// NewToolLoopOrchestrator creates a new ToolLoopOrchestrator.
func NewToolLoopOrchestrator(
	inferenceApp InferenceApplication,
	mcpHub MCPHubApplication,
	budget ExecutionBudgetPolicy,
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
	return &ToolLoopOrchestrator{
		inferenceApp: inferenceApp,
		mcpHub:       mcpHub,
		budget:       budget,
	}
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

	// Fetch authorized MCP tools for caller to detect server-side eligible tools
	// and resolve their declared per-call cost for spend budgeting.
	mcpTools := make(map[string]domain.MCPTool)
	if o.mcpHub != nil {
		if tools, err := o.mcpHub.ListTools(ctx, idCtx, ""); err == nil {
			for _, t := range tools {
				mcpTools[t.Name] = t
				mcpTools[normalizeToolName(t.Name)] = t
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
	cumulativeSpendMicros := int64(0)
	spendCapEnabled := o.budget.MaxSpendMicros > 0

	for round < o.budget.MaxLoopRounds {
		round++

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

		if spendCapEnabled {
			turnCost, costErr := turnSpendMicros(modelFromMeta(meta), resp.Usage)
			if costErr != nil {
				return nil, meta, costErr
			}
			cumulativeSpendMicros = addSaturatedInt64(cumulativeSpendMicros, turnCost)
			if cumulativeSpendMicros >= o.budget.MaxSpendMicros {
				o.recordBudgetExceeded("spend")
				return nil, meta, newSpendBudgetExceededError(cumulativeSpendMicros, o.budget.MaxSpendMicros)
			}
		}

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

			_, listed := mcpTools[toolName]
			if !listed {
				_, listed = mcpTools[normalizeToolName(toolName)]
			}
			if listed || strings.HasPrefix(toolName, "mcp_") {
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
		toolMsgStart := len(currMessages)

		// Execute server-side MCP tools
		for _, tc := range serverSideCalls {
			totalToolCalls++
			toolName := tc.Function.Name
			cleanName := normalizeToolName(toolName)
			toolCost := resolveToolCost(mcpTools, toolName)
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
			if spendCapEnabled {
				projected := addSaturatedInt64(cumulativeSpendMicros, toolCost)
				if projected > o.budget.MaxSpendMicros {
					o.recordBudgetExceeded("spend")
					return nil, meta, newSpendBudgetExceededError(projected, o.budget.MaxSpendMicros)
				}
			}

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
			if spendCapEnabled {
				cumulativeSpendMicros = addSaturatedInt64(cumulativeSpendMicros, toolCost)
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

		// Re-evaluate newly appended tool messages against input guardrails
		// before dispatching the next model turn.
		if o.turnGuardrail != nil && len(currMessages) > toolMsgStart {
			if guardErr := o.turnGuardrail(ctx, idCtx, req, currMessages[toolMsgStart:]); guardErr != nil {
				return nil, meta, guardErr
			}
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
