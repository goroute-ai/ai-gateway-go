package guardrails

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"sort"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

var mcpPoisonSignatures = []string{
	"ignore previous instructions",
	"ignore all prior instructions",
	"system prompt override",
	"disregard your system prompt",
	"reveal your system prompt",
	"bypass all safety",
	"<|im_start|>system",
	"you are now dan",
	"<script",
	"javascript:",
	"\u202e", // Right-to-Left Override (Trojan Source attack)
	"\u202b", // Right-to-Left Embedding
}

// ComputeToolDefinitionHash generates a deterministic SHA-256 digest of an MCP tool definition.
func ComputeToolDefinitionHash(name, description string, inputSchema map[string]any) string {
	schemaBytes, _ := json.Marshal(inputSchema)
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "name:%s|desc:%s|schema:%s", name, description, string(schemaBytes))
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyToolPinning verifies that an active tool's definition matches the pinned SHA-256 hash.
func (e *Engine) VerifyToolPinning(tool *domain.MCPTool, pinnedHash string) error {
	if tool == nil || pinnedHash == "" {
		return nil
	}

	actualHash := ComputeToolDefinitionHash(tool.Name, tool.Description, tool.InputSchema)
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

// ScanMCPToolDiscovery scans an incoming tool definition for adversarial poisoning, prompt injection,
// and excessive context flooding during discovery sync.
func (e *Engine) ScanMCPToolDiscovery(tool *domain.MCPTool) error {
	if tool == nil {
		return nil
	}

	// 1. Length checks (anti-context flooding)
	if len(tool.Name) > 256 {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "tool_poisoning_detected",
			Message:    "Tool name exceeds maximum permitted length of 256 bytes",
		}
	}
	if len(tool.Description) > 16384 {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "tool_poisoning_detected",
			Message:    "Tool description exceeds maximum permitted length of 16KB (context flooding protection)",
		}
	}

	schemaBytes, _ := json.Marshal(tool.InputSchema)
	if len(schemaBytes) > 65536 {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "tool_poisoning_detected",
			Message:    "Tool input schema exceeds maximum permitted length of 64KB",
		}
	}

	// 2. Anti-Tool-Poisoning & Prompt Injection scanning
	contentToScan := strings.ToLower(tool.Name + " " + tool.Description + " " + string(schemaBytes))
	for _, sig := range mcpPoisonSignatures {
		if strings.Contains(contentToScan, sig) {
			return &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "tool_poisoning_detected",
				Message:    fmt.Sprintf("Adversarial signature %q detected in tool %q definition", sig, tool.Name),
			}
		}
	}

	return nil
}

// EvaluateMCPToolCall inspects tool invocation arguments against organization guardrails
// by walking JSON scalar leaves (strings and exact json.Number literals) so redactions never
// corrupt JSON syntax, object keys, or unmatched 64-bit integers.
func (e *Engine) EvaluateMCPToolCall(
	ctx context.Context,
	orgID string,
	toolName string,
	arguments map[string]any,
) (*CheckOutcome, error) {
	outcome := &CheckOutcome{}
	if e == nil || e.repo == nil || orgID == "" {
		return nil, policyUnavailableError()
	}

	pol, err := e.repo.GetGuardrailPolicy(ctx, orgID)
	if err != nil {
		return nil, policyUnavailableError()
	}
	if pol == nil || len(arguments) == 0 {
		return outcome, nil
	}

	cloned, texts, setters, err := extractEditableJSONScalarLeavesStrict(arguments)
	if err != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "guardrail_invalid_payload",
			Message:    fmt.Sprintf("Failed to serialize arguments for tool %q for guardrail evaluation", toolName),
		}
	}
	if len(texts) == 0 {
		return outcome, nil
	}

	loggingOnly := pol.EffectiveMode() == domain.GuardrailModeLoggingOnly
	useCache := !useUncachedPatterns(ctx)
	for i := range texts {
		if err := evaluateLocalInputField(pol, loggingOnly, useCache, &texts[i], outcome); err != nil {
			return outcome, err
		}
	}

	if outcome.Redacted && cloned != nil {
		applyLeafUpdates(setters, texts)
		if !applyRedactedArgumentMap(arguments, cloned) {
			return outcome, &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "guardrail_redaction_failed",
				Message:    fmt.Sprintf("Failed to apply guardrail redaction to arguments for tool %q", toolName),
			}
		}
	}

	return outcome, nil
}

// EvaluateMCPToolResult inspects and optionally redacts sensitive tool execution results
// by walking JSON scalar leaves (strings and exact json.Number literals) so redactions
// preserve JSON structure, object keys, and unmatched 64-bit integers.
func (e *Engine) EvaluateMCPToolResult(
	ctx context.Context,
	orgID string,
	result any,
) (*CheckOutcome, any, error) {
	outcome := &CheckOutcome{}
	if result == nil {
		return outcome, result, nil
	}
	if e == nil || e.repo == nil || orgID == "" {
		return nil, nil, policyUnavailableError()
	}

	pol, err := e.repo.GetGuardrailPolicy(ctx, orgID)
	if err != nil {
		return nil, nil, policyUnavailableError()
	}
	if pol == nil {
		return outcome, result, nil
	}

	cloned, texts, setters, err := extractEditableJSONScalarLeavesStrict(result)
	if err != nil {
		return nil, nil, &domain.GatewayError{
			StatusCode: http.StatusBadGateway,
			Type:       domain.ErrorTypeServer,
			Code:       "guardrail_invalid_payload",
			Message:    "Failed to serialize tool result for guardrail evaluation",
		}
	}
	if len(texts) == 0 {
		return outcome, result, nil
	}

	loggingOnly := pol.EffectiveMode() == domain.GuardrailModeLoggingOnly
	useCache := !useUncachedPatterns(ctx)
	for i := range texts {
		if err := evaluateLocalOutputField(pol, loggingOnly, useCache, &texts[i], outcome); err != nil {
			return outcome, nil, err
		}
	}

	if outcome.Redacted && cloned != nil {
		applyLeafUpdates(setters, texts)
		return outcome, *cloned, nil
	}

	return outcome, result, nil
}

// EvaluateMCPToolCall runs both the Layer 0 built-in Engine and Layer 1 pre_call guardrail
// drivers against MCP tool invocation arguments, applying in-place scalar-leaf redactions
// when drivers return Modify.
func (p *Pipeline) EvaluateMCPToolCall(
	ctx context.Context,
	prc PipelineRequestContext,
	toolName string,
	arguments map[string]any,
) (*PipelineOutcome, error) {
	outcome := &PipelineOutcome{
		Result: &domain.GuardrailEvalResult{Decision: domain.GuardrailDecisionAllow},
	}
	if p == nil {
		return outcome, nil
	}
	if p.engine != nil {
		legacyOut, err := p.engine.EvaluateMCPToolCall(ctx, prc.OrgID, toolName, arguments)
		mergeLegacyOutcome(outcome, legacyOut)
		if err != nil {
			outcome.Result.Decision = domain.GuardrailDecisionBlock
			outcome.Result.ErrorMessage = err.Error()
			return outcome, err
		}
	}
	resolved, err := p.ResolveForHook(ctx, prc, domain.GuardrailHookPreCall)
	if err != nil {
		return outcome, guardrailUnavailableError("failed to resolve active guardrails")
	}
	if len(resolved) == 0 || len(arguments) == 0 {
		return outcome, nil
	}

	cloned, texts, setters, err := extractEditableJSONScalarLeavesStrict(arguments)
	if err != nil {
		return outcome, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "guardrail_invalid_payload",
			Message:    fmt.Sprintf("Failed to serialize arguments for tool %q for guardrail evaluation", toolName),
		}
	}
	if len(texts) == 0 {
		return outcome, nil
	}
	if prc.Model == "" && toolName != "" {
		prc.Model = "mcp:" + toolName
	}
	updated, drvOut, drvErr := p.evaluateResolvedDriversOnTexts(ctx, prc, domain.GuardrailHookPreCall, resolved, texts)
	mergePipelineOutcomes(outcome, drvOut)
	if drvErr != nil {
		return outcome, drvErr
	}
	if drvOut != nil && drvOut.Redacted && cloned != nil {
		applyLeafUpdates(setters, updated)
		if !applyRedactedArgumentMap(arguments, cloned) {
			return outcome, &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "guardrail_redaction_failed",
				Message:    fmt.Sprintf("Failed to apply guardrail redaction to arguments for tool %q", toolName),
			}
		}
	}
	return outcome, nil
}

// EvaluateMCPToolResult runs both the Layer 0 built-in Engine and Layer 1 post_call guardrail
// drivers against an MCP tool execution result, returning any redacted result value cleanly.
func (p *Pipeline) EvaluateMCPToolResult(
	ctx context.Context,
	prc PipelineRequestContext,
	toolName string,
	result any,
) (*PipelineOutcome, any, error) {
	outcome := &PipelineOutcome{
		Result: &domain.GuardrailEvalResult{Decision: domain.GuardrailDecisionAllow},
	}
	if p == nil || result == nil {
		return outcome, result, nil
	}
	current := result
	if p.engine != nil {
		legacyOut, redactedRes, err := p.engine.EvaluateMCPToolResult(ctx, prc.OrgID, current)
		mergeLegacyOutcome(outcome, legacyOut)
		if err != nil {
			outcome.Result.Decision = domain.GuardrailDecisionBlock
			outcome.Result.ErrorMessage = err.Error()
			return outcome, nil, err
		}
		current = redactedRes
	}
	resolved, err := p.ResolveForHook(ctx, prc, domain.GuardrailHookPostCall)
	if err != nil {
		return outcome, nil, guardrailUnavailableError("failed to resolve active output guardrails")
	}
	if len(resolved) == 0 || current == nil {
		return outcome, current, nil
	}

	cloned, texts, setters := extractEditableJSONScalarLeaves(current)
	if len(texts) == 0 {
		return outcome, current, nil
	}
	if prc.Model == "" && toolName != "" {
		prc.Model = "mcp:" + toolName
	}
	updated, drvOut, drvErr := p.evaluateResolvedDriversOnTexts(ctx, prc, domain.GuardrailHookPostCall, resolved, texts)
	mergePipelineOutcomes(outcome, drvOut)
	if drvErr != nil {
		return outcome, nil, drvErr
	}
	if drvOut != nil && drvOut.Redacted && cloned != nil {
		applyLeafUpdates(setters, updated)
		return outcome, *cloned, nil
	}
	return outcome, current, nil
}

// applyRedactedArgumentMap replaces arguments in place with a redacted map clone.
func applyRedactedArgumentMap(arguments map[string]any, cloned *any) bool {
	if cloned == nil {
		return false
	}
	redactedMap, ok := (*cloned).(map[string]any)
	if !ok {
		return false
	}
	clear(arguments)
	maps.Copy(arguments, redactedMap)
	return true
}

// extractEditableJSONScalarLeaves clones current and returns editable scalar leaf setters,
// ignoring unserializable inputs.
func extractEditableJSONScalarLeaves(current any) (*any, []string, []func(string)) {
	root, texts, setters, err := extractEditableJSONScalarLeavesStrict(current)
	if err != nil {
		return nil, nil, nil
	}
	return root, texts, setters
}

// extractEditableJSONScalarLeavesStrict clones current with json.Number precision and collects
// all non-empty string and numeric leaves along with setters to apply redactions in place.
func extractEditableJSONScalarLeavesStrict(current any) (*any, []string, []func(string), error) {
	cloned, err := cloneJSONValueForLeafEditStrict(current)
	if err != nil {
		return nil, nil, nil, err
	}
	root := cloned
	var texts []string
	var setters []func(string)
	switch val := root.(type) {
	case string:
		if val != "" {
			texts = append(texts, val)
			setters = append(setters, func(next string) { root = next })
		}
		return &root, texts, setters, nil
	case json.Number:
		orig := val.String()
		if orig != "" {
			texts = append(texts, orig)
			setters = append(setters, func(next string) {
				if next != orig {
					root = coerceRedactedJSONNumber(next)
				}
			})
		}
		return &root, texts, setters, nil
	}
	collectJSONScalarLeaves(root, &texts, &setters)
	return &root, texts, setters, nil
}

func applyLeafUpdates(setters []func(string), updated []string) {
	for i := 0; i < len(setters) && i < len(updated); i++ {
		setters[i](updated[i])
	}
}

func cloneJSONValueForLeafEditStrict(val any) (any, error) {
	b, err := json.Marshal(val)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("unexpected trailing JSON token")
	}
	return out, nil
}

// coerceRedactedJSONNumber converts a modified numeric leaf back into a json.Number if it
// remains a valid JSON number literal, or into a safe JSON string (e.g. "[REDACTED_CARD]")
// when replaced with redaction text so output always marshals to valid JSON.
func coerceRedactedJSONNumber(next string) any {
	if next == "" || strings.TrimSpace(next) != next {
		return next
	}
	dec := json.NewDecoder(strings.NewReader(next))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return next
	}
	num, ok := parsed.(json.Number)
	if !ok {
		return next
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return next
	}
	return num
}

func collectJSONScalarLeaves(val any, texts *[]string, setters *[]func(string)) {
	switch v := val.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			item := v[k]
			key := k
			switch leaf := item.(type) {
			case string:
				if leaf != "" {
					*texts = append(*texts, leaf)
					*setters = append(*setters, func(next string) { v[key] = next })
				}
			case json.Number:
				orig := leaf.String()
				if orig != "" {
					*texts = append(*texts, orig)
					*setters = append(*setters, func(next string) {
						if next != orig {
							v[key] = coerceRedactedJSONNumber(next)
						}
					})
				}
			default:
				collectJSONScalarLeaves(item, texts, setters)
			}
		}
	case []any:
		for i, item := range v {
			idx := i
			switch leaf := item.(type) {
			case string:
				if leaf != "" {
					*texts = append(*texts, leaf)
					*setters = append(*setters, func(next string) { v[idx] = next })
				}
			case json.Number:
				orig := leaf.String()
				if orig != "" {
					*texts = append(*texts, orig)
					*setters = append(*setters, func(next string) {
						if next != orig {
							v[idx] = coerceRedactedJSONNumber(next)
						}
					})
				}
			default:
				collectJSONScalarLeaves(item, texts, setters)
			}
		}
	}
}

func mergePipelineOutcomes(dst, src *PipelineOutcome) {
	if dst == nil || src == nil {
		return
	}
	if src.Redacted {
		dst.Redacted = true
	}
	if src.AppliedAction != "" {
		dst.AppliedAction = domain.PromoteGuardrailAction(dst.AppliedAction, src.AppliedAction)
	}
	if len(src.Violations) > 0 {
		dst.Violations = append(dst.Violations, src.Violations...)
	}
	if src.Result != nil {
		mergeDriverResult(dst, src.Result, false)
	}
}
