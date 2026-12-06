package guardrails

import (
	"context"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// SanitizeValue recursively applies post-call guardrail sanitization to strings, string slices,
// any slices, and map[string]any values.
func SanitizeValue(
	ctx context.Context,
	pipeline *Pipeline,
	engine *Engine,
	orgID string,
	prc PipelineRequestContext,
	raw any,
) (any, bool, error) {
	switch v := raw.(type) {
	case nil:
		return nil, false, nil
	case string:
		return SanitizeTextOutcome(ctx, pipeline, engine, orgID, prc, v)
	case []string:
		return sanitizeStringSlice(ctx, pipeline, engine, orgID, prc, v)
	case []any:
		return sanitizeAnySlice(ctx, pipeline, engine, orgID, prc, v)
	case map[string]any:
		return sanitizeAnyMap(ctx, pipeline, engine, orgID, prc, v)
	default:
		return raw, false, nil
	}
}

func sanitizeStringSlice(
	ctx context.Context,
	pipeline *Pipeline,
	engine *Engine,
	orgID string,
	prc PipelineRequestContext,
	items []string,
) ([]string, bool, error) {
	out := make([]string, len(items))
	anyRedacted := false
	for i, item := range items {
		next, redacted, err := SanitizeTextOutcome(ctx, pipeline, engine, orgID, prc, item)
		if err != nil {
			return nil, anyRedacted, err
		}
		out[i] = next
		if redacted {
			anyRedacted = true
		}
	}
	return out, anyRedacted, nil
}

func sanitizeAnySlice(
	ctx context.Context,
	pipeline *Pipeline,
	engine *Engine,
	orgID string,
	prc PipelineRequestContext,
	items []any,
) ([]any, bool, error) {
	out := make([]any, len(items))
	anyRedacted := false
	for i, item := range items {
		next, redacted, err := SanitizeValue(ctx, pipeline, engine, orgID, prc, item)
		if err != nil {
			return nil, anyRedacted, err
		}
		out[i] = next
		if redacted {
			anyRedacted = true
		}
	}
	return out, anyRedacted, nil
}

func sanitizeAnyMap(
	ctx context.Context,
	pipeline *Pipeline,
	engine *Engine,
	orgID string,
	prc PipelineRequestContext,
	items map[string]any,
) (map[string]any, bool, error) {
	out := make(map[string]any, len(items))
	anyRedacted := false
	for k, item := range items {
		next, redacted, err := SanitizeValue(ctx, pipeline, engine, orgID, prc, item)
		if err != nil {
			return nil, anyRedacted, err
		}
		out[k] = next
		if redacted {
			anyRedacted = true
		}
	}
	return out, anyRedacted, nil
}

// SanitizeTextOutcome evaluates a single text value against post-call guardrails and returns
// the sanitized text and whether any redaction occurred.
func SanitizeTextOutcome(
	ctx context.Context,
	pipeline *Pipeline,
	engine *Engine,
	orgID string,
	prc PipelineRequestContext,
	text string,
) (string, bool, error) {
	if pipeline == nil {
		if engine == nil {
			return text, false, nil
		}
		return engine.SanitizeTextOutput(ctx, orgID, text)
	}
	probe := &domain.CanonicalChatResponse{
		Choices: []domain.CanonicalChoice{
			{Message: domain.CanonicalMessage{Role: "assistant", Content: text}},
		},
	}
	out, err := pipeline.EvaluatePostCall(ctx, prc, probe)
	redacted := out != nil && out.Redacted
	if err != nil {
		return "", redacted, err
	}
	if len(probe.Choices) > 0 {
		return probe.Choices[0].Message.Content, redacted, nil
	}
	return text, redacted, nil
}
