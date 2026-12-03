package server

import "github.com/goroute-ai/ai-gateway-go/internal/domain"

func redactedAuditErrorPresence(message string) string {
	if message == "" {
		return ""
	}
	return "[REDACTED]"
}

// sanitizeGuardrailViolations retains operational finding metadata while excluding
// external free-text messages and nested details from durable audit/SIEM records.
func sanitizeGuardrailViolations(violations []domain.GuardrailViolation) []map[string]any {
	if len(violations) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(violations))
	for _, violation := range violations {
		item := map[string]any{
			"guardrail_name": violation.GuardrailName,
			"guardrail_id":   violation.GuardrailID,
			"provider":       violation.Provider,
			"category":       violation.Category,
			"rule":           violation.Rule,
			"severity":       violation.Severity,
			"action":         violation.Action,
			"decision":       violation.Decision,
		}
		if violation.Score != nil {
			item["score"] = *violation.Score
		}
		if violation.Message != "" {
			item["message"] = "[REDACTED]"
		}
		if len(violation.Details) > 0 {
			item["details"] = "[REDACTED]"
		}
		out = append(out, item)
	}
	return out
}
