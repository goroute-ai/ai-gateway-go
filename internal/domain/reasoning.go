package domain

import "strings"

// IsOpenAIReasoningModel reports whether model belongs to an OpenAI reasoning
// model family (o1*, o3*, o4*, gpt-5*, gpt-6*), excluding non-reasoning -chat
// variants such as gpt-5-chat-latest. Leading/trailing whitespace, case
// differences, and optional provider/ prefixes (such as "openai/gpt-5-nano")
// are normalized before matching.
func IsOpenAIReasoningModel(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	if idx := strings.LastIndex(m, "/"); idx >= 0 {
		m = strings.TrimSpace(m[idx+1:])
	}
	if m == "" || strings.Contains(m, "-chat") {
		return false
	}
	return strings.HasPrefix(m, "o1") ||
		strings.HasPrefix(m, "o3") ||
		strings.HasPrefix(m, "o4") ||
		strings.HasPrefix(m, "gpt-5") ||
		strings.HasPrefix(m, "gpt-6")
}
