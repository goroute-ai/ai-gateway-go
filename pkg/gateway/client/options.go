package client

import (
	"io"
	"maps"
	"net/http"
	"strings"
)

// FallbackTarget specifies a fallback model group alias along with optional parameter overrides.
type FallbackTarget struct {
	Target    string         `json:"target" yaml:"target"`
	Overrides map[string]any `json:"overrides,omitempty" yaml:"overrides,omitempty"`
}

// ChatResult wraps the OpenAI-compatible response together with unpacked gateway telemetry headers
// and a top-level `.Content` field for 1-line developer ergonomics.
// CostMicros reports exact billed cost in micro-dollars ($1.00 = 1,000,000 µ$), while RoutingMicros
// reports gateway routing overhead in microseconds.
type ChatResult struct {
	Content           string       `json:"content"`
	ReasoningContent  string       `json:"reasoning_content,omitempty"`
	ToolCalls         []ToolCall   `json:"tool_calls,omitempty"`
	FinishReason      string       `json:"finish_reason,omitempty"`
	Provider          string       `json:"provider"`
	Model             string       `json:"model"`
	WinningDeployment string       `json:"winning_deployment,omitempty"`
	RequestID         string       `json:"request_id"`
	CostMicros        int64        `json:"cost_micros"`
	RoutingMicros     int64        `json:"routing_micros"`
	RetryCount        int          `json:"retry_count,omitempty"`
	DroppedParams     []string     `json:"dropped_params,omitempty"`
	CacheStatus       string       `json:"cache_status,omitempty"`
	CacheType         string       `json:"cache_type,omitempty"`
	CacheSimilarity   float64      `json:"cache_similarity,omitempty"`
	GuardrailAction   string       `json:"guardrail_action,omitempty"`
	GuardrailRedacted bool         `json:"guardrail_redacted,omitempty"`
	PricingStatus     string       `json:"pricing_status,omitempty"`
	RouteReason       string       `json:"route_reason,omitempty"`
	FallbackAttempted bool         `json:"fallback_attempted,omitempty"`
	FallbackReason    string       `json:"fallback_reason,omitempty"`
	TierStepdowns     int          `json:"tier_stepdowns,omitempty"`
	StreamContinued   bool         `json:"stream_continued,omitempty"`
	Usage             UsageInfo    `json:"usage"`
	Raw               ChatResponse `json:"raw"`
}

// AudioTranscriptionRequest configures a multipart audio transcription or translation request.
type AudioTranscriptionRequest struct {
	Model          string
	FileName       string
	Audio          io.Reader
	Language       string
	Prompt         string
	ResponseFormat string
	IsTranslation  bool
}

// Option configures a remote Client created via New.
type Option func(*Client)

// WithHTTPClient overrides the HTTP client used for remote gateway requests.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithMaxResponseBytes sets the upper bound for buffered non-streaming responses.
func WithMaxResponseBytes(limit int64) Option {
	return func(c *Client) {
		if limit > 0 {
			c.maxResponseBytes = limit
		}
	}
}

// WithMasterKey configures an explicit administrative key separate from the data-plane API key.
func WithMasterKey(masterKey string) Option {
	return func(c *Client) {
		c.masterKey = strings.TrimSpace(masterKey)
	}
}

// RequestOption customizes a Chat, ChatWithMessages, StreamChat, or StreamChatWithMessages request.
type RequestOption func(*ChatRequest)

// WithSystem prepends a system instruction message to the chat request.
func WithSystem(systemPrompt string) RequestOption {
	return func(r *ChatRequest) {
		if strings.TrimSpace(systemPrompt) == "" {
			return
		}
		msgs := make([]Message, 0, len(r.Messages)+1)
		msgs = append(msgs, Message{Role: "system", Content: systemPrompt})
		msgs = append(msgs, r.Messages...)
		r.Messages = msgs
	}
}

// WithTemperature sets the sampling temperature (0.0 to 2.0).
func WithTemperature(temp float64) RequestOption {
	return func(r *ChatRequest) {
		r.Temperature = &temp
	}
}

// WithMaxTokens sets the maximum output tokens (`max_tokens`).
func WithMaxTokens(maxTokens int) RequestOption {
	return func(r *ChatRequest) {
		r.MaxTokens = &maxTokens
	}
}

// WithReasoningEffort sets the reasoning effort ("none", "minimal", "low", "medium", "high", "xhigh", "max").
func WithReasoningEffort(effort string) RequestOption {
	return func(r *ChatRequest) {
		r.ReasoningEffort = effort
	}
}

// WithExtraParams merges provider-specific extra parameters (such as "thinking_budget",
// "top_k", or "seed") into the chat request's ExtraParams map.
func WithExtraParams(params map[string]any) RequestOption {
	cloned := maps.Clone(params)
	return func(r *ChatRequest) {
		if len(cloned) == 0 {
			return
		}
		if r.ExtraParams == nil {
			r.ExtraParams = make(map[string]any, len(cloned))
		}
		maps.Copy(r.ExtraParams, cloned)
	}
}

// WithThinkingBudget sets ExtraParams["thinking_budget"] for models that support explicit
// thinking token budgets.
func WithThinkingBudget(tokens int) RequestOption {
	return func(r *ChatRequest) {
		if tokens < 0 {
			return
		}
		if r.ExtraParams == nil {
			r.ExtraParams = make(map[string]any, 1)
		}
		r.ExtraParams["thinking_budget"] = tokens
	}
}
