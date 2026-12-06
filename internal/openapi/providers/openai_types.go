// Package providers contains upstream LLM provider wire-format DTOs.
package providers

// OpenAIChatCompletionRequest matches CreateChatCompletionRequest in openai.openapi.yaml.
type OpenAIChatCompletionRequest struct {
	Model           string                `json:"model"`
	Messages        []OpenAIMessage       `json:"messages"`
	Tools           []OpenAITool          `json:"tools,omitempty"`
	ToolChoice      any                   `json:"tool_choice,omitempty"`
	Temperature     *float64              `json:"temperature,omitempty"`
	TopP            *float64              `json:"top_p,omitempty"`
	MaxTokens       *int                  `json:"max_completion_tokens,omitempty"`
	LegacyMaxTokens *int                  `json:"max_tokens,omitempty"`
	Stop            []string              `json:"stop,omitempty"`
	Stream          bool                  `json:"stream,omitempty"`
	StreamOptions   *OpenAIStreamOptions  `json:"stream_options,omitempty"`
	ResponseFormat  *OpenAIResponseFormat `json:"response_format,omitempty"`
	ReasoningEffort string                `json:"reasoning_effort,omitempty"`
	User            string                `json:"user,omitempty"`
}

// OpenAIStreamOptions configures streaming response options for OpenAI chat completions.
type OpenAIStreamOptions struct {
	IncludeUsage bool `json:"include_usage"`
}

// OpenAIResponseFormat configures structured output formatting for OpenAI chat completions.
type OpenAIResponseFormat struct {
	Type       string         `json:"type"`
	JSONSchema map[string]any `json:"json_schema,omitempty"`
}

// OpenAIMessage represents a single message in an OpenAI chat completion request or response.
type OpenAIMessage struct {
	Role             string           `json:"role"`
	Content          any              `json:"content,omitempty"` // string or []OpenAIContentPart
	Name             string           `json:"name,omitempty"`
	ToolCallID       string           `json:"tool_call_id,omitempty"`
	ToolCalls        []OpenAIToolCall `json:"tool_calls,omitempty"`
	ReasoningContent string           `json:"reasoning_content,omitempty"`
	Reasoning        string           `json:"reasoning,omitempty"`
	Thought          string           `json:"thought,omitempty"`
}

// OpenAITool declares a callable tool definition in an OpenAI chat completion request.
type OpenAITool struct {
	Type     string         `json:"type"`
	Function OpenAIFunction `json:"function"`
}

// OpenAIFunction describes a function tool schema for OpenAI tool calling.
type OpenAIFunction struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Parameters  map[string]any `json:"parameters,omitempty"`
	Strict      bool           `json:"strict,omitempty"`
}

// OpenAIToolCall represents an assistant tool invocation in an OpenAI chat completion response.
type OpenAIToolCall struct {
	Index    *int               `json:"index,omitempty"`
	ID       string             `json:"id,omitempty"`
	Type     string             `json:"type,omitempty"`
	Function OpenAIFunctionCall `json:"function"`
}

// OpenAIFunctionCall holds the invoked function name and JSON-encoded arguments.
type OpenAIFunctionCall struct {
	Name      string `json:"name,omitempty"`
	Arguments string `json:"arguments,omitempty"`
}

// OpenAIChatCompletionResponse matches CreateChatCompletionResponse in openai.openapi.yaml.
type OpenAIChatCompletionResponse struct {
	ID                string         `json:"id"`
	Object            string         `json:"object"`
	Created           int64          `json:"created"`
	Model             string         `json:"model"`
	Choices           []OpenAIChoice `json:"choices"`
	Usage             OpenAIUsage    `json:"usage"`
	SystemFingerprint string         `json:"system_fingerprint,omitempty"`
}

// OpenAIChoice represents a single completion candidate returned by OpenAI.
type OpenAIChoice struct {
	Index        int           `json:"index"`
	Message      OpenAIMessage `json:"message"`
	FinishReason string        `json:"finish_reason"`
}

// OpenAIUsage reports token consumption for an OpenAI inference call.
type OpenAIUsage struct {
	PromptTokens            int                      `json:"prompt_tokens"`
	CompletionTokens        int                      `json:"completion_tokens"`
	TotalTokens             int                      `json:"total_tokens"`
	PromptTokensDetails     *OpenAIPromptDetails     `json:"prompt_tokens_details,omitempty"`
	CompletionTokensDetails *OpenAICompletionDetails `json:"completion_tokens_details,omitempty"`
}

// OpenAIPromptDetails provides breakdown counts for prompt tokens.
type OpenAIPromptDetails struct {
	CachedTokens int `json:"cached_tokens,omitempty"`
}

// OpenAICompletionDetails provides breakdown counts for completion tokens.
type OpenAICompletionDetails struct {
	ReasoningTokens int `json:"reasoning_tokens,omitempty"`
}

// OpenAIEmbeddingRequest matches CreateEmbeddingRequest in openai.openapi.yaml.
type OpenAIEmbeddingRequest struct {
	Model          string   `json:"model"`
	Input          []string `json:"input"`
	EncodingFormat string   `json:"encoding_format,omitempty"`
	Dimensions     *int     `json:"dimensions,omitempty"`
	User           string   `json:"user,omitempty"`
}

// OpenAIEmbeddingResponse matches CreateEmbeddingResponse in openai.openapi.yaml.
type OpenAIEmbeddingResponse struct {
	Object string                `json:"object"`
	Data   []OpenAIEmbeddingData `json:"data"`
	Model  string                `json:"model"`
	Usage  OpenAIUsage           `json:"usage"`
}

// OpenAIEmbeddingData represents a single embedding vector item returned by OpenAI.
type OpenAIEmbeddingData struct {
	Object    string    `json:"object"`
	Index     int       `json:"index"`
	Embedding []float64 `json:"embedding"`
}

// OpenAIModelsResponse matches ListModelsResponse in openai.openapi.yaml.
type OpenAIModelsResponse struct {
	Object string        `json:"object"`
	Data   []OpenAIModel `json:"data"`
}

// OpenAIModel describes a single model entry returned by OpenAI GET /v1/models.
type OpenAIModel struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	Created int64  `json:"created"`
	OwnedBy string `json:"owned_by"`
}
