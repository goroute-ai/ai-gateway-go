package client

import (
	"io"
	"time"
)

// Message represents a single chat turn in a ChatRequest or ChatResponse.
type Message struct {
	Role             string     `json:"role"` // "system", "user", "assistant", "tool"
	Content          string     `json:"content"`
	ReasoningContent string     `json:"reasoning_content,omitempty"`
	Name             string     `json:"name,omitempty"`
	ToolCallID       string     `json:"tool_call_id,omitempty"`
	ToolCalls        []ToolCall `json:"tool_calls,omitempty"`
}

// ToolCall represents a tool invocation requested by the model.
type ToolCall struct {
	ID           string         `json:"id"`
	Type         string         `json:"type"` // "function"
	Function     FunctionCall   `json:"function"`
	ExtraContent map[string]any `json:"extra_content,omitempty"`
}

// FunctionCall contains the function name and JSON arguments string.
type FunctionCall struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// ToolFunction describes a callable function tool definition in a ChatRequest.
type ToolFunction struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Parameters  map[string]any `json:"parameters,omitempty"`
	Strict      bool           `json:"strict,omitempty"`
}

// Tool represents a callable tool exposed to the model in a ChatRequest.
type Tool struct {
	Type     string       `json:"type"` // "function"
	Function ToolFunction `json:"function"`
}

// ResponseFormat constrains the structured output format returned by the model.
type ResponseFormat struct {
	Type       string         `json:"type"` // "text", "json_object", "json_schema"
	JSONSchema map[string]any `json:"json_schema,omitempty"`
}

// ChatChoice represents a single completion candidate returned by `/v1/chat/completions`.
type ChatChoice struct {
	Index        int     `json:"index"`
	Message      Message `json:"message"`
	FinishReason string  `json:"finish_reason,omitempty"`
}

// ChatResponse holds the raw decoded response envelope from `/v1/chat/completions`.
type ChatResponse struct {
	ID       string            `json:"id"`
	Object   string            `json:"object,omitempty"`
	Created  int64             `json:"created,omitempty"`
	Model    string            `json:"model"`
	Provider string            `json:"provider,omitempty"`
	Choices  []ChatChoice      `json:"choices"`
	Usage    UsageInfo         `json:"usage"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// MCPRPCError represents an error object inside an MCP JSON-RPC 2.0 response.
type MCPRPCError struct {
	Code    int            `json:"code"`
	Message string         `json:"message"`
	Data    map[string]any `json:"data,omitempty"`
}

// Error formats MCPRPCError as a standard Go error string.
func (e *MCPRPCError) Error() string {
	if e == nil {
		return ""
	}
	return "MCP JSON-RPC error: " + e.Message
}

// MCPResponse represents a JSON-RPC 2.0 response returned by `/mcp` endpoints.
type MCPResponse struct {
	JSONRPC string       `json:"jsonrpc"`
	ID      any          `json:"id,omitempty"`
	Result  any          `json:"result,omitempty"`
	Error   *MCPRPCError `json:"error,omitempty"`
}

// CompletionRequest configures a legacy text completion via `POST /v1/completions`.
type CompletionRequest struct {
	Model        string        `json:"model"`
	Prompt       any           `json:"prompt"` // string or []string
	MaxTokens    *int          `json:"max_tokens,omitempty"`
	Temperature  *float64      `json:"temperature,omitempty"`
	TopP         *float64      `json:"top_p,omitempty"`
	Stop         []string      `json:"stop,omitempty"`
	Stream       bool          `json:"stream,omitempty"`
	User         string        `json:"user,omitempty"`
	RoutingHints *RoutingHints `json:"goroute_extensions,omitempty"`
}

// CompletionChoice represents one generated text choice from `/v1/completions`.
type CompletionChoice struct {
	Index        int    `json:"index"`
	Text         string `json:"text"`
	FinishReason string `json:"finish_reason,omitempty"`
}

// CompletionResponse holds the response from `POST /v1/completions`.
type CompletionResponse struct {
	ID       string             `json:"id"`
	Object   string             `json:"object,omitempty"`
	Created  int64              `json:"created,omitempty"`
	Model    string             `json:"model"`
	Provider string             `json:"provider,omitempty"`
	Choices  []CompletionChoice `json:"choices"`
	Usage    UsageInfo          `json:"usage"`
}

// RoutingHints specifies per-request routing constraints and preferences mapped to
// `goroute_extensions` in the outgoing inference payload.
type RoutingHints struct {
	AllowedRegion         string   `json:"allowed_region,omitempty"`
	Tags                  []string `json:"tags,omitempty"`
	SessionID             string   `json:"session_id,omitempty"`
	PreferredDeploymentID string   `json:"preferred_deployment_id,omitempty"`
	Priority              int      `json:"priority,omitempty"`
	HedgeAfterMs          int      `json:"hedge_after_ms,omitempty"`
	RoutingStrategy       string   `json:"routing_strategy,omitempty"`
	DropUnsupportedParams *bool    `json:"drop_unsupported_params,omitempty"`
}

// ChatRequest specifies input parameters for a multi-turn or customized chat completion.
type ChatRequest struct {
	Model           string            `json:"model"`
	Messages        []Message         `json:"messages"`
	Tools           []Tool            `json:"tools,omitempty"`
	ToolChoice      any               `json:"tool_choice,omitempty"`
	Temperature     *float64          `json:"temperature,omitempty"`
	TopP            *float64          `json:"top_p,omitempty"`
	MaxTokens       *int              `json:"max_tokens,omitempty"`
	Stop            []string          `json:"stop,omitempty"`
	Stream          bool              `json:"stream,omitempty"`
	ResponseFormat  *ResponseFormat   `json:"response_format,omitempty"`
	ReasoningEffort string            `json:"reasoning_effort,omitempty"` // "none", "minimal", "low", "medium", "high", "xhigh", "max"
	User            string            `json:"user,omitempty"`
	Metadata        map[string]string `json:"metadata,omitempty"`
	ExtraParams     map[string]any    `json:"extra_params,omitempty"`
	RoutingHints    *RoutingHints     `json:"routing_hints,omitempty"`
}

// VirtualKeyRequest specifies parameters for issuing a new Gateway Virtual API Key.
// MaxBudgetMicros is denominated in exact integer micro-dollars ($1.00 = 1,000,000 µ$).
// Allowlist slices use tri-state semantics: nil inherits parent scope, []string{} denies all.
type VirtualKeyRequest struct {
	Name                  string            `json:"name"`
	OrgID                 string            `json:"org_id,omitempty"`
	TeamID                string            `json:"team_id,omitempty"`
	ProjectID             string            `json:"project_id,omitempty"`
	UserID                string            `json:"user_id,omitempty"`
	Role                  string            `json:"role,omitempty"` // "org_admin", "team_admin", "developer", "service_account"
	MaxBudgetMicros       int64             `json:"max_budget_micros,omitempty"`
	BudgetResetPeriod     string            `json:"budget_reset_period,omitempty"`
	RPMLimit              int               `json:"rpm_limit,omitempty"`
	TPMLimit              int               `json:"tpm_limit,omitempty"`
	MaxConcurrentRequests int               `json:"max_concurrent_requests,omitempty"`
	AllowedModels         []string          `json:"allowed_models"`
	AllowedEndpoints      []string          `json:"allowed_endpoints"`
	AllowedMCPServers     []string          `json:"allowed_mcp_servers"`
	AllowedMCPTools       []string          `json:"allowed_mcp_tools"`
	AllowedMCPToolsets    []string          `json:"allowed_mcp_toolsets"`
	AllowedA2AAgents      []string          `json:"allowed_a2a_agents"`
	AllowedClientApps     []string          `json:"allowed_client_apps"`
	MinPriorityRank       int               `json:"min_priority_rank,omitempty"`
	AllowedRoutingTags    []string          `json:"allowed_routing_tags,omitempty"`
	Metadata              map[string]string `json:"metadata,omitempty"`
}

// VirtualKeyInfo holds information about an issued virtual API key.
// MaxBudgetMicros is denominated in exact integer micro-dollars ($1.00 = 1,000,000 µ$).
type VirtualKeyInfo struct {
	ID                 string   `json:"id"`
	Key                string   `json:"key,omitempty"` // Raw token (RawKey), only visible upon creation
	KeyPrefix          string   `json:"key_prefix"`
	Name               string   `json:"name"`
	Role               string   `json:"role"`
	OrgID              string   `json:"org_id"`
	TeamID             string   `json:"team_id,omitempty"`
	ProjectID          string   `json:"project_id,omitempty"`
	UserID             string   `json:"user_id,omitempty"`
	MaxBudgetMicros    int64    `json:"max_budget_micros"`
	RPMLimit           int      `json:"rpm_limit"`
	TPMLimit           int      `json:"tpm_limit"`
	AllowedModels      []string `json:"allowed_models"`
	AllowedEndpoints   []string `json:"allowed_endpoints,omitempty"`
	MinPriorityRank    int      `json:"min_priority_rank,omitempty"`
	AllowedRoutingTags []string `json:"allowed_routing_tags,omitempty"`
	IsActive           bool     `json:"is_active"`
}

// MCPServerConfig specifies registration parameters for a Model Context Protocol tool server.
type MCPServerConfig struct {
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description,omitempty"`
	Transport   string `json:"transport,omitempty"` // "streamable_http", "http-sse"
	URL         string `json:"url"`
	Enabled     bool   `json:"enabled"`
}

// A2AAgentConfig specifies registration parameters for an Agent-to-Agent protocol agent.
type A2AAgentConfig struct {
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description,omitempty"`
	EndpointURL string `json:"endpoint_url"`
	Status      string `json:"status,omitempty"`
}

// FileObject represents metadata for an uploaded file returned by `/v1/files`.
type FileObject struct {
	ID               string     `json:"id"`
	OrgID            string     `json:"org_id"`
	TeamID           string     `json:"team_id,omitempty"`
	UserID           string     `json:"user_id,omitempty"`
	Bytes            int64      `json:"bytes"`
	CreatedAt        time.Time  `json:"created_at"`
	Filename         string     `json:"filename"`
	Purpose          string     `json:"purpose"`
	Status           string     `json:"status"`
	ContentSHA256    string     `json:"content_sha256,omitempty"`
	UpstreamID       string     `json:"upstream_id,omitempty"`
	UpstreamProvider string     `json:"upstream_provider,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
}

// FileUploadRequest configures a multipart file upload to `POST /v1/files`.
type FileUploadRequest struct {
	FileName string
	Purpose  string
	Content  io.Reader
}

// BatchCreateRequest configures a batch job submission to `POST /v1/batches`.
type BatchCreateRequest struct {
	InputFileID      string         `json:"input_file_id"`
	Endpoint         string         `json:"endpoint,omitempty"`
	CompletionWindow string         `json:"completion_window,omitempty"`
	Metadata         map[string]any `json:"metadata,omitempty"`
}

// BatchCounts holds request progress counters for a BatchObject.
type BatchCounts struct {
	Total     int `json:"total"`
	Completed int `json:"completed"`
	Failed    int `json:"failed"`
}

// BatchObject represents a batch job returned by `/v1/batches`.
type BatchObject struct {
	ID               string         `json:"id"`
	OrgID            string         `json:"org_id"`
	TeamID           string         `json:"team_id,omitempty"`
	InputFileID      string         `json:"input_file_id"`
	OutputFileID     string         `json:"output_file_id,omitempty"`
	ErrorFileID      string         `json:"error_file_id,omitempty"`
	Endpoint         string         `json:"endpoint"`
	Status           string         `json:"status"`
	CompletionWindow string         `json:"completion_window"`
	CreatedAt        time.Time      `json:"created_at"`
	CompletedAt      *time.Time     `json:"completed_at,omitempty"`
	Metadata         map[string]any `json:"metadata,omitempty"`
	RequestCounts    BatchCounts    `json:"request_counts"`
	UpstreamID       string         `json:"upstream_id,omitempty"`
	UpstreamProvider string         `json:"upstream_provider,omitempty"`
}

// TokenizeRequest configures a token-counting request for `POST /v1/tokenize`.
type TokenizeRequest struct {
	Model    string    `json:"model"`
	Prompt   any       `json:"prompt,omitempty"`
	Messages []Message `json:"messages,omitempty"`
}

// TokenizeResponse holds the token count returned by `POST /v1/tokenize`.
type TokenizeResponse struct {
	Model       string `json:"model"`
	Profile     string `json:"profile"`
	Count       int    `json:"count"`
	TotalTokens int    `json:"total_tokens"`
}

// CountTokensMessage represents a message in a `CountTokensRequest`.
type CountTokensMessage struct {
	Role    string `json:"role"`
	Content any    `json:"content"`
}

// CountTokensRequest configures an Anthropic-compatible `POST /v1/messages/count_tokens` call.
type CountTokensRequest struct {
	Model    string               `json:"model"`
	System   any                  `json:"system,omitempty"`
	Messages []CountTokensMessage `json:"messages"`
}

// CountTokensResponse holds the input token count returned by `POST /v1/messages/count_tokens`.
type CountTokensResponse struct {
	InputTokens int `json:"input_tokens"`
}

// ImageEditRequest configures a multipart image edit request to `POST /v1/images/edits`.
type ImageEditRequest struct {
	Model     string
	Prompt    string
	ImageName string
	Image     io.Reader
	MaskName  string
	Mask      io.Reader
	N         int
	Size      string
}

// ImageVariationRequest configures a multipart image variation request to `POST /v1/images/variations`.
type ImageVariationRequest struct {
	Model     string
	ImageName string
	Image     io.Reader
	N         int
	Size      string
}

// ImageData represents a single generated, edited, or varied image item.
type ImageData struct {
	URL           string `json:"url,omitempty"`
	B64JSON       string `json:"b64_json,omitempty"`
	RevisedPrompt string `json:"revised_prompt,omitempty"`
}

// ImageResponse holds the response from `/v1/images/edits` or `/v1/images/variations`.
type ImageResponse struct {
	Created  int64       `json:"created"`
	Provider string      `json:"provider"`
	Model    string      `json:"model"`
	Data     []ImageData `json:"data"`
}

// TeamConfig represents an organization team returned by `/admin/v1/teams`.
// Budget and spend fields use exact integer micro-dollars ($1.00 = 1,000,000 µ$).
type TeamConfig struct {
	ID                    string     `json:"id"`
	OrgID                 string     `json:"org_id"`
	Name                  string     `json:"name"`
	MaxBudgetMicros       int64      `json:"max_budget_micros"`
	SpentMicros           int64      `json:"spent_micros"`
	BudgetResetPeriod     string     `json:"budget_reset_period"`
	BudgetResetAt         *time.Time `json:"budget_reset_at,omitempty"`
	RPMLimit              int        `json:"rpm_limit"`
	TPMLimit              int        `json:"tpm_limit"`
	MaxConcurrentRequests int        `json:"max_concurrent_requests"`
	AllowedModels         []string   `json:"allowed_models,omitempty"`
	AllowedMCPServers     []string   `json:"allowed_mcp_servers,omitempty"`
	AllowedA2AAgents      []string   `json:"allowed_a2a_agents,omitempty"`
	AllowedClientApps     []string   `json:"allowed_client_apps,omitempty"`
	MinPriorityRank       int        `json:"min_priority_rank,omitempty"`
	AllowedRoutingTags    []string   `json:"allowed_routing_tags,omitempty"`
	IsActive              bool       `json:"is_active"`
	CreatedAt             time.Time  `json:"created_at"`
	UpdatedAt             time.Time  `json:"updated_at"`
}

// TeamUpdateRequest specifies partial updates for `PUT /admin/v1/teams/{teamID}`.
// MaxBudgetMicros uses exact integer micro-dollars ($1.00 = 1,000,000 µ$).
// Allowlist pointer fields use tri-state semantics: nil leaves the existing allowlist unchanged,
// a pointer to a nil slice inherits parent scope, and a pointer to an empty non-nil slice (&[]string{}) denies all.
type TeamUpdateRequest struct {
	OrgID                 *string   `json:"org_id,omitempty"`
	Name                  *string   `json:"name,omitempty"`
	MaxBudgetMicros       *int64    `json:"max_budget_micros,omitempty"`
	BudgetResetPeriod     *string   `json:"budget_reset_period,omitempty"`
	RPMLimit              *int      `json:"rpm_limit,omitempty"`
	TPMLimit              *int      `json:"tpm_limit,omitempty"`
	MaxConcurrentRequests *int      `json:"max_concurrent_requests,omitempty"`
	AllowedModels         *[]string `json:"allowed_models,omitempty"`
	AllowedMCPServers     *[]string `json:"allowed_mcp_servers,omitempty"`
	AllowedA2AAgents      *[]string `json:"allowed_a2a_agents,omitempty"`
	AllowedClientApps     *[]string `json:"allowed_client_apps,omitempty"`
	MinPriorityRank       *int      `json:"min_priority_rank,omitempty"`
	AllowedRoutingTags    *[]string `json:"allowed_routing_tags,omitempty"`
	IsActive              *bool     `json:"is_active,omitempty"`
}

// UserConfig represents a gateway user returned by `/admin/v1/users`.
// Budget and spend fields use exact integer micro-dollars ($1.00 = 1,000,000 µ$).
type UserConfig struct {
	ID                    string     `json:"id"`
	OrgID                 string     `json:"org_id"`
	TeamID                string     `json:"team_id,omitempty"`
	Email                 string     `json:"email"`
	Name                  string     `json:"name"`
	Role                  string     `json:"role"`
	OIDCSubject           string     `json:"oidc_subject,omitempty"`
	MaxBudgetMicros       int64      `json:"max_budget_micros"`
	SpentMicros           int64      `json:"spent_micros"`
	BudgetResetPeriod     string     `json:"budget_reset_period"`
	BudgetResetAt         *time.Time `json:"budget_reset_at,omitempty"`
	RPMLimit              int        `json:"rpm_limit"`
	TPMLimit              int        `json:"tpm_limit"`
	MaxConcurrentRequests int        `json:"max_concurrent_requests"`
	IsActive              bool       `json:"is_active"`
	CreatedAt             time.Time  `json:"created_at"`
	UpdatedAt             time.Time  `json:"updated_at"`
}

// UserUpdateRequest specifies partial updates for `PUT /admin/v1/users/{userID}`.
// MaxBudgetMicros uses exact integer micro-dollars ($1.00 = 1,000,000 µ$).
type UserUpdateRequest struct {
	OrgID                 *string `json:"org_id,omitempty"`
	TeamID                *string `json:"team_id,omitempty"`
	Email                 *string `json:"email,omitempty"`
	Name                  *string `json:"name,omitempty"`
	Role                  *string `json:"role,omitempty"`
	OIDCSubject           *string `json:"oidc_subject,omitempty"`
	MaxBudgetMicros       *int64  `json:"max_budget_micros,omitempty"`
	BudgetResetPeriod     *string `json:"budget_reset_period,omitempty"`
	RPMLimit              *int    `json:"rpm_limit,omitempty"`
	TPMLimit              *int    `json:"tpm_limit,omitempty"`
	MaxConcurrentRequests *int    `json:"max_concurrent_requests,omitempty"`
	IsActive              *bool   `json:"is_active,omitempty"`
}

// VirtualKeyConfig represents a virtual API key returned by `/admin/v1/keys/{keyID}`.
// Budget and spend fields use exact integer micro-dollars ($1.00 = 1,000,000 µ$).
type VirtualKeyConfig struct {
	ID                    string            `json:"id"`
	KeyPrefix             string            `json:"key_prefix"`
	RawKey                string            `json:"raw_key,omitempty"`
	Name                  string            `json:"name"`
	OrgID                 string            `json:"org_id"`
	TeamID                string            `json:"team_id,omitempty"`
	UserID                string            `json:"user_id,omitempty"`
	Role                  string            `json:"role"`
	AllowedModels         []string          `json:"allowed_models,omitempty"`
	AllowedEndpoints      []string          `json:"allowed_endpoints,omitempty"`
	AllowedMCPServers     []string          `json:"allowed_mcp_servers,omitempty"`
	AllowedA2AAgents      []string          `json:"allowed_a2a_agents,omitempty"`
	AllowedClientApps     []string          `json:"allowed_client_apps,omitempty"`
	MaxBudgetMicros       int64             `json:"max_budget_micros"`
	SpentMicros           int64             `json:"spent_micros"`
	BudgetResetPeriod     string            `json:"budget_reset_period"`
	BudgetResetAt         *time.Time        `json:"budget_reset_at,omitempty"`
	RPMLimit              int               `json:"rpm_limit"`
	TPMLimit              int               `json:"tpm_limit"`
	MaxConcurrentRequests int               `json:"max_concurrent_requests"`
	MinPriorityRank       int               `json:"min_priority_rank,omitempty"`
	AllowedRoutingTags    []string          `json:"allowed_routing_tags,omitempty"`
	ExpiresAt             *time.Time        `json:"expires_at,omitempty"`
	IsActive              bool              `json:"is_active"`
	Metadata              map[string]string `json:"metadata,omitempty"`
	CreatedAt             time.Time         `json:"created_at"`
	UpdatedAt             time.Time         `json:"updated_at"`
}

// VirtualKeyUpdateRequest specifies partial updates for `PUT /admin/v1/keys/{keyID}`.
// MaxBudgetMicros uses exact integer micro-dollars ($1.00 = 1,000,000 µ$).
// Allowlist pointer fields use tri-state semantics: nil leaves the existing allowlist unchanged,
// a pointer to a nil slice inherits parent scope, and a pointer to an empty non-nil slice (&[]string{}) denies all.
type VirtualKeyUpdateRequest struct {
	OrgID                 *string            `json:"org_id,omitempty"`
	Name                  *string            `json:"name,omitempty"`
	TeamID                *string            `json:"team_id,omitempty"`
	UserID                *string            `json:"user_id,omitempty"`
	Role                  *string            `json:"role,omitempty"`
	AllowedModels         *[]string          `json:"allowed_models,omitempty"`
	AllowedEndpoints      *[]string          `json:"allowed_endpoints,omitempty"`
	AllowedMCPServers     *[]string          `json:"allowed_mcp_servers,omitempty"`
	AllowedA2AAgents      *[]string          `json:"allowed_a2a_agents,omitempty"`
	AllowedClientApps     *[]string          `json:"allowed_client_apps,omitempty"`
	MaxBudgetMicros       *int64             `json:"max_budget_micros,omitempty"`
	BudgetResetPeriod     *string            `json:"budget_reset_period,omitempty"`
	RPMLimit              *int               `json:"rpm_limit,omitempty"`
	TPMLimit              *int               `json:"tpm_limit,omitempty"`
	MaxConcurrentRequests *int               `json:"max_concurrent_requests,omitempty"`
	MinPriorityRank       *int               `json:"min_priority_rank,omitempty"`
	AllowedRoutingTags    *[]string          `json:"allowed_routing_tags,omitempty"`
	IsActive              *bool              `json:"is_active,omitempty"`
	Metadata              *map[string]string `json:"metadata,omitempty"`
}

// VirtualKeyRotateResponse holds the rotated virtual API key including its one-time RawKey.
type VirtualKeyRotateResponse struct {
	VirtualKeyConfig
}

// RealtimeSessionConfig configures a `/v1/realtime` WebSocket session.
type RealtimeSessionConfig struct {
	ID                string        `json:"id,omitempty"`
	Object            string        `json:"object,omitempty"`
	Model             string        `json:"model,omitempty"`
	Modalities        []string      `json:"modalities,omitempty"`
	Instructions      string        `json:"instructions,omitempty"`
	Voice             string        `json:"voice,omitempty"`
	InputAudioFormat  string        `json:"input_audio_format,omitempty"`
	OutputAudioFormat string        `json:"output_audio_format,omitempty"`
	Temperature       *float64      `json:"temperature,omitempty"`
	RoutingHints      *RoutingHints `json:"goroute_extensions,omitempty"`
}

// RealtimeEvent represents a bidirectional JSON event exchanged over `/v1/realtime`.
type RealtimeEvent struct {
	EventID      string                 `json:"event_id,omitempty"`
	Type         string                 `json:"type"`
	Session      *RealtimeSessionConfig `json:"session,omitempty"`
	Item         map[string]any         `json:"item,omitempty"`
	Response     map[string]any         `json:"response,omitempty"`
	Delta        string                 `json:"delta,omitempty"`
	Audio        string                 `json:"audio,omitempty"`
	Error        map[string]any         `json:"error,omitempty"`
	RoutingHints *RoutingHints          `json:"goroute_extensions,omitempty"`
}

// UsageInfo reports token accounting returned by gateway inference endpoints.
type UsageInfo struct {
	PromptTokens        int `json:"prompt_tokens"`
	CompletionTokens    int `json:"completion_tokens"`
	TotalTokens         int `json:"total_tokens"`
	CachedPromptTokens  int `json:"cached_prompt_tokens,omitempty"`
	CacheCreationTokens int `json:"cache_creation_tokens,omitempty"`
	ReasoningTokens     int `json:"reasoning_tokens,omitempty"`
}

// EmbeddingRequest configures a vector embedding request to `POST /v1/embeddings`.
type EmbeddingRequest struct {
	Model          string        `json:"model"`
	Input          []string      `json:"input"`
	EncodingFormat string        `json:"encoding_format,omitempty"`
	Dimensions     *int          `json:"dimensions,omitempty"`
	InputType      string        `json:"input_type,omitempty"`
	User           string        `json:"user,omitempty"`
	RoutingHints   *RoutingHints `json:"goroute_extensions,omitempty"`
}

// EmbeddingData represents one embedding vector in an EmbeddingResponse.
type EmbeddingData struct {
	Object    string    `json:"object"`
	Index     int       `json:"index"`
	Embedding []float64 `json:"embedding"`
}

// EmbeddingResponse holds the response from `POST /v1/embeddings`.
type EmbeddingResponse struct {
	Object   string          `json:"object"`
	Data     []EmbeddingData `json:"data"`
	Model    string          `json:"model"`
	Provider string          `json:"provider,omitempty"`
	Usage    UsageInfo       `json:"usage"`
}

// ModerationRequest configures a content moderation check via `POST /v1/moderations`.
type ModerationRequest struct {
	Model        string        `json:"model"`
	Input        []string      `json:"input"`
	RoutingHints *RoutingHints `json:"goroute_extensions,omitempty"`
}

// ModerationResult holds classification flags and scores for one input item.
type ModerationResult struct {
	Flagged        bool               `json:"flagged"`
	Categories     map[string]bool    `json:"categories"`
	CategoryScores map[string]float64 `json:"category_scores"`
}

// ModerationResponse holds the response from `POST /v1/moderations`.
type ModerationResponse struct {
	ID       string             `json:"id"`
	Model    string             `json:"model"`
	Provider string             `json:"provider"`
	Results  []ModerationResult `json:"results"`
}

// ResponseRequest configures a request to `POST /v1/responses`.
// Input may be a string or a slice of structured message/content objects.
type ResponseRequest struct {
	Model           string         `json:"model"`
	Input           any            `json:"input"`
	Instructions    string         `json:"instructions,omitempty"`
	Stream          bool           `json:"stream,omitempty"`
	Temperature     *float64       `json:"temperature,omitempty"`
	MaxOutputTokens *int           `json:"max_output_tokens,omitempty"`
	Tools           []any          `json:"tools,omitempty"`
	ToolChoice      any            `json:"tool_choice,omitempty"`
	Reasoning       map[string]any `json:"reasoning,omitempty"`
	Text            map[string]any `json:"text,omitempty"`
	Metadata        map[string]any `json:"metadata,omitempty"`
	RoutingHints    *RoutingHints  `json:"goroute_extensions,omitempty"`
}

// ResponseContentPart represents a text output block in a ResponseOutputItem.
type ResponseContentPart struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// ResponseOutputItem represents an item in a ResponseOutput.
type ResponseOutputItem struct {
	ID        string                `json:"id"`
	Type      string                `json:"type"`
	Status    string                `json:"status"`
	Role      string                `json:"role,omitempty"`
	Content   []ResponseContentPart `json:"content,omitempty"`
	CallID    string                `json:"call_id,omitempty"`
	Name      string                `json:"name,omitempty"`
	Arguments string                `json:"arguments,omitempty"`
}

// ResponseOutput holds the response from `POST /v1/responses`.
type ResponseOutput struct {
	ID        string               `json:"id"`
	Object    string               `json:"object"`
	CreatedAt int64                `json:"created_at"`
	Model     string               `json:"model"`
	Status    string               `json:"status"`
	Output    []ResponseOutputItem `json:"output"`
	Usage     *UsageInfo           `json:"usage,omitempty"`
}

// ImageGenerationRequest configures a request to `POST /v1/images/generations`.
type ImageGenerationRequest struct {
	Prompt         string        `json:"prompt"`
	Model          string        `json:"model"`
	N              int           `json:"n,omitempty"`
	Quality        string        `json:"quality,omitempty"`
	ResponseFormat string        `json:"response_format,omitempty"`
	Size           string        `json:"size,omitempty"`
	Style          string        `json:"style,omitempty"`
	User           string        `json:"user,omitempty"`
	RoutingHints   *RoutingHints `json:"goroute_extensions,omitempty"`
}

// SpeechRequest configures a text-to-speech synthesis request to `POST /v1/audio/speech`.
type SpeechRequest struct {
	Model          string        `json:"model"`
	Input          string        `json:"input"`
	Voice          string        `json:"voice"`
	ResponseFormat string        `json:"response_format,omitempty"`
	Speed          float64       `json:"speed,omitempty"`
	RoutingHints   *RoutingHints `json:"goroute_extensions,omitempty"`
}

// AudioTranscriptionResult holds the decoded output of `POST /v1/audio/transcriptions` or `/v1/audio/translations`.
type AudioTranscriptionResult struct {
	Text       string         `json:"text"`
	DurationMs int64          `json:"duration_ms,omitempty"`
	Language   string         `json:"language,omitempty"`
	Words      []any          `json:"words,omitempty"`
	Segments   []any          `json:"segments,omitempty"`
	Raw        map[string]any `json:"raw,omitempty"`
}

// SpendSummaryResponse holds the FinOps summary returned by `GET /admin/v1/spend/summary`.
// TotalCostMicros and all SpendBy* map values are exact integer micro-dollars ($1.00 = 1,000,000 µ$).
type SpendSummaryResponse struct {
	TotalRequests     int64            `json:"total_requests"`
	TotalTokens       int64            `json:"total_tokens"`
	TotalCostMicros   int64            `json:"total_cost_micros"`
	TotalCostUSD      float64          `json:"total_cost_usd"`
	UnpricedRequests  int64            `json:"unpriced_requests"`
	UnpricedTokens    int64            `json:"unpriced_tokens"`
	SpendByProvider   map[string]int64 `json:"spend_by_provider"`
	SpendByModel      map[string]int64 `json:"spend_by_model"`
	SpendByTeam       map[string]int64 `json:"spend_by_team"`
	SpendByUser       map[string]int64 `json:"spend_by_user"`
	SpendByVirtualKey map[string]int64 `json:"spend_by_virtual_key"`
}

// ModelGroupConfig represents a routing model group returned by `/admin/v1/model-groups`.
type ModelGroupConfig struct {
	ID                     string           `json:"id"`
	OrgID                  string           `json:"org_id"`
	Alias                  string           `json:"alias"`
	Description            string           `json:"description,omitempty"`
	RoutingStrategy        string           `json:"routing_strategy"`
	FallbackGroupIDs       []string         `json:"fallback_group_ids,omitempty"`
	ContextWindowFallbacks []FallbackTarget `json:"context_window_fallbacks,omitempty"`
	ContentPolicyFallbacks []FallbackTarget `json:"content_policy_fallbacks,omitempty"`
	FallbackTargets        []FallbackTarget `json:"fallback_targets,omitempty"`
	SaturationFallbacks    []FallbackTarget `json:"saturation_fallbacks,omitempty"`
	DropUnsupportedParams  bool             `json:"drop_unsupported_params,omitempty"`
	DisableCooldowns       bool             `json:"disable_cooldowns,omitempty"`
	MaxRetries             int              `json:"max_retries"`
	CooldownSeconds        int              `json:"cooldown_seconds"`
	FailureThreshold       int              `json:"failure_threshold"`
	IsActive               bool             `json:"is_active"`
	CreatedAt              time.Time        `json:"created_at"`
	UpdatedAt              time.Time        `json:"updated_at"`
}

// ModelGroupUpdateRequest specifies partial or full updates for `PUT /admin/v1/model-groups/{groupID}`.
type ModelGroupUpdateRequest struct {
	Alias                  *string           `json:"alias,omitempty"`
	Description            *string           `json:"description,omitempty"`
	RoutingStrategy        *string           `json:"routing_strategy,omitempty"`
	FallbackGroupIDs       *[]string         `json:"fallback_group_ids,omitempty"`
	ContextWindowFallbacks *[]FallbackTarget `json:"context_window_fallbacks,omitempty"`
	ContentPolicyFallbacks *[]FallbackTarget `json:"content_policy_fallbacks,omitempty"`
	FallbackTargets        *[]FallbackTarget `json:"fallback_targets,omitempty"`
	SaturationFallbacks    *[]FallbackTarget `json:"saturation_fallbacks,omitempty"`
	DropUnsupportedParams  *bool             `json:"drop_unsupported_params,omitempty"`
	DisableCooldowns       *bool             `json:"disable_cooldowns,omitempty"`
	MaxRetries             *int              `json:"max_retries,omitempty"`
	CooldownSeconds        *int              `json:"cooldown_seconds,omitempty"`
	FailureThreshold       *int              `json:"failure_threshold,omitempty"`
	IsActive               *bool             `json:"is_active,omitempty"`
}

// DeploymentConfig represents a physical model deployment returned by `/admin/v1/deployments`.
// MaxBudgetMicros uses exact integer micro-dollars ($1.00 = 1,000,000 µ$).
type DeploymentConfig struct {
	ID                  string    `json:"id"`
	ModelGroupID        string    `json:"model_group_id"`
	GlobalModelID       string    `json:"global_model_id"`
	CredentialID        string    `json:"credential_id"`
	DeploymentName      string    `json:"deployment_name"`
	Region              string    `json:"region"`
	Weight              int       `json:"weight"`
	RPMCapacity         int       `json:"rpm_capacity"`
	TPMCapacity         int       `json:"tpm_capacity"`
	ITPMCapacity        int       `json:"itpm_capacity,omitempty"`
	OTPMCapacity        int       `json:"otpm_capacity,omitempty"`
	MaxParallelRequests int       `json:"max_parallel_requests,omitempty"`
	TimeoutMs           int       `json:"timeout_ms"`
	Priority            int       `json:"priority"`
	Tags                []string  `json:"tags,omitempty"`
	MaxBudgetMicros     int64     `json:"max_budget_micros,omitempty"`
	BudgetResetPeriod   string    `json:"budget_reset_period,omitempty"`
	Status              string    `json:"status"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// DeploymentPatchRequest specifies partial mutable updates for `PATCH /admin/v1/deployments/{depID}`.
// MaxBudgetMicros uses exact integer micro-dollars ($1.00 = 1,000,000 µ$).
type DeploymentPatchRequest struct {
	DeploymentName      *string   `json:"deployment_name,omitempty"`
	Region              *string   `json:"region,omitempty"`
	Weight              *int      `json:"weight,omitempty"`
	RPMCapacity         *int      `json:"rpm_capacity,omitempty"`
	TPMCapacity         *int      `json:"tpm_capacity,omitempty"`
	ITPMCapacity        *int      `json:"itpm_capacity,omitempty"`
	OTPMCapacity        *int      `json:"otpm_capacity,omitempty"`
	MaxParallelRequests *int      `json:"max_parallel_requests,omitempty"`
	TimeoutMs           *int      `json:"timeout_ms,omitempty"`
	Priority            *int      `json:"priority,omitempty"`
	Tags                *[]string `json:"tags,omitempty"`
	MaxBudgetMicros     *int64    `json:"max_budget_micros,omitempty"`
	BudgetResetPeriod   *string   `json:"budget_reset_period,omitempty"`
	Status              *string   `json:"status,omitempty"`
}

// OrganizationCreateRequest configures a new organization created via `POST /admin/v1/organizations`.
// All *BudgetMicros fields use exact integer micro-dollars ($1.00 = 1,000,000 µ$).
type OrganizationCreateRequest struct {
	Name                        string            `json:"name"`
	Slug                        string            `json:"slug"`
	MaxBudgetMicros             int64             `json:"max_budget_micros,omitempty"`
	SoftBudgetMicros            int64             `json:"soft_budget_micros,omitempty"`
	ThrottleOnBudgetExceeded    bool              `json:"throttle_on_budget_exceeded,omitempty"`
	BudgetResetPeriod           string            `json:"budget_reset_period,omitempty"`
	RPMLimit                    int               `json:"rpm_limit,omitempty"`
	TPMLimit                    int               `json:"tpm_limit,omitempty"`
	MaxConcurrentRequests       int               `json:"max_concurrent_requests,omitempty"`
	BatchEnqueuedTokenLimit     int64             `json:"batch_enqueued_token_limit,omitempty"`
	MaxIterations               int               `json:"max_iterations,omitempty"`
	MaxBudgetPerSessionMicros   int64             `json:"max_budget_per_session_micros,omitempty"`
	EnforceGuaranteedThroughput bool              `json:"enforce_guaranteed_throughput,omitempty"`
	DeveloperSelfServeKeys      bool              `json:"developer_self_serve_keys,omitempty"`
	KeyExpiryAlertDays          []int             `json:"key_expiry_alert_days,omitempty"`
	LifecycleWebhookURL         string            `json:"lifecycle_webhook_url,omitempty"`
	Metadata                    map[string]string `json:"metadata,omitempty"`
}

// OrganizationConfig represents a gateway organization returned by `/admin/v1/organizations`.
// All *BudgetMicros and SpentMicros fields use exact integer micro-dollars ($1.00 = 1,000,000 µ$).
type OrganizationConfig struct {
	ID                          string            `json:"id"`
	Name                        string            `json:"name"`
	Slug                        string            `json:"slug"`
	MaxBudgetMicros             int64             `json:"max_budget_micros"`
	SoftBudgetMicros            int64             `json:"soft_budget_micros"`
	ThrottleOnBudgetExceeded    bool              `json:"throttle_on_budget_exceeded"`
	SpentMicros                 int64             `json:"spent_micros"`
	BudgetResetPeriod           string            `json:"budget_reset_period"`
	BudgetResetAt               *time.Time        `json:"budget_reset_at,omitempty"`
	RPMLimit                    int               `json:"rpm_limit"`
	TPMLimit                    int               `json:"tpm_limit"`
	MaxConcurrentRequests       int               `json:"max_concurrent_requests"`
	BatchEnqueuedTokenLimit     int64             `json:"batch_enqueued_token_limit,omitempty"`
	MaxIterations               int               `json:"max_iterations,omitempty"`
	MaxBudgetPerSessionMicros   int64             `json:"max_budget_per_session_micros,omitempty"`
	EnforceGuaranteedThroughput bool              `json:"enforce_guaranteed_throughput,omitempty"`
	DeveloperSelfServeKeys      bool              `json:"developer_self_serve_keys,omitempty"`
	KeyExpiryAlertDays          []int             `json:"key_expiry_alert_days,omitempty"`
	LifecycleWebhookURL         string            `json:"lifecycle_webhook_url,omitempty"`
	IsActive                    bool              `json:"is_active"`
	Metadata                    map[string]string `json:"metadata,omitempty"`
	CreatedAt                   time.Time         `json:"created_at"`
	UpdatedAt                   time.Time         `json:"updated_at"`
}

// OrganizationUpdateRequest specifies partial updates for `PUT /admin/v1/organizations/{orgID}`.
// All *Budget*Micros fields use exact integer micro-dollars ($1.00 = 1,000,000 µ$).
type OrganizationUpdateRequest struct {
	Name                        *string             `json:"name,omitempty"`
	MaxBudgetMicros             *int64              `json:"max_budget_micros,omitempty"`
	TempBudgetIncreaseMicros    *int64              `json:"temp_budget_increase_micros,omitempty"`
	TempBudgetExpiresAt         *time.Time          `json:"temp_budget_expires_at,omitempty"`
	SelfServeBudgetPolicy       *string             `json:"self_serve_budget_policy,omitempty"`
	SoftBudgetMicros            *int64              `json:"soft_budget_micros,omitempty"`
	ThrottleOnBudgetExceeded    *bool               `json:"throttle_on_budget_exceeded,omitempty"`
	BudgetFallbacks             map[string][]string `json:"budget_fallbacks,omitempty"`
	BudgetResetPeriod           *string             `json:"budget_reset_period,omitempty"`
	RPMLimit                    *int                `json:"rpm_limit,omitempty"`
	TPMLimit                    *int                `json:"tpm_limit,omitempty"`
	MaxConcurrentRequests       *int                `json:"max_concurrent_requests,omitempty"`
	BatchEnqueuedTokenLimit     *int64              `json:"batch_enqueued_token_limit,omitempty"`
	MaxIterations               *int                `json:"max_iterations,omitempty"`
	MaxBudgetPerSessionMicros   *int64              `json:"max_budget_per_session_micros,omitempty"`
	EnforceGuaranteedThroughput *bool               `json:"enforce_guaranteed_throughput,omitempty"`
	DeveloperSelfServeKeys      *bool               `json:"developer_self_serve_keys,omitempty"`
	KeyExpiryAlertDays          []int               `json:"key_expiry_alert_days,omitempty"`
	LifecycleWebhookURL         *string             `json:"lifecycle_webhook_url,omitempty"`
	IsActive                    *bool               `json:"is_active,omitempty"`
	Metadata                    map[string]string   `json:"metadata,omitempty"`
}

// TeamCreateRequest configures a new organization team created via `POST /admin/v1/teams`.
// Budget fields use exact integer micro-dollars ($1.00 = 1,000,000 µ$).
// Allowlist slices use tri-state semantics: nil inherits parent scope, []string{} denies all.
type TeamCreateRequest struct {
	OrgID                    string   `json:"org_id,omitempty"`
	Name                     string   `json:"name"`
	MaxBudgetMicros          int64    `json:"max_budget_micros,omitempty"`
	SoftBudgetMicros         int64    `json:"soft_budget_micros,omitempty"`
	ThrottleOnBudgetExceeded bool     `json:"throttle_on_budget_exceeded,omitempty"`
	BudgetResetPeriod        string   `json:"budget_reset_period,omitempty"`
	RPMLimit                 int      `json:"rpm_limit,omitempty"`
	TPMLimit                 int      `json:"tpm_limit,omitempty"`
	MaxConcurrentRequests    int      `json:"max_concurrent_requests,omitempty"`
	AllowedModels            []string `json:"allowed_models"`
	AllowedMCPServers        []string `json:"allowed_mcp_servers"`
	AllowedA2AAgents         []string `json:"allowed_a2a_agents"`
	AllowedClientApps        []string `json:"allowed_client_apps"`
	MinPriorityRank          int      `json:"min_priority_rank,omitempty"`
	AllowedRoutingTags       []string `json:"allowed_routing_tags,omitempty"`
}

// UserCreateRequest configures a new gateway user created via `POST /admin/v1/users`.
// Budget fields use exact integer micro-dollars ($1.00 = 1,000,000 µ$).
type UserCreateRequest struct {
	OrgID                 string `json:"org_id,omitempty"`
	TeamID                string `json:"team_id,omitempty"`
	Email                 string `json:"email"`
	Name                  string `json:"name"`
	Role                  string `json:"role,omitempty"`
	OIDCSubject           string `json:"oidc_subject,omitempty"`
	MaxBudgetMicros       int64  `json:"max_budget_micros,omitempty"`
	SoftBudgetMicros      int64  `json:"soft_budget_micros,omitempty"`
	BudgetResetPeriod     string `json:"budget_reset_period,omitempty"`
	RPMLimit              int    `json:"rpm_limit,omitempty"`
	TPMLimit              int    `json:"tpm_limit,omitempty"`
	MaxConcurrentRequests int    `json:"max_concurrent_requests,omitempty"`
}

// QuotaPolicyRequest configures a durable quota policy upserted via `PUT /admin/v1/quotas`.
// All *Budget*Micros fields use exact integer micro-dollars ($1.00 = 1,000,000 µ$).
type QuotaPolicyRequest struct {
	ID                        string     `json:"id,omitempty"`
	OrgID                     string     `json:"org_id,omitempty"`
	ScopeType                 string     `json:"scope_type"`
	ScopeID                   string     `json:"scope_id"`
	ModelPattern              string     `json:"model_pattern,omitempty"`
	RPMLimit                  int        `json:"rpm_limit,omitempty"`
	RPDLimit                  int64      `json:"rpd_limit,omitempty"`
	TPMLimit                  int        `json:"tpm_limit,omitempty"`
	ITPMLimit                 int        `json:"itpm_limit,omitempty"`
	OTPMLimit                 int        `json:"otpm_limit,omitempty"`
	TPDLimit                  int64      `json:"tpd_limit,omitempty"`
	MaxConcurrent             int        `json:"max_concurrent,omitempty"`
	MaxBudgetMicros           int64      `json:"max_budget_micros,omitempty"`
	MaxBudgetPerSessionMicros int64      `json:"max_budget_per_session_micros,omitempty"`
	BudgetResetPeriod         string     `json:"budget_reset_period,omitempty"`
	BudgetResetAt             *time.Time `json:"budget_reset_at,omitempty"`
	MaxIterations             int        `json:"max_iterations,omitempty"`
	WindowTTLSec              int        `json:"window_ttl_sec,omitempty"`
	IsActive                  *bool      `json:"is_active,omitempty"`
}

// QuotaPolicyConfig represents a persisted quota policy returned by `/admin/v1/quotas`.
// Budget and spend fields use exact integer micro-dollars ($1.00 = 1,000,000 µ$).
type QuotaPolicyConfig struct {
	ID                string     `json:"id"`
	OrgID             string     `json:"org_id"`
	ScopeType         string     `json:"scope_type"`
	ScopeID           string     `json:"scope_id"`
	ModelPattern      string     `json:"model_pattern"`
	RPMLimit          int        `json:"rpm_limit"`
	RPDLimit          int64      `json:"rpd_limit,omitempty"`
	TPMLimit          int        `json:"tpm_limit"`
	ITPMLimit         int        `json:"itpm_limit"`
	OTPMLimit         int        `json:"otpm_limit"`
	TPDLimit          int64      `json:"tpd_limit"`
	MaxConcurrent     int        `json:"max_concurrent"`
	MaxBudgetMicros   int64      `json:"max_budget_micros"`
	SpentMicros       int64      `json:"spent_micros"`
	BudgetResetPeriod string     `json:"budget_reset_period"`
	BudgetResetAt     *time.Time `json:"budget_reset_at,omitempty"`
	MaxIterations     int        `json:"max_iterations"`
	WindowTTLSec      int        `json:"window_ttl_sec"`
	IsActive          bool       `json:"is_active"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// QuotaPolicyFilter specifies optional query filters for `GET /admin/v1/quotas`.
type QuotaPolicyFilter struct {
	OrgID        string
	ScopeType    string
	ScopeID      string
	ModelPattern string
	ActiveOnly   bool
}

// OrgGuardrailPolicyRequest configures built-in Layer 0 security guardrails via `POST /admin/v1/organizations/{orgID}/guardrails`.
type OrgGuardrailPolicyRequest struct {
	Mode                     string   `json:"mode,omitempty"`
	ScanAllRoles             *bool    `json:"scan_all_roles,omitempty"`
	EnablePromptInjection    bool     `json:"enable_prompt_injection"`
	PromptInjectionAction    string   `json:"prompt_injection_action,omitempty"`
	EnablePIIDetection       bool     `json:"enable_pii_detection"`
	PIIAction                string   `json:"pii_action,omitempty"`
	EnableSecretDetection    bool     `json:"enable_secret_detection"`
	SecretAction             string   `json:"secret_action,omitempty"`
	BlockedKeywords          []string `json:"blocked_keywords,omitempty"`
	BlockedPatterns          []string `json:"blocked_patterns,omitempty"`
	RedactOutputPII          bool     `json:"redact_output_pii"`
	EnableToxicityFilter     bool     `json:"enable_toxicity_filter,omitempty"`
	ToxicityAction           string   `json:"toxicity_action,omitempty"`
	ToxicityThreshold        string   `json:"toxicity_threshold,omitempty"`
	EnabledContentCategories []string `json:"enabled_content_categories,omitempty"`
	ContentExceptions        []string `json:"content_exceptions,omitempty"`
}

// OrgGuardrailPolicyConfig represents an organization's Layer 0 guardrail policy returned by `/admin/v1/organizations/{orgID}/guardrails`.
type OrgGuardrailPolicyConfig struct {
	OrgID                    string    `json:"org_id"`
	Mode                     string    `json:"mode,omitempty"`
	ScanAllRoles             bool      `json:"scan_all_roles"`
	EnablePromptInjection    bool      `json:"enable_prompt_injection"`
	PromptInjectionAction    string    `json:"prompt_injection_action"`
	EnablePIIDetection       bool      `json:"enable_pii_detection"`
	PIIAction                string    `json:"pii_action"`
	EnableSecretDetection    bool      `json:"enable_secret_detection"`
	SecretAction             string    `json:"secret_action"`
	BlockedKeywords          []string  `json:"blocked_keywords,omitempty"`
	BlockedPatterns          []string  `json:"blocked_patterns,omitempty"`
	RedactOutputPII          bool      `json:"redact_output_pii"`
	EnableToxicityFilter     bool      `json:"enable_toxicity_filter,omitempty"`
	ToxicityAction           string    `json:"toxicity_action,omitempty"`
	ToxicityThreshold        string    `json:"toxicity_threshold,omitempty"`
	EnabledContentCategories []string  `json:"enabled_content_categories,omitempty"`
	ContentExceptions        []string  `json:"content_exceptions,omitempty"`
	UpdatedAt                time.Time `json:"updated_at"`
}

// EndUserUpsertRequest configures an end user budget and rate-limit record via `PUT /admin/v1/end-users`.
// MaxBudgetMicros uses exact integer micro-dollars ($1.00 = 1,000,000 µ$).
// AllowedModels uses tri-state semantics: nil inherits parent scope, []string{} denies all.
type EndUserUpsertRequest struct {
	ID                string            `json:"id,omitempty"`
	OrgID             string            `json:"org_id,omitempty"`
	EndUserID         string            `json:"end_user_id"`
	Alias             string            `json:"alias,omitempty"`
	MaxBudgetMicros   int64             `json:"max_budget_micros,omitempty"`
	BudgetResetPeriod string            `json:"budget_reset_period,omitempty"`
	BudgetResetAt     *time.Time        `json:"budget_reset_at,omitempty"`
	RPMLimit          int               `json:"rpm_limit,omitempty"`
	TPMLimit          int               `json:"tpm_limit,omitempty"`
	ITPMLimit         int               `json:"itpm_limit,omitempty"`
	OTPMLimit         int               `json:"otpm_limit,omitempty"`
	TPDLimit          int64             `json:"tpd_limit,omitempty"`
	MaxConcurrent     int               `json:"max_concurrent,omitempty"`
	AllowedModels     []string          `json:"allowed_models"`
	IsActive          *bool             `json:"is_active,omitempty"`
	IsBlocked         *bool             `json:"is_blocked,omitempty"`
	Metadata          map[string]string `json:"metadata,omitempty"`
}

// EndUserConfig represents an end user record returned by `/admin/v1/end-users`.
// Budget and spend fields use exact integer micro-dollars ($1.00 = 1,000,000 µ$).
type EndUserConfig struct {
	ID                string            `json:"id"`
	OrgID             string            `json:"org_id"`
	EndUserID         string            `json:"end_user_id"`
	Alias             string            `json:"alias,omitempty"`
	MaxBudgetMicros   int64             `json:"max_budget_micros"`
	SpentMicros       int64             `json:"spent_micros"`
	BudgetResetPeriod string            `json:"budget_reset_period"`
	BudgetResetAt     *time.Time        `json:"budget_reset_at,omitempty"`
	RPMLimit          int               `json:"rpm_limit"`
	TPMLimit          int               `json:"tpm_limit"`
	ITPMLimit         int               `json:"itpm_limit"`
	OTPMLimit         int               `json:"otpm_limit"`
	TPDLimit          int64             `json:"tpd_limit"`
	MaxConcurrent     int               `json:"max_concurrent"`
	AllowedModels     []string          `json:"allowed_models,omitempty"`
	IsActive          bool              `json:"is_active"`
	Metadata          map[string]string `json:"metadata,omitempty"`
	CreatedAt         time.Time         `json:"created_at"`
	UpdatedAt         time.Time         `json:"updated_at"`
}

// EndUserFilter specifies optional query filters for `GET /admin/v1/end-users`.
type EndUserFilter struct {
	OrgID      string
	EndUserID  string
	ActiveOnly bool
}
