package gateway

import "github.com/goroute-ai/ai-gateway-go/pkg/gateway/client"

// Public SDK request, response, and control-plane DTOs re-exported from pkg/gateway/client
// via Go type aliases for 100% backwards compatibility.
type (
	// Message represents a single chat turn in a ChatRequest or ChatResponse.
	Message = client.Message
	// ToolCall represents a tool invocation requested by the model.
	ToolCall = client.ToolCall
	// FunctionCall contains the function name and JSON arguments string.
	FunctionCall = client.FunctionCall
	// ToolFunction describes a callable function tool definition in a ChatRequest.
	ToolFunction = client.ToolFunction
	// Tool represents a callable tool exposed to the model in a ChatRequest.
	Tool = client.Tool
	// ResponseFormat constrains the structured output format returned by the model.
	ResponseFormat = client.ResponseFormat
	// ChatChoice represents a single completion candidate returned in a ChatResponse.
	ChatChoice = client.ChatChoice
	// ChatResponse represents an OpenAI-compatible chat completion response.
	ChatResponse = client.ChatResponse
	// ChatResult wraps a chat completion response with unpacked gateway telemetry headers (CostMicros in µ$).
	ChatResult = client.ChatResult
	// MCPRPCError represents an error object inside an MCP JSON-RPC 2.0 response.
	MCPRPCError = client.MCPRPCError
	// MCPResponse represents a JSON-RPC 2.0 response returned by an MCP server or hub.
	MCPResponse = client.MCPResponse
	// CompletionRequest specifies parameters for legacy `/v1/completions`.
	CompletionRequest = client.CompletionRequest
	// CompletionChoice represents a single choice in a CompletionResponse.
	CompletionChoice = client.CompletionChoice
	// CompletionResponse represents a legacy `/v1/completions` response.
	CompletionResponse = client.CompletionResponse
	// RoutingHints specifies per-request routing constraints serialized as `goroute_extensions`.
	RoutingHints = client.RoutingHints
	// ChatRequest specifies input parameters for a multi-turn or customized chat completion.
	ChatRequest = client.ChatRequest
	// VirtualKeyRequest specifies parameters for issuing a new Gateway Virtual API Key (budgets in µ$; allowlists use tri-state nil=inherit vs []=deny-all).
	VirtualKeyRequest = client.VirtualKeyRequest
	// VirtualKeyInfo represents a newly issued virtual key including its one-time raw secret.
	VirtualKeyInfo = client.VirtualKeyInfo
	// MCPServerConfig describes an upstream MCP server registration.
	MCPServerConfig = client.MCPServerConfig
	// A2AAgentConfig describes an upstream A2A agent registration.
	A2AAgentConfig = client.A2AAgentConfig
	// FileObject describes a stored file returned by `/v1/files`.
	FileObject = client.FileObject
	// FileUploadRequest configures a multipart file upload to `/v1/files`.
	FileUploadRequest = client.FileUploadRequest
	// BatchCreateRequest specifies parameters for creating a batch job via `/v1/batches`.
	BatchCreateRequest = client.BatchCreateRequest
	// BatchCounts summarizes request counts for a batch job.
	BatchCounts = client.BatchCounts
	// BatchObject describes a batch job returned by `/v1/batches`.
	BatchObject = client.BatchObject
	// TokenizeRequest specifies input for `/v1/tokenize`.
	TokenizeRequest = client.TokenizeRequest
	// TokenizeResponse describes the token count response from `/v1/tokenize`.
	TokenizeResponse = client.TokenizeResponse
	// CountTokensMessage represents a message entry in CountTokensRequest.
	CountTokensMessage = client.CountTokensMessage
	// CountTokensRequest specifies input for `/v1/messages/count_tokens`.
	CountTokensRequest = client.CountTokensRequest
	// CountTokensResponse describes the token count response from `/v1/messages/count_tokens`.
	CountTokensResponse = client.CountTokensResponse
	// ImageEditRequest configures a multipart image edit request.
	ImageEditRequest = client.ImageEditRequest
	// ImageVariationRequest configures a multipart image variation request.
	ImageVariationRequest = client.ImageVariationRequest
	// ImageData represents one generated or edited image entry.
	ImageData = client.ImageData
	// ImageResponse represents a response from `/v1/images/*`.
	ImageResponse = client.ImageResponse
	// TeamConfig describes a team returned by `/admin/v1/teams`.
	TeamConfig = client.TeamConfig
	// TeamUpdateRequest specifies mutable fields for updating a team (budgets in µ$; allowlists use tri-state pointer semantics).
	TeamUpdateRequest = client.TeamUpdateRequest
	// UserConfig describes a user returned by `/admin/v1/users`.
	UserConfig = client.UserConfig
	// UserUpdateRequest specifies mutable fields for updating a user.
	UserUpdateRequest = client.UserUpdateRequest
	// VirtualKeyConfig describes a virtual key returned by `/admin/v1/keys`.
	VirtualKeyConfig = client.VirtualKeyConfig
	// VirtualKeyUpdateRequest specifies mutable fields for updating a virtual key (budgets in µ$; allowlists use tri-state pointer semantics).
	VirtualKeyUpdateRequest = client.VirtualKeyUpdateRequest
	// VirtualKeyRotateResponse describes the response from rotating a virtual key.
	VirtualKeyRotateResponse = client.VirtualKeyRotateResponse
	// RealtimeSessionConfig configures a `/v1/realtime` WebSocket session.
	RealtimeSessionConfig = client.RealtimeSessionConfig
	// RealtimeEvent represents a JSON event frame on a `/v1/realtime` WebSocket session.
	RealtimeEvent = client.RealtimeEvent
	// RealtimeSession wraps a live `/v1/realtime` WebSocket connection.
	RealtimeSession = client.RealtimeSession
	// UsageInfo reports token accounting for an inference response.
	UsageInfo = client.UsageInfo
	// EmbeddingRequest specifies input for `/v1/embeddings`.
	EmbeddingRequest = client.EmbeddingRequest
	// EmbeddingData represents one embedding vector in EmbeddingResponse.
	EmbeddingData = client.EmbeddingData
	// EmbeddingResponse represents a response from `/v1/embeddings`.
	EmbeddingResponse = client.EmbeddingResponse
	// ModerationRequest specifies input for `/v1/moderations`.
	ModerationRequest = client.ModerationRequest
	// ModerationResult describes one moderation classification item.
	ModerationResult = client.ModerationResult
	// ModerationResponse represents a response from `/v1/moderations`.
	ModerationResponse = client.ModerationResponse
	// ResponseRequest specifies input for `/v1/responses`.
	ResponseRequest = client.ResponseRequest
	// ResponseContentPart represents a content block inside a Responses API output item.
	ResponseContentPart = client.ResponseContentPart
	// ResponseOutputItem represents an output item in ResponseOutput.
	ResponseOutputItem = client.ResponseOutputItem
	// ResponseOutput represents a response from `/v1/responses`.
	ResponseOutput = client.ResponseOutput
	// ImageGenerationRequest specifies input for `/v1/images/generations`.
	ImageGenerationRequest = client.ImageGenerationRequest
	// SpeechRequest specifies input for `/v1/audio/speech`.
	SpeechRequest = client.SpeechRequest
	// AudioTranscriptionRequest configures a multipart audio transcription or translation request.
	AudioTranscriptionRequest = client.AudioTranscriptionRequest
	// AudioTranscriptionResult describes the decoded response from `/v1/audio/transcriptions` or `/translations`.
	AudioTranscriptionResult = client.AudioTranscriptionResult
	// SpendSummaryResponse describes the response from `/admin/v1/spend/summary` (spend totals in exact integer µ$).
	SpendSummaryResponse = client.SpendSummaryResponse
	// ModelGroupConfig describes a gateway model group.
	ModelGroupConfig = client.ModelGroupConfig
	// ModelGroupUpdateRequest specifies mutable fields for updating a model group.
	ModelGroupUpdateRequest = client.ModelGroupUpdateRequest
	// DeploymentConfig describes a provider model deployment.
	DeploymentConfig = client.DeploymentConfig
	// DeploymentPatchRequest specifies mutable fields for patching a deployment.
	DeploymentPatchRequest = client.DeploymentPatchRequest
	// OrganizationCreateRequest specifies parameters for creating an organization.
	OrganizationCreateRequest = client.OrganizationCreateRequest
	// OrganizationConfig describes an organization returned by `/admin/v1/organizations`.
	OrganizationConfig = client.OrganizationConfig
	// OrganizationUpdateRequest specifies mutable fields for updating an organization.
	OrganizationUpdateRequest = client.OrganizationUpdateRequest
	// TeamCreateRequest specifies parameters for creating a team (budgets in µ$; allowlists use tri-state nil=inherit vs []=deny-all).
	TeamCreateRequest = client.TeamCreateRequest
	// UserCreateRequest specifies parameters for creating a user.
	UserCreateRequest = client.UserCreateRequest
	// QuotaPolicyRequest specifies parameters for upserting a quota policy.
	QuotaPolicyRequest = client.QuotaPolicyRequest
	// QuotaPolicyConfig describes a quota policy returned by `/admin/v1/quotas`.
	QuotaPolicyConfig = client.QuotaPolicyConfig
	// QuotaPolicyFilter filters listed quota policies.
	QuotaPolicyFilter = client.QuotaPolicyFilter
	// OrgGuardrailPolicyRequest specifies parameters for updating an org guardrail policy.
	OrgGuardrailPolicyRequest = client.OrgGuardrailPolicyRequest
	// OrgGuardrailPolicyConfig describes an org guardrail policy.
	OrgGuardrailPolicyConfig = client.OrgGuardrailPolicyConfig
	// EndUserUpsertRequest specifies parameters for upserting an end user (budgets in µ$; AllowedModels uses tri-state nil=inherit vs []=deny-all).
	EndUserUpsertRequest = client.EndUserUpsertRequest
	// EndUserConfig describes an end user returned by `/admin/v1/end-users`.
	EndUserConfig = client.EndUserConfig
	// EndUserFilter filters listed end users.
	EndUserFilter = client.EndUserFilter
	// RequestOption customizes a Chat, ChatWithMessages, or StreamChat request.
	RequestOption = client.RequestOption
)
