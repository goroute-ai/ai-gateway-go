package mcp

import (
	"context"
	"fmt"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// SpendRecorder allows Hub to emit FinOps spend events for tool invocations.
type SpendRecorder interface {
	Record(ctx context.Context, ev domain.SpendEvent) error
}

// ToolContent represents a single ContentBlock item returned by an MCP tool across all releases.
type ToolContent struct {
	Type        string         `json:"type"` // "text", "image", "audio", "resource", "resource_link"
	Text        string         `json:"text,omitempty"`
	Data        string         `json:"data,omitempty"`
	MimeType    string         `json:"mimeType,omitempty"`
	URI         string         `json:"uri,omitempty"`
	Name        string         `json:"name,omitempty"`
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description,omitempty"`
	Resource    map[string]any `json:"resource,omitempty"`
	Annotations map[string]any `json:"annotations,omitempty"`
	Meta        map[string]any `json:"_meta,omitempty"`
}

// ToolCallInput specifies a tool call request without transport headers.
type ToolCallInput struct {
	ServerSlug       string         `json:"server_slug,omitempty"` // required unless tool name is globally unique across authorized servers
	ToolName         string         `json:"tool_name"`
	Arguments        map[string]any `json:"arguments"`
	DisableMetaTools bool           `json:"-"` // set by toolset dispatch so real tools named search_tools/get_tool_schema are never hijacked
}

// CallMetadata contains normalized request metadata decoupled from HTTP transport.
type CallMetadata struct {
	ProtocolVersion string            `json:"protocol_version"`
	RequestID       string            `json:"request_id"`
	CallerMetadata  map[string]string `json:"caller_metadata,omitempty"` // normalized transport metadata
}

// CallToolResponse represents the unified application-level result of a tool execution.
type CallToolResponse struct {
	Content                 []ToolContent          `json:"content"`
	IsError                 bool                   `json:"is_error,omitempty"`
	StructuredContent       any                    `json:"structured_content,omitempty"`
	ResultType              string                 `json:"result_type,omitempty"`
	Meta                    map[string]any         `json:"_meta,omitempty"`
	GuardrailAction         domain.GuardrailAction `json:"-"`
	GuardrailOutputRedacted bool                   `json:"-"`
}

// AmbiguousToolError is returned when a tool call does not specify server_slug
// and multiple authorized active servers expose a tool with the same name.
type AmbiguousToolError struct {
	ToolName        string   `json:"tool_name"`
	MatchingServers []string `json:"matching_servers"`
}

func (e *AmbiguousToolError) Error() string {
	return fmt.Sprintf("ambiguous tool name %q: provided by multiple servers (%s); please specify server_slug", e.ToolName, strings.Join(e.MatchingServers, ", "))
}
