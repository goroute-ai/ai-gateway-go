package gateway

import (
	"context"
	"maps"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// AuthzAction identifies the logical authorization operation evaluated by a CustomAuthorizer.
type AuthzAction string

// Supported post-authentication authorization actions evaluated by a CustomAuthorizer.
const (
	AuthzActionInference   AuthzAction = "inference:invoke"
	AuthzActionMCPToolCall AuthzAction = "mcp:tool:call"
	AuthzActionA2AInvoke   AuthzAction = "a2a:agent:invoke"
	AuthzActionAdminRead   AuthzAction = "admin:read"
	AuthzActionAdminWrite  AuthzAction = "admin:write"
)

// OperatorIdentity represents an authenticated control-plane operator passed to CustomAuthorizer.
type OperatorIdentity struct {
	ActorID               string `json:"actor_id"`
	ImpersonatedByActorID string `json:"impersonated_by_actor_id,omitempty"`
	Role                  string `json:"role"`
	OrgID                 string `json:"org_id,omitempty"`
	TeamID                string `json:"team_id,omitempty"`
	AuthMethod            string `json:"auth_method"`
	CanImpersonate        bool   `json:"can_impersonate,omitempty"`
	SessionID             string `json:"session_id,omitempty"`
}

// AuthzRequest carries the authenticated identity and target resource context passed to CustomAuthorizer.
type AuthzRequest struct {
	Identity     *Identity         `json:"identity,omitempty"`
	Operator     *OperatorIdentity `json:"operator,omitempty"`
	Action       AuthzAction       `json:"action"`
	ResourceType string            `json:"resource_type"`
	ResourceID   string            `json:"resource_id,omitempty"`
	Model        string            `json:"model,omitempty"`
	MCPServer    string            `json:"mcp_server,omitempty"`
	MCPTool      string            `json:"mcp_tool,omitempty"`
	A2AAgent     string            `json:"a2a_agent,omitempty"`
	HTTPMethod   string            `json:"http_method,omitempty"`
	HTTPPath     string            `json:"http_path,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
}

// AuthzDecision represents the policy outcome returned by CustomAuthorizer.
type AuthzDecision struct {
	Allow     bool   `json:"allow"`
	Reason    string `json:"reason,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
}

// CustomAuthorizer evaluates post-authentication authorization policies for inference, MCP, A2A, and Admin routes.
type CustomAuthorizer interface {
	Authorize(ctx context.Context, req *AuthzRequest) (*AuthzDecision, error)
}

// CustomAuthorizerFunc adapts a Go function into a CustomAuthorizer.
type CustomAuthorizerFunc func(ctx context.Context, req *AuthzRequest) (*AuthzDecision, error)

// Authorize invokes f(ctx, req).
func (f CustomAuthorizerFunc) Authorize(ctx context.Context, req *AuthzRequest) (*AuthzDecision, error) {
	return f(ctx, req)
}

// WithCustomAuthorizer installs a post-authentication authorization policy hook on an embedded gateway.
// It executes after standard RBAC checks and fails closed on denial or error.
func WithCustomAuthorizer(authorizer CustomAuthorizer) Option {
	return func(c *clientConfig) {
		c.customAuthorizer = authorizer
	}
}

func fromDomainOperator(op *domain.OperatorContext) *OperatorIdentity {
	if op == nil {
		return nil
	}
	return &OperatorIdentity{
		ActorID:               op.ActorID,
		ImpersonatedByActorID: op.ImpersonatedByActorID,
		Role:                  string(op.Role),
		OrgID:                 op.OrgID,
		TeamID:                op.TeamID,
		AuthMethod:            op.AuthMethod,
		CanImpersonate:        op.CanImpersonate,
		SessionID:             op.SessionID,
	}
}

func wrapCustomAuthorizer(authorizer CustomAuthorizer) auth.Authorizer {
	if authorizer == nil {
		return nil
	}
	return auth.AuthorizerFunc(func(ctx context.Context, req *auth.AuthzRequest) (*auth.AuthzDecision, error) {
		if req == nil {
			return &auth.AuthzDecision{Allow: false, Reason: "missing authorization request"}, nil
		}
		sdkReq := &AuthzRequest{
			Identity:     fromDomainIdentity(req.Identity),
			Operator:     fromDomainOperator(req.Operator),
			Action:       AuthzAction(req.Action),
			ResourceType: req.ResourceType,
			ResourceID:   req.ResourceID,
			Model:        req.Model,
			MCPServer:    req.MCPServer,
			MCPTool:      req.MCPTool,
			A2AAgent:     req.A2AAgent,
			HTTPMethod:   req.HTTPMethod,
			HTTPPath:     req.HTTPPath,
			Metadata:     maps.Clone(req.Metadata),
		}
		dec, err := authorizer.Authorize(ctx, sdkReq)
		if err != nil {
			return nil, err
		}
		if dec == nil {
			return nil, nil
		}
		return &auth.AuthzDecision{
			Allow:     dec.Allow,
			Reason:    dec.Reason,
			ErrorCode: dec.ErrorCode,
		}, nil
	})
}
