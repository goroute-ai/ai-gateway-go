package domain

import "fmt"

// ErrorType follows the standard OpenAI error taxonomy for drop-in SDK compatibility.
type ErrorType string

// Standard OpenAI-compatible gateway error types.
const (
	ErrorTypeInvalidRequest ErrorType = "invalid_request_error"
	ErrorTypeAuthentication ErrorType = "authentication_error"
	ErrorTypePermission     ErrorType = "permission_error"
	ErrorTypeNotFound       ErrorType = "not_found_error"
	ErrorTypeRateLimit      ErrorType = "rate_limit_error"
	ErrorTypeBudgetExceeded ErrorType = "budget_exceeded_error"
	ErrorTypeUpstream       ErrorType = "upstream_provider_error"
	ErrorTypeServer         ErrorType = "server_error"
)

// RateLimitHeaderMetadata carries rate-limit telemetry emitted on inference and 429 error responses.
type RateLimitHeaderMetadata struct {
	LimitRequests        int    `json:"-"`
	RemainingRequests    int    `json:"-"`
	ResetRequestsSeconds int    `json:"-"`
	LimitTokens          int    `json:"-"`
	RemainingTokens      int    `json:"-"`
	ResetTokensSeconds   int    `json:"-"`
	Scope                string `json:"-"`
	LimitType            string `json:"-"`
	ResetAt              string `json:"-"`
}

// GatewayError is the unified error type propagated across all gateway layers.
type GatewayError struct {
	StatusCode            int                      `json:"-"`
	Type                  ErrorType                `json:"type"`
	Code                  string                   `json:"code"`
	Message               string                   `json:"message"`
	Param                 string                   `json:"param,omitempty"`
	Provider              ProviderType             `json:"provider,omitempty"`
	RetryAfterSec         int                      `json:"-"`
	RateLimitMeta         *RateLimitHeaderMetadata `json:"-"`
	Retryable             bool                     `json:"-"`
	AuthFailure           bool                     `json:"-"`
	DefinitelyNotAccepted bool                     `json:"-"`
}

// Error formats the gateway error with optional upstream provider, status code, and error code.
func (e *GatewayError) Error() string {
	if e.Provider != "" {
		return fmt.Sprintf("[%s:%d:%s] %s", e.Provider, e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("[%d:%s] %s", e.StatusCode, e.Code, e.Message)
}

// OpenAIErrorEnvelope wraps GatewayError in the exact `{ "error": { ... } }` format expected by OpenAI SDKs.
type OpenAIErrorEnvelope struct {
	Error *GatewayError `json:"error"`
}

// AnthropicErrorBody is the inner error payload expected by Anthropic SDKs.
type AnthropicErrorBody struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

// AnthropicErrorEnvelope wraps errors in the `{"type":"error","error":{"type":...,"message":...}}` format expected by Anthropic SDKs.
type AnthropicErrorEnvelope struct {
	Type  string              `json:"type"`
	Error *AnthropicErrorBody `json:"error"`
}

// ClassifyUpstreamStatus determines whether an upstream HTTP status code is retryable within the same group or requires fallback.
func ClassifyUpstreamStatus(provider ProviderType, statusCode int, body string, retryAfterSec int) *GatewayError {
	gwErr := &GatewayError{
		StatusCode:    statusCode,
		Provider:      provider,
		Message:       body,
		RetryAfterSec: retryAfterSec,
	}

	switch statusCode {
	case 400, 422:
		gwErr.Type = ErrorTypeInvalidRequest
		gwErr.Code = "upstream_bad_request"
		gwErr.Retryable = false
		gwErr.DefinitelyNotAccepted = true
	case 401, 403:
		gwErr.Type = ErrorTypeAuthentication
		gwErr.Code = "upstream_auth_error"
		gwErr.StatusCode = 502 // Do not leak 401 to client as if their virtual key failed
		gwErr.Retryable = false
		gwErr.AuthFailure = true
		gwErr.DefinitelyNotAccepted = true
	case 404:
		gwErr.Type = ErrorTypeNotFound
		gwErr.Code = "upstream_model_not_found"
		gwErr.Retryable = false
		gwErr.DefinitelyNotAccepted = true
	case 408, 429:
		gwErr.Type = ErrorTypeRateLimit
		gwErr.Code = "upstream_rate_limit"
		gwErr.Retryable = true
	case 500, 502, 503, 504, 529: // 529 = Anthropic Overloaded
		gwErr.Type = ErrorTypeUpstream
		gwErr.Code = "upstream_unavailable"
		gwErr.Retryable = true
		if statusCode == 529 {
			gwErr.StatusCode = 503
		}
	default:
		gwErr.Type = ErrorTypeUpstream
		gwErr.Code = "upstream_error"
		gwErr.Retryable = statusCode >= 500
	}
	return gwErr
}
