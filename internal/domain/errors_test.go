package domain_test

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestClassifyUpstreamStatus(t *testing.T) {
	t.Parallel()

	const (
		statusBadGateway         = 502
		statusServiceUnavailable = 503
	)

	t.Run("auth error maps to 502 without retry", func(t *testing.T) {
		got := domain.ClassifyUpstreamStatus(domain.ProviderOpenAI, 401, "bad key", 0)
		if got.StatusCode != statusBadGateway || got.Type != domain.ErrorTypeAuthentication || !got.AuthFailure || got.Retryable || !got.DefinitelyNotAccepted {
			t.Fatalf("unexpected classification: %+v", got)
		}
	})

	t.Run("529 overloaded maps to 503 retryable", func(t *testing.T) {
		got := domain.ClassifyUpstreamStatus(domain.ProviderAnthropic, 529, "overloaded", 5)
		if got.StatusCode != statusServiceUnavailable || got.Type != domain.ErrorTypeUpstream || !got.Retryable || got.RetryAfterSec != 5 {
			t.Fatalf("unexpected classification: %+v", got)
		}
	})

	t.Run("unwraps upstream JSON error payloads while preserving classification", func(t *testing.T) {
		cases := []struct {
			name        string
			provider    domain.ProviderType
			statusCode  int
			body        string
			wantMessage string
			wantStatus  int
			wantType    domain.ErrorType
			wantCode    string
			wantRetry   bool
			wantAuth    bool
			wantNotAcc  bool
		}{
			{
				name:        "anthropic error with request_id",
				provider:    domain.ProviderAnthropic,
				statusCode:  400,
				body:        `{"type":"error","error":{"type":"invalid_request_error","message":"messages: at least one message is required"},"request_id":"req_011CPxyz"}`,
				wantMessage: "messages: at least one message is required (upstream request_id=req_011CPxyz)",
				wantStatus:  400,
				wantType:    domain.ErrorTypeInvalidRequest,
				wantCode:    "upstream_bad_request",
				wantNotAcc:  true,
			},
			{
				name:        "anthropic error without request_id",
				provider:    domain.ProviderAnthropic,
				statusCode:  400,
				body:        `{"type":"error","error":{"type":"invalid_request_error","message":"max_tokens: Field required"}}`,
				wantMessage: "max_tokens: Field required",
				wantStatus:  400,
				wantType:    domain.ErrorTypeInvalidRequest,
				wantCode:    "upstream_bad_request",
				wantNotAcc:  true,
			},
			{
				name:        "openai error envelope",
				provider:    domain.ProviderOpenAI,
				statusCode:  429,
				body:        `{"error":{"message":"You exceeded your current quota","type":"insufficient_quota","param":null,"code":"insufficient_quota"}}`,
				wantMessage: "You exceeded your current quota",
				wantStatus:  429,
				wantType:    domain.ErrorTypeRateLimit,
				wantCode:    "upstream_rate_limit",
				wantRetry:   true,
			},
			{
				name:        "groq or openrouter error envelope",
				provider:    domain.ProviderOpenRouter,
				statusCode:  404,
				body:        `{"error":{"message":"No endpoints found for model","code":404}}`,
				wantMessage: "No endpoints found for model",
				wantStatus:  404,
				wantType:    domain.ErrorTypeNotFound,
				wantCode:    "upstream_model_not_found",
				wantNotAcc:  true,
			},
			{
				name:        "gemini object error envelope",
				provider:    domain.ProviderGemini,
				statusCode:  403,
				body:        `{"error":{"code":403,"message":"API key not valid. Please pass a valid API key.","status":"PERMISSION_DENIED"}}`,
				wantMessage: "API key not valid. Please pass a valid API key.",
				wantStatus:  statusBadGateway,
				wantType:    domain.ErrorTypeAuthentication,
				wantCode:    "upstream_auth_error",
				wantAuth:    true,
				wantNotAcc:  true,
			},
			{
				name:        "gemini array error envelope",
				provider:    domain.ProviderGemini,
				statusCode:  400,
				body:        `[{"error":{"code":400,"message":"Invalid argument in stream request","status":"INVALID_ARGUMENT"}}]`,
				wantMessage: "Invalid argument in stream request",
				wantStatus:  400,
				wantType:    domain.ErrorTypeInvalidRequest,
				wantCode:    "upstream_bad_request",
				wantNotAcc:  true,
			},
			{
				name:        "generic message payload",
				provider:    domain.ProviderOpenAI,
				statusCode:  503,
				body:        `{"message":"service temporarily unavailable"}`,
				wantMessage: "service temporarily unavailable",
				wantStatus:  statusServiceUnavailable,
				wantType:    domain.ErrorTypeUpstream,
				wantCode:    "upstream_unavailable",
				wantRetry:   true,
			},
			{
				name:        "generic detail payload",
				provider:    domain.ProviderGroq,
				statusCode:  422,
				body:        `{"detail":"validation failed on field messages"}`,
				wantMessage: "validation failed on field messages",
				wantStatus:  422,
				wantType:    domain.ErrorTypeInvalidRequest,
				wantCode:    "upstream_bad_request",
				wantNotAcc:  true,
			},
			{
				name:        "plain text body trimmed",
				provider:    domain.ProviderOpenAI,
				statusCode:  502,
				body:        "  upstream gateway timeout  \n",
				wantMessage: "upstream gateway timeout",
				wantStatus:  statusBadGateway,
				wantType:    domain.ErrorTypeUpstream,
				wantCode:    "upstream_unavailable",
				wantRetry:   true,
			},
			{
				name:        "malformed json falls back to trimmed raw body",
				provider:    domain.ProviderAnthropic,
				statusCode:  500,
				body:        `  {"error":{"message":"truncated  `,
				wantMessage: `{"error":{"message":"truncated`,
				wantStatus:  500,
				wantType:    domain.ErrorTypeUpstream,
				wantCode:    "upstream_unavailable",
				wantRetry:   true,
			},
			{
				name:        "unrecognized json falls back to trimmed raw body",
				provider:    domain.ProviderOpenAI,
				statusCode:  400,
				body:        `{"status":"failed","code":99}`,
				wantMessage: `{"status":"failed","code":99}`,
				wantStatus:  400,
				wantType:    domain.ErrorTypeInvalidRequest,
				wantCode:    "upstream_bad_request",
				wantNotAcc:  true,
			},
			{
				name:        "empty body remains empty",
				provider:    domain.ProviderOpenAI,
				statusCode:  500,
				body:        "",
				wantMessage: "",
				wantStatus:  500,
				wantType:    domain.ErrorTypeUpstream,
				wantCode:    "upstream_unavailable",
				wantRetry:   true,
			},
			{
				name:        "whitespace-only body becomes empty",
				provider:    domain.ProviderOpenAI,
				statusCode:  500,
				body:        "   \t\n  ",
				wantMessage: "",
				wantStatus:  500,
				wantType:    domain.ErrorTypeUpstream,
				wantCode:    "upstream_unavailable",
				wantRetry:   true,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := domain.ClassifyUpstreamStatus(tc.provider, tc.statusCode, tc.body, 0)
				if got.Message != tc.wantMessage {
					t.Errorf("Message = %q, want %q", got.Message, tc.wantMessage)
				}
				if got.StatusCode != tc.wantStatus {
					t.Errorf("StatusCode = %d, want %d", got.StatusCode, tc.wantStatus)
				}
				if got.Type != tc.wantType {
					t.Errorf("Type = %q, want %q", got.Type, tc.wantType)
				}
				if got.Code != tc.wantCode {
					t.Errorf("Code = %q, want %q", got.Code, tc.wantCode)
				}
				if got.Retryable != tc.wantRetry {
					t.Errorf("Retryable = %v, want %v", got.Retryable, tc.wantRetry)
				}
				if got.AuthFailure != tc.wantAuth {
					t.Errorf("AuthFailure = %v, want %v", got.AuthFailure, tc.wantAuth)
				}
				if got.DefinitelyNotAccepted != tc.wantNotAcc {
					t.Errorf("DefinitelyNotAccepted = %v, want %v", got.DefinitelyNotAccepted, tc.wantNotAcc)
				}
			})
		}
	})
}
