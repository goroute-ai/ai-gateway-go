package httpx_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
)

func TestWriteAnthropicHTTPError_GatewayError(t *testing.T) {
	rec := httptest.NewRecorder()
	httpx.WriteAnthropicHTTPError(rec, &domain.GatewayError{
		StatusCode:    http.StatusTooManyRequests,
		Type:          domain.ErrorTypeRateLimit,
		Code:          "rate_limit",
		Message:       "Too many requests",
		RetryAfterSec: 12,
	})

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec.Code)
	}
	if rec.Header().Get("Retry-After") != "12" {
		t.Fatalf("expected Retry-After=12, got %q", rec.Header().Get("Retry-After"))
	}
	if rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("expected application/json, got %q", rec.Header().Get("Content-Type"))
	}

	var body domain.AnthropicErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if body.Type != "error" || body.Error == nil {
		t.Fatalf("unexpected envelope: %+v", body)
	}
	if body.Error.Type != "rate_limit_error" || body.Error.Message != "Too many requests" {
		t.Fatalf("unexpected inner error: %+v", body.Error)
	}
}

func TestWriteAnthropicHTTPError_GenericError(t *testing.T) {
	rec := httptest.NewRecorder()
	httpx.WriteAnthropicHTTPError(rec, errors.New("boom"))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec.Code)
	}
	var body domain.AnthropicErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if body.Type != "error" || body.Error == nil || body.Error.Type != "api_error" || body.Error.Message != "boom" {
		t.Fatalf("unexpected envelope: %+v", body)
	}
}

func TestWriteHTTPError_WrappedGatewayError(t *testing.T) {
	wrapped := errors.Join(errors.New("outer context"), &domain.GatewayError{
		StatusCode: http.StatusForbidden,
		Type:       domain.ErrorTypePermission,
		Code:       "deployment_restricted",
		Message:    "tag mismatch",
	})
	rec := httptest.NewRecorder()
	httpx.WriteHTTPError(rec, wrapped)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (%s)", rec.Code, rec.Body.String())
	}
	var env domain.OpenAIErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if env.Error == nil || env.Error.Code != "deployment_restricted" {
		t.Fatalf("unexpected error payload: %+v", env)
	}
}
