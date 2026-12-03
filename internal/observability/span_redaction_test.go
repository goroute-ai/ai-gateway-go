package observability

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func collectSpanExceptionMessages(span sdktrace.ReadOnlySpan) string {
	var b strings.Builder
	for _, ev := range span.Events() {
		for _, attr := range ev.Attributes {
			if string(attr.Key) == "exception.message" {
				b.WriteString(attr.Value.AsString())
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

func TestFinishGenAISpan_SanitizesErrorsWhenCaptureContentFalse(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	tracer := tp.Tracer("test-span-redaction")

	apiKey := "sk-" + "proj-secretvalue9999"
	// 1. GatewayError echoing private prompt text + secret + email under CaptureContent=false.
	_, span1 := StartGenAISpan(context.Background(), tracer, GenAISpanStart{
		Operation: "chat", Provider: "openai", RequestModel: "gpt-4o",
	})
	FinishGenAISpan(span1, GenAISpanEnd{
		Err: &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_request_error",
			Message:    "Rejected prompt: 'Confidential merger details for alice@example.com with key " + apiKey + "'",
		},
		ErrorType:      "invalid_request_error",
		CaptureContent: false,
	})

	// 2. *url.Error carrying embedded userinfo & query credential under CaptureContent=false.
	_, span2 := StartGenAISpan(context.Background(), tracer, GenAISpanStart{
		Operation: "execute_tool", ToolName: "fetch",
	})
	FinishGenAISpan(span2, GenAISpanEnd{
		Err: &url.Error{
			Op:  "Post",
			URL: "https://svcuser:topsecretpass@upstream.example.com/v1/chat?api_key=querysecret999",
			Err: errors.New("connection refused for Bearer bearer_tok_secret_123"),
		},
		ErrorType:      "network_error",
		CaptureContent: false,
	})

	// 3. Even when CaptureContent=true, credentials must still be scrubbed.
	_, span3 := StartGenAISpan(context.Background(), tracer, GenAISpanStart{
		Operation: "invoke_agent", AgentName: "helper",
	})
	FinishGenAISpan(span3, GenAISpanEnd{
		Err:            errors.New("upstream failed with Authorization Bearer secret_bearer_xyz and " + apiKey),
		ErrorType:      "upstream_error",
		CaptureContent: true,
	})

	spans := recorder.Ended()
	if len(spans) != 3 {
		t.Fatalf("expected 3 ended spans, got %d", len(spans))
	}

	msg1 := collectSpanExceptionMessages(spans[0])
	if !strings.Contains(msg1, "[400:invalid_request_error]") {
		t.Fatalf("expected sanitized GatewayError code in span1, got %q", msg1)
	}
	for _, forbidden := range []string{"Confidential merger", "alice@example.com", apiKey} {
		if strings.Contains(msg1, forbidden) {
			t.Fatalf("span1 leaked %q under CaptureContent=false: %q", forbidden, msg1)
		}
	}

	msg2 := collectSpanExceptionMessages(spans[1])
	for _, forbidden := range []string{"topsecretpass", "svcuser", "querysecret999", "bearer_tok_secret_123"} {
		if strings.Contains(msg2, forbidden) {
			t.Fatalf("span2 leaked %q: %q", forbidden, msg2)
		}
	}
	if !strings.Contains(msg2, "https://upstream.example.com/v1/chat") {
		t.Fatalf("expected sanitized host/path in span2, got %q", msg2)
	}

	msg3 := collectSpanExceptionMessages(spans[2])
	for _, forbidden := range []string{"secret_bearer_xyz", apiKey} {
		if strings.Contains(msg3, forbidden) {
			t.Fatalf("span3 leaked %q even with CaptureContent=true: %q", forbidden, msg3)
		}
	}
}

func TestFinishCacheLookupSpan_SanitizesRedisDSNAndSecretErrors(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	tracer := tp.Tracer("test-cache-span-redaction")

	_, span := StartCacheLookupSpan(context.Background(), tracer, "redis", "gpt-4o")
	FinishCacheLookupSpan(span, false, "exact", 0,
		errors.New("dial rediss://default:redis_super_secret@cache.internal:6379?token=qtok123 failed for bob@example.com"),
	)

	spans := recorder.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	msg := collectSpanExceptionMessages(spans[0])
	for _, forbidden := range []string{"redis_super_secret", "qtok123", "bob@example.com"} {
		if strings.Contains(msg, forbidden) {
			t.Fatalf("cache span leaked %q: %q", forbidden, msg)
		}
	}
}
