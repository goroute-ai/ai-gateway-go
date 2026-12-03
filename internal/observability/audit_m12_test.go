package observability

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestAuditM12SpanExceptionsNeverRecordRawErrors(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	tracer := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder)).Tracer("audit-m12-test")
	marker := "synthetic-prompt-M12-9f3e"
	credential := "sk-syntheticM12credential"
	rawErr := fmt.Errorf("upstream reflected %s with %s", marker, credential)

	_, genSpan := StartGenAISpan(t.Context(), tracer, GenAISpanStart{Operation: "chat", RequestModel: "synthetic-model"})
	FinishGenAISpan(genSpan, GenAISpanEnd{Err: rawErr, ErrorType: "upstream_error", CaptureContent: false})
	_, cacheSpan := StartCacheLookupSpan(t.Context(), tracer, "redis", "synthetic-model")
	FinishCacheLookupSpan(cacheSpan, false, "", 0, errors.New(marker))

	for _, span := range recorder.Ended() {
		for _, event := range span.Events() {
			serialized := fmt.Sprintf("%+v", event)
			if strings.Contains(serialized, marker) || strings.Contains(serialized, credential) {
				t.Fatalf("raw error escaped into span event: %s", serialized)
			}
		}
	}
}
