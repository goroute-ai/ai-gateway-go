package server

import (
	"net/http/httptest"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestSetGuardrailActionHeader_PreservesSeverityPrecedence(t *testing.T) {
	rec := httptest.NewRecorder()

	setGuardrailActionHeader(rec, domain.GuardrailActionRedact)
	if got := rec.Header().Get("X-Gateway-Guardrail-Action"); got != "redact" {
		t.Fatalf("expected redact, got %q", got)
	}

	// Lower-severity output audit must not overwrite input redact.
	setGuardrailActionHeader(rec, domain.GuardrailActionAudit)
	if got := rec.Header().Get("X-Gateway-Guardrail-Action"); got != "redact" {
		t.Fatalf("expected redact preserved over audit, got %q", got)
	}

	// Higher-severity block must supersede redact.
	setGuardrailActionHeader(rec, domain.GuardrailActionBlock)
	if got := rec.Header().Get("X-Gateway-Guardrail-Action"); got != "block" {
		t.Fatalf("expected block to supersede redact, got %q", got)
	}

	// Lower-severity redact must not overwrite block.
	setGuardrailActionHeader(rec, domain.GuardrailActionRedact)
	if got := rec.Header().Get("X-Gateway-Guardrail-Action"); got != "block" {
		t.Fatalf("expected block preserved over redact, got %q", got)
	}
}
