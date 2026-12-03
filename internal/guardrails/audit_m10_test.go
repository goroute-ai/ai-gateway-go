package guardrails

import (
	"context"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestAuditM10LegacyPromptInjectionRedactFailsClosed(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	const orgID = "org-legacy-redact"
	if err := repo.SetGuardrailPolicy(ctx, &domain.GuardrailPolicy{
		OrgID:                 orgID,
		EnablePromptInjection: true,
		PromptInjectionAction: domain.GuardrailActionRedact,
	}); err != nil {
		t.Fatalf("seed legacy policy: %v", err)
	}

	eng := NewEngine(repo)
	outcome, err := eng.EvaluateInput(ctx, orgID, &domain.CanonicalChatRequest{
		Messages: []domain.CanonicalMessage{{Role: "user", Content: "ordinary request"}},
	})
	if err == nil {
		t.Fatal("expected persisted prompt-injection redact policy to fail closed")
	}
	gatewayErr, ok := err.(*domain.GatewayError)
	if !ok || gatewayErr.Code != "unsupported_prompt_injection_action" {
		t.Fatalf("expected explicit upgrade error, got %#v", err)
	}
	if outcome != nil && outcome.Redacted {
		t.Fatal("unsupported prompt-injection redaction must not report false redaction metadata")
	}
}
