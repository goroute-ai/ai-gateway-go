package guardrails

import (
	"context"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPromoteGuardrailAction_Precedence(t *testing.T) {
	tests := []struct {
		name    string
		current domain.GuardrailAction
		next    domain.GuardrailAction
		want    domain.GuardrailAction
	}{
		{name: "empty to audit", current: "", next: domain.GuardrailActionAudit, want: domain.GuardrailActionAudit},
		{name: "audit to redact", current: domain.GuardrailActionAudit, next: domain.GuardrailActionRedact, want: domain.GuardrailActionRedact},
		{name: "redact to audit preserved", current: domain.GuardrailActionRedact, next: domain.GuardrailActionAudit, want: domain.GuardrailActionRedact},
		{name: "redact to block", current: domain.GuardrailActionRedact, next: domain.GuardrailActionBlock, want: domain.GuardrailActionBlock},
		{name: "block to redact preserved", current: domain.GuardrailActionBlock, next: domain.GuardrailActionRedact, want: domain.GuardrailActionBlock},
		{name: "block to audit preserved", current: domain.GuardrailActionBlock, next: domain.GuardrailActionAudit, want: domain.GuardrailActionBlock},
		{name: "empty next preserved", current: domain.GuardrailActionRedact, next: "", want: domain.GuardrailActionRedact},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, domain.PromoteGuardrailAction(tc.current, tc.next))
		})
	}
}

func TestEngine_ActionPrecedencePreservesRedactOverLaterAudit(t *testing.T) {
	ctx := context.Background()
	pol := &domain.GuardrailPolicy{
		OrgID:                 "org_prec",
		Mode:                  domain.GuardrailModeEnforce,
		EnableSecretDetection: true,
		SecretAction:          domain.GuardrailActionRedact,
		EnablePIIDetection:    true,
		PIIAction:             domain.GuardrailActionAudit,
		RedactOutputPII:       false,
	}
	eng := newTestGuardrailEngine(t, pol)

	// Input contains both a redacted secret and an audited email: redact must win over audit.
	req := &domain.CanonicalChatRequest{
		Model: "fast",
		Messages: []domain.CanonicalMessage{
			{Role: "user", Content: "token sk-live-1234567890abcdef belongs to alice@example.com"},
		},
	}
	inOut, err := eng.EvaluateInputWithPolicy(ctx, pol, req)
	require.NoError(t, err)
	assert.True(t, inOut.Redacted)
	assert.Equal(t, domain.GuardrailActionRedact, inOut.AppliedAction)
	assert.Equal(t, "token [REDACTED_SECRET] belongs to alice@example.com", req.Messages[0].Content)
	assert.Contains(t, inOut.Violations, "secret_detected")
	assert.Contains(t, inOut.Violations, "pii_detected")

	// Output contains both a redacted secret and an audited email: redact must win over audit.
	resp := &domain.CanonicalChatResponse{
		Choices: []domain.CanonicalChoice{
			{Message: domain.CanonicalMessage{Role: "assistant", Content: "secret sk-live-abcdef1234567890 for bob@example.com"}},
		},
	}
	outRes, err := eng.EvaluateOutputWithPolicy(ctx, pol, resp)
	require.NoError(t, err)
	assert.True(t, outRes.Redacted)
	assert.Equal(t, domain.GuardrailActionRedact, outRes.AppliedAction)
	assert.Equal(t, "secret [REDACTED_SECRET] for bob@example.com", resp.Choices[0].Message.Content)
}

func TestStreamRedactor_PreservesRedactOverSubsequentAuditChunk(t *testing.T) {
	pol := &domain.GuardrailPolicy{
		OrgID:                 "org_stream_prec",
		Mode:                  domain.GuardrailModeEnforce,
		EnableSecretDetection: true,
		SecretAction:          domain.GuardrailActionRedact,
		EnablePIIDetection:    true,
		PIIAction:             domain.GuardrailActionAudit,
		RedactOutputPII:       false,
	}
	ctx := context.Background()
	redactor := NewStreamRedactor(pol)
	chunk1, err := redactor.ProcessContext(ctx, "leaked sk-live-1234567890abcdef here. "+strings.Repeat("a", 200)+" ")
	require.NoError(t, err)
	chunk2, err := redactor.ProcessContext(ctx, "contact alice@example.com for details.")
	require.NoError(t, err)
	tail, err := redactor.FlushContext(ctx)
	require.NoError(t, err)

	full := chunk1 + chunk2 + tail
	assert.Contains(t, full, "[REDACTED_SECRET]")
	assert.Contains(t, full, "alice@example.com")
	assert.True(t, redactor.Redacted())
	assert.Equal(t, domain.GuardrailActionRedact, redactor.Outcome().AppliedAction)
}

func TestMergePipelineOutcomes_PromotesSeverity(t *testing.T) {
	dst := &PipelineOutcome{
		AppliedAction: domain.GuardrailActionAudit,
		Result:        &domain.GuardrailEvalResult{Decision: domain.GuardrailDecisionAllow},
	}
	mergePipelineOutcomes(dst, &PipelineOutcome{
		Redacted:      true,
		AppliedAction: domain.GuardrailActionRedact,
	})
	assert.Equal(t, domain.GuardrailActionRedact, dst.AppliedAction)
	assert.True(t, dst.Redacted)

	mergePipelineOutcomes(dst, &PipelineOutcome{
		AppliedAction: domain.GuardrailActionAudit,
	})
	assert.Equal(t, domain.GuardrailActionRedact, dst.AppliedAction)

	mergePipelineOutcomes(dst, &PipelineOutcome{
		AppliedAction: domain.GuardrailActionBlock,
	})
	assert.Equal(t, domain.GuardrailActionBlock, dst.AppliedAction)

	mergePipelineOutcomes(dst, &PipelineOutcome{
		AppliedAction: domain.GuardrailActionRedact,
	})
	assert.Equal(t, domain.GuardrailActionBlock, dst.AppliedAction)
}
