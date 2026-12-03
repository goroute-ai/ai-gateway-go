package guardrails

import (
	"context"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestStreamRedactor_FailClosedUnclosedPEMOverMaxBuffer(t *testing.T) {
	pol := &domain.GuardrailPolicy{
		OrgID:                 "org-stream",
		Mode:                  domain.GuardrailModeEnforce,
		EnableSecretDetection: true,
		SecretAction:          domain.GuardrailActionRedact,
	}
	redactor := NewStreamRedactor(pol)
	if redactor == nil {
		t.Fatal("expected non-nil redactor")
	}

	pemHeader := "-----BEGIN RSA " + "PRIVATE KEY-----\n"
	var emitted strings.Builder
	out, err := redactor.ProcessContext(context.Background(), pemHeader)
	if err != nil {
		t.Fatalf("unexpected error on initial PEM header: %v", err)
	}
	emitted.WriteString(out)

	blockBody := strings.Repeat("MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhgw", 20) + "\n"
	var gotErr error
	for range 6 {
		chunkOut, chunkErr := redactor.ProcessContext(context.Background(), blockBody)
		emitted.WriteString(chunkOut)
		if chunkErr != nil {
			gotErr = chunkErr
			break
		}
	}

	if gotErr == nil {
		t.Fatalf("expected fail-closed error for unclosed PEM exceeding buffer cap; emitted=%d bytes", emitted.Len())
	}
	if !redactor.Blocked() {
		t.Fatal("expected redactor.Blocked() == true")
	}
	if emitted.Len() != 0 {
		t.Fatalf("unclosed PEM leaked %d bytes before fail-closed block: %q", emitted.Len(), emitted.String())
	}
}

func TestStreamRedactor_FailClosedUnbrokenTokenOverMaxBuffer(t *testing.T) {
	pol := &domain.GuardrailPolicy{
		OrgID:                 "org-stream",
		Mode:                  domain.GuardrailModeEnforce,
		EnableSecretDetection: true,
		SecretAction:          domain.GuardrailActionBlock,
	}
	redactor := NewStreamRedactor(pol)
	if redactor == nil {
		t.Fatal("expected non-nil redactor")
	}

	var emitted strings.Builder
	var gotErr error
	prefix := "tok_" + "opaque_"
	for i := range 12 {
		chunk := strings.Repeat("a", 512)
		if i == 0 {
			chunk = prefix + chunk
		}
		out, err := redactor.ProcessContext(context.Background(), chunk)
		emitted.WriteString(out)
		if err != nil {
			gotErr = err
			break
		}
	}

	if gotErr == nil {
		t.Fatalf("expected fail-closed error for unbounded unbroken token; emitted=%d bytes", emitted.Len())
	}
	if !redactor.Blocked() {
		t.Fatal("expected redactor.Blocked() == true")
	}
	if emitted.Len() != 0 {
		t.Fatalf("unbroken token leaked %d bytes before fail-closed block", emitted.Len())
	}
}

func TestStreamRedactor_SplitBlockedPatternsRegexHoldbackAndCap(t *testing.T) {
	pol := &domain.GuardrailPolicy{
		OrgID:           "org-stream",
		Mode:            domain.GuardrailModeEnforce,
		BlockedPatterns: []string{`PROJECT_[A-Z]{5}_[0-9]{6}`},
	}
	redactor := NewStreamRedactor(pol)
	if redactor == nil {
		t.Fatal("expected non-nil redactor")
	}

	chunks := []string{
		strings.Repeat("safe context word ", 25),
		"identifier PROJECT_AL",
		"PHA_1234",
		"56 trailing text",
	}
	var emitted strings.Builder
	var gotErr error
	for _, c := range chunks {
		out, err := redactor.ProcessContext(context.Background(), c)
		emitted.WriteString(out)
		if err != nil {
			gotErr = err
			break
		}
	}
	if gotErr == nil {
		tail, err := redactor.FlushContext(context.Background())
		emitted.WriteString(tail)
		gotErr = err
	}

	if gotErr == nil || !redactor.Blocked() {
		t.Fatalf("expected split BlockedPatterns regex to block stream, got err=%v blocked=%v out=%q", gotErr, redactor.Blocked(), emitted.String())
	}
	if strings.Contains(emitted.String(), "PROJECT_AL") {
		t.Fatalf("split BlockedPatterns prefix leaked before block: %q", emitted.String())
	}
}

func TestStreamRedactor_NormalLongProseStreamsSmoothly(t *testing.T) {
	pol := &domain.GuardrailPolicy{
		OrgID:                 "org-stream",
		Mode:                  domain.GuardrailModeEnforce,
		EnablePIIDetection:    true,
		PIIAction:             domain.GuardrailActionRedact,
		EnableSecretDetection: true,
		SecretAction:          domain.GuardrailActionBlock,
		BlockedPatterns:       []string{`FORBIDDEN_[0-9]{6}`},
	}
	redactor := NewStreamRedactor(pol)
	if redactor == nil {
		t.Fatal("expected non-nil redactor")
	}

	sentence := "The quick brown fox jumps over the lazy dog while streaming normal text. "
	var input strings.Builder
	var emitted strings.Builder
	emittedBeforeFlush := 0

	for range 150 {
		input.WriteString(sentence)
		out, err := redactor.ProcessContext(context.Background(), sentence)
		if err != nil {
			t.Fatalf("unexpected error streaming normal prose: %v", err)
		}
		emitted.WriteString(out)
		emittedBeforeFlush += len(out)
	}
	tail, err := redactor.FlushContext(context.Background())
	if err != nil {
		t.Fatalf("unexpected flush error on normal prose: %v", err)
	}
	emitted.WriteString(tail)

	if emittedBeforeFlush == 0 {
		t.Fatal("expected incremental output before flush on long normal prose")
	}
	if emitted.String() != input.String() {
		t.Fatalf("normal prose altered: len(got)=%d len(want)=%d", emitted.Len(), input.Len())
	}
}
