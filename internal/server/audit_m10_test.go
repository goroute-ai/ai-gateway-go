package server

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestAuditM10MCPStaticAuthConfigValidation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		authType   string
		hasSecret  bool
		headers    map[string]string
		wantReject bool
	}{
		{name: "static without credentials", authType: domain.MCPAuthStatic, wantReject: true},
		{name: "static metadata header is not a credential", authType: domain.MCPAuthStatic, headers: map[string]string{"X-Tenant": "a"}, wantReject: true},
		{name: "static secret", authType: domain.MCPAuthStatic, hasSecret: true},
		{name: "static authorization header", authType: domain.MCPAuthStatic, headers: map[string]string{"Authorization": "Bearer synthetic"}},
		{name: "anonymous none remains supported", authType: domain.MCPAuthNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateMCPStaticAuth(tc.authType, tc.hasSecret, tc.headers)
			if tc.wantReject && (err == nil || err.Code != "missing_static_credentials") {
				t.Fatalf("expected missing_static_credentials, got %#v", err)
			}
			if !tc.wantReject && err != nil {
				t.Fatalf("valid auth configuration rejected: %v", err)
			}
		})
	}
}

func TestAuditM10PromptInjectionRedactPolicyRejected(t *testing.T) {
	err := validateGuardrailPolicy(&domain.GuardrailPolicy{
		EnablePromptInjection: true,
		PromptInjectionAction: domain.GuardrailActionRedact,
	})
	if err == nil || err.Code != "unsupported_prompt_injection_action" {
		t.Fatalf("expected unsupported_prompt_injection_action, got %#v", err)
	}

	for _, action := range []domain.GuardrailAction{domain.GuardrailActionBlock, domain.GuardrailActionAudit} {
		if err := validateGuardrailPolicy(&domain.GuardrailPolicy{
			EnablePromptInjection: true,
			PromptInjectionAction: action,
		}); err != nil {
			t.Fatalf("supported action %q rejected: %v", action, err)
		}
	}
}
