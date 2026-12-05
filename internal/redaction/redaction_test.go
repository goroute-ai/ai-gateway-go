package redaction

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestScrubStringMasksCredentialsInDiagnostics(t *testing.T) {
	raw := `dial postgres://prod_rw:supersecret@10.0.1.42:5432/gateway: password authentication failed Authorization: Bearer sk-test-secret`
	scrubbed := ScrubString(raw)

	for _, leak := range []string{"supersecret", "sk-test-secret"} {
		if strings.Contains(scrubbed, leak) {
			t.Fatalf("ScrubString leaked %q: %q", leak, scrubbed)
		}
	}
	if strings.Contains(scrubbed, "prod_rw:supersecret") {
		t.Fatalf("ScrubString leaked the database password: %q", scrubbed)
	}
}

func TestScrubSecrets_SupersetPatterns(t *testing.T) {
	groqVal := strings.Repeat("g", 24)
	groqKey := "gsk_" + groqVal
	hdrVal1 := strings.Repeat("a", 18)
	hdrVal2 := strings.Repeat("b", 18)
	hdrVal3 := strings.Repeat("c", 18)
	cases := []struct {
		name      string
		input     string
		forbidden string
		want      string
	}{
		{"query_token", "GET https://api.example.com/v1?token=" + strings.Repeat("t", 14) + "&x=1", strings.Repeat("t", 14), "?token=[REDACTED]"},
		{"query_secret", "GET https://api.example.com/v1?a=1&secret=" + strings.Repeat("s", 14), strings.Repeat("s", 14), "&secret=[REDACTED]"},
		{"query_password", "GET https://api.example.com/v1?password=" + strings.Repeat("p", 14), strings.Repeat("p", 14), "?password=[REDACTED]"},
		{"query_api_key", "GET https://api.example.com/v1?api_key=" + strings.Repeat("k", 14), strings.Repeat("k", 14), "?api_key=[REDACTED]"},
		{"query_auth", "GET https://api.example.com/v1?auth=" + strings.Repeat("u", 14), strings.Repeat("u", 14), "?auth=[REDACTED]"},
		{"query_sig", "GET https://api.example.com/v1?sig=" + strings.Repeat("i", 14), strings.Repeat("i", 14), "?sig=[REDACTED]"},
		{"query_signature", "GET https://api.example.com/v1?signature=" + strings.Repeat("n", 14), strings.Repeat("n", 14), "?signature=[REDACTED]"},
		{"https_userinfo_only", "GET https://onlyuser@api.example.com/v1", "onlyuser@", "https://[REDACTED]@"},
		{"https_user_and_pass", "GET https://svc:pass@api.example.com/v1", ":pass@", "https://svc:[REDACTED]@"},
		{"groq_api_key", "upstream rejected " + groqKey, groqVal, "gsk_[REDACTED]"},
		{"x_api_key_colon", "header x-api-" + "key: " + hdrVal1 + " rejected", hdrVal1, "x-api-key: [REDACTED]"},
		{"x_api_key_equals", "x-api-" + "key=" + hdrVal2, hdrVal2, "x-api-key=[REDACTED]"},
		{"x_goog_api_key", "x-goog-api-" + "key: " + hdrVal3, hdrVal3, "x-goog-api-key: [REDACTED]"},
		{"email", "contact alice@example.com now", "alice@example.com", "[REDACTED_EMAIL]"},
		{"ssn", "user ssn 123-45-6789", "123-45-6789", "[REDACTED_SSN]"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ScrubSecrets(tc.input)
			if strings.Contains(got, tc.forbidden) {
				t.Fatalf("ScrubSecrets leaked %q in %q", tc.forbidden, got)
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("ScrubSecrets(%q) = %q, want substring %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestURLAndErrorSanitization(t *testing.T) {
	if got := URL("https://svc:secret@collector.internal:4318/v1/traces?token=abc#frag"); got != "https://collector.internal:4318/v1/traces" {
		t.Fatalf("unexpected sanitized URL: %q", got)
	}
	if got := URL("sk-raw-secret-without-scheme"); got != "[REDACTED_URL]" {
		t.Fatalf("expected scheme-less input to be redacted, got %q", got)
	}
	if got := URL("://broken-url"); got != "[REDACTED_URL]" {
		t.Fatalf("expected invalid URL to return [REDACTED_URL], got %q", got)
	}

	uErr := &url.Error{
		Op:  "Post",
		URL: "https://user:pass@upstream.example.com/v1/chat?api_key=secret123",
		Err: errors.New("connection refused for Bearer secret_bearer_tok"),
	}
	detail := ErrorDetail(uErr)
	for _, forbidden := range []string{"user:pass", "secret123", "secret_bearer_tok"} {
		if strings.Contains(detail, forbidden) {
			t.Fatalf("ErrorDetail leaked %q in %q", forbidden, detail)
		}
	}
	if !strings.Contains(detail, "https://upstream.example.com/v1/chat") || !strings.Contains(detail, "connection refused") {
		t.Fatalf("ErrorDetail lost safe URL or inner cause: %q", detail)
	}

	longErr := errors.New(strings.Repeat("a", 600))
	bounded := Error(longErr)
	if !strings.Contains(bounded, "runes truncated") {
		t.Fatalf("expected Error() to truncate >512 runes, got len=%d", len(bounded))
	}

	// Verify Map scrubs query tokens & Groq keys inside audit details.
	audit := Map(map[string]any{
		"endpoint": "https://user@collector.internal/v1?token=audit_tok_123&sig=audit_sig_456",
		"note":     "failed with gsk_syntheticAuditGroqKey1234567890",
	})
	ep, _ := audit["endpoint"].(string)
	note, _ := audit["note"].(string)
	for _, forbidden := range []string{"user@", "audit_tok_123", "audit_sig_456", "syntheticAuditGroqKey"} {
		if strings.Contains(ep+note, forbidden) {
			t.Fatalf("Map leaked %q: ep=%q note=%q", forbidden, ep, note)
		}
	}
}
