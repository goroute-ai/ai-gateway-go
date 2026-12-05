package redaction

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

func FuzzScrubSecrets(f *testing.F) {
	pemHeader := "-----BEGIN " + "RSA PRIVATE KEY-----"
	pemFooter := "-----END " + "RSA PRIVATE KEY-----"
	groqSeed := "gsk_" + strings.Repeat("q", 24)
	seeds := []string{
		"Authorization: Bearer " + "sk-" + strings.Repeat("z", 20),
		"https://svc:pass@otel.internal:4318/v1/traces?token=" + strings.Repeat("a", 12) + "&secret=" + strings.Repeat("b", 12),
		"https://onlyuser@api.example.com/v1?sig=" + strings.Repeat("c", 12) + "&signature=" + strings.Repeat("d", 12),
		"x-api-" + "key: " + strings.Repeat("e", 16) + " " + groqSeed,
		pemHeader + "\n" + strings.Repeat("A", 20) + "\n" + pemFooter,
		"user alice@example.com ssn 123-45-6789",
		"://broken-url\x00\xff",
		"",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	injectedToken := "sk-gw-" + strings.Repeat("9", 20)
	f.Fuzz(func(t *testing.T, raw string) {
		// Ensure ScrubSecrets, URL, and Error never panic on arbitrary inputs.
		_ = ScrubSecrets(raw)
		_ = URL(raw)
		_ = Error(errors.New(raw))

		// Ensure a known secret surrounded by arbitrary fuzz bytes is always scrubbed.
		combined := raw + " Bearer " + injectedToken + " " + raw
		if got := ScrubSecrets(combined); strings.Contains(got, injectedToken) {
			t.Fatalf("ScrubSecrets leaked injected canary in fuzzed input: %q", got)
		}
	})
}

func TestScrubSecretsReDoSBounds(t *testing.T) {
	// 64 KiB adversarial inputs designed to trigger catastrophic backtracking in non-linear engines.
	// Go's RE2 guarantees O(n); this regression test locks in the latency ceiling.
	pemPrefix := "-----BEGIN " + "RSA PRIVATE KEY-----\n"
	adversarial := []struct {
		name  string
		input string
	}{
		{"repeated_bearer", strings.Repeat("Bearer ", 9000)},
		{"unclosed_pem", pemPrefix + strings.Repeat("A", 64*1024)},
		{"repeated_userinfo", strings.Repeat("https://a@", 6000)},
		{"long_query_chain", "https://api.example.com/v1?" + strings.Repeat("token=aaa&", 5000)},
		{"email_like_spam", strings.Repeat("a.b.c@", 10000) + "example"},
	}

	for _, tc := range adversarial {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			_ = ScrubSecrets(tc.input)
			// Under -race, Go's RE2 NFA runs ~10x slower (~300-450ms for 64 KiB);
			// a 2s ceiling still catches any non-linear ReDoS regression cleanly.
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("ScrubSecrets(%s) took %v (> 2s ReDoS budget)", tc.name, elapsed)
			}
		})
	}
}

func BenchmarkScrubSecrets_Clean(b *testing.B) {
	msg := "http request completed method=POST path=/v1/chat/completions status=200 duration_ms=142.5 org_id=org_acme model=gpt-4.1"
	b.ReportAllocs()
	for b.Loop() {
		_ = ScrubSecrets(msg)
	}
}

func BenchmarkScrubSecrets_WithSecrets(b *testing.B) {
	msg := "POST https://svc:pass@upstream.example.com/v1?token=" + strings.Repeat("x", 12) +
		" failed with Bearer " + "sk-" + strings.Repeat("y", 16) + " for alice@example.com"
	b.ReportAllocs()
	for b.Loop() {
		_ = ScrubSecrets(msg)
	}
}

func BenchmarkError_URLError(b *testing.B) {
	uErr := &url.Error{
		Op:  "Post",
		URL: "https://user:pass@collector.internal:4318/v1/traces?api_key=" + strings.Repeat("v", 12),
		Err: errors.New("connection refused for " + "gsk_" + strings.Repeat("w", 24)),
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = Error(uErr)
	}
}

func BenchmarkMap_AuditPayload(b *testing.B) {
	payload := map[string]any{
		"org_id":   "org_acme",
		"endpoint": "https://user@collector.internal:4318/v1?token=" + strings.Repeat("z", 12),
		"headers":  map[string]string{"Authorization": "Bearer " + strings.Repeat("a", 12), "X-Team": "core"},
		"note":     "contact alice@example.com with " + "gsk_" + strings.Repeat("b", 24),
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = Map(payload)
	}
}
