package redaction

import (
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
