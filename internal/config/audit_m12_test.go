package config

import (
	"strings"
	"testing"
)

func TestAuditM12SIEMURLRejectsUserinfoAndQuery(t *testing.T) {
	for _, rawURL := range []string{
		"https://user:pass@siem.example.com/audit",
		"https://siem.example.com/audit?signature=synthetic",
	} {
		cfg := Default()
		cfg.Auth.MasterAdminKey = "sk-gw-synthetic-m12-admin"
		cfg.Auth.MasterEncryptionKey = strings.Repeat("a", 64)
		cfg.Auth.SessionSecret = strings.Repeat("s", 32)
		cfg.Audit.SIEMWebhook.Enabled = true
		cfg.Audit.SIEMWebhook.URL = rawURL
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "audit.siem_webhook.url") {
			t.Fatalf("expected SIEM URL validation failure for %q, got %v", rawURL, err)
		}
	}
	cfg := Default()
	cfg.Auth.MasterAdminKey = "sk-gw-synthetic-m12-admin"
	cfg.Auth.MasterEncryptionKey = strings.Repeat("a", 64)
	cfg.Auth.SessionSecret = strings.Repeat("s", 32)
	cfg.Audit.SIEMWebhook.URL = "https://siem.example.com/audit"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid SIEM URL rejected: %v", err)
	}
}
