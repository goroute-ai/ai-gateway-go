package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/audit"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestGuardrailAuditAndAuditWithDiff_ScrubsSecretsAcrossMapsAndSlices(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	srv := &GatewayServer{serverInfra: serverInfra{repo: repo}}

	apiKey := "sk-" + "proj-auditsecret123456"
	// 1. recordGuardrailAuditHook scrubs error_message and violations.
	srv.recordGuardrailAuditHook(ctx, domain.GuardrailHookPreCall, guardrails.PipelineRequestContext{
		OrgID:        "org-audit",
		VirtualKeyID: "vk-audit",
		RequestID:    "req-1",
		TraceID:      "trace-1",
		Model:        "gpt-4o",
	}, &domain.GuardrailEvalResult{
		Decision:     domain.GuardrailDecisionBlock,
		ErrorMessage: "webhook failed at https://u:p@guard.internal/eval?token=hooktok123 with Bearer raw_bearer_999 and " + apiKey,
		Violations: []domain.GuardrailViolation{
			{
				GuardrailName: "dlp-webhook",
				Provider:      "generic_http",
				Category:      "pii",
				Rule:          "email",
				Message:       "Matched raw prompt text containing alice@example.com and " + apiKey,
				Details:       map[string]any{"raw_prompt": "Confidential prompt body", "matched_secret": apiKey},
			},
		},
	})

	// 2. auditWithDiff scrubs nested maps, []any slices, []string slices, and sensitive keys.
	srv.auditWithDiff(ctx, "org-audit", "config.updated", "settings", "s1", map[string]any{
		"note":  "contact bob@example.com using " + apiKey,
		"token": "raw-secret-token",
		"items": []any{
			"Bearer nested_bearer_xyz",
			map[string]any{"secret": "nested-secret-val", "desc": "SSN 123-45-6789"},
		},
		"tags": []string{"safe", "https://user:pass@host.example.com/p?api_key=qkey1"},
	}, nil, map[string]any{
		"entries": []any{
			map[string]any{"api_key": "after-secret-key", "url": "https://tok@siem.example.com/ingest?sig=abc"},
		},
	})

	logs, err := repo.ListAuditLogs(ctx, "org-audit", 10)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	if len(logs) != 2 {
		t.Fatalf("expected 2 audit logs, got %d", len(logs))
	}

	serialized, err := json.Marshal(logs)
	if err != nil {
		t.Fatalf("marshal logs: %v", err)
	}
	raw := string(serialized)
	for _, forbidden := range []string{
		apiKey, "hooktok123", "raw_bearer_999", "alice@example.com",
		"Confidential prompt body", "matched_secret",
		"bob@example.com", "raw-secret-token", "nested_bearer_xyz",
		"nested-secret-val", "123-45-6789", "qkey1", "after-secret-key",
		"u:p@", "user:pass@", "tok@", "sig=abc",
	} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("persisted AuditLog leaked %q: %s", forbidden, raw)
		}
	}
}

func TestSIEMWebhookConfigValidationAndFailureLogSanitization(t *testing.T) {
	// 1. Config.Validate rejects SIEM URL with userinfo or query credentials.
	badURLs := []string{
		"https://user:pass@siem.example.com/ingest",
		"https://secret-token@siem.example.com/ingest",
		"https://siem.example.com/ingest?token=secret123",
		"https://siem.example.com/ingest?api_key=abc",
		"ftp://siem.example.com/ingest",
	}
	for _, u := range badURLs {
		cfg := defaultTestConfig()
		cfg.Server.Environment = "development"
		cfg.Audit.SIEMWebhook = config.AuditSIEMWebhookConfig{
			Enabled: true,
			URL:     u,
		}
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "audit.siem_webhook.url") {
			t.Fatalf("expected Config.Validate to reject SIEM URL %q with audit.siem_webhook.url error, got: %v", u, err)
		}
	}

	// Valid clean URL without userinfo or query passes.
	okCfg := defaultTestConfig()
	okCfg.Server.Environment = "development"
	okCfg.Audit.SIEMWebhook = config.AuditSIEMWebhookConfig{
		Enabled: true,
		URL:     "https://siem.example.com/ingest",
	}
	if err := okCfg.Validate(); err != nil {
		t.Fatalf("expected clean SIEM URL to validate, got: %v", err)
	}

	// 2. redactURLPassword strips username-only userinfo, user:pass, and query params.
	for _, tc := range []struct {
		in        string
		forbidden []string
		wantSub   string
	}{
		{
			in:        "https://onlytoken@siem.example.com/ingest?api_key=q1#frag",
			forbidden: []string{"onlytoken", "q1", "api_key", "frag"},
			wantSub:   "https://REDACTED@siem.example.com/ingest",
		},
		{
			in:        "postgres://gwuser:superpass@db.internal:5432/gateway?sslmode=require&password=abc",
			forbidden: []string{"gwuser", "superpass", "sslmode", "abc"},
			wantSub:   "postgres://REDACTED@db.internal:5432/gateway",
		},
	} {
		got := redactURLPassword(tc.in)
		if !strings.Contains(got, tc.wantSub) {
			t.Fatalf("redactURLPassword(%q) = %q, want substring %q", tc.in, got, tc.wantSub)
		}
		for _, bad := range tc.forbidden {
			if strings.Contains(got, bad) {
				t.Fatalf("redactURLPassword(%q) leaked %q in %q", tc.in, bad, got)
			}
		}
	}

	// 3. SIEM sink delivery failure log scrubs BOTH s.url and *url.Error!
	var logBuf bytes.Buffer
	prev := logger.Default()
	logger.SetGlobal(logger.New(logger.Config{Level: "debug", Format: "text", Output: &logBuf}))
	defer logger.SetGlobal(prev)

	netPol, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatalf("network.NewPolicy: %v", err)
	}
	sink := audit.NewDeliveryOnlySIEMSink(
		"http://siemuser:siempass@127.0.0.1:1/ingest?token=siemquerysecret",
		100*time.Millisecond,
		network.NewNoRedirectHTTPClient(netPol),
	)
	_ = sink.DeliverBatch(context.Background(), []*domain.AuditLog{{ID: "aud-1", OrgID: "org-1", Action: "test"}}, []string{"aud-1"})

	logged := logBuf.String()
	for _, forbidden := range []string{"siemuser", "siempass", "siemquerysecret"} {
		if strings.Contains(logged, forbidden) {
			t.Fatalf("SIEM delivery failure log leaked %q: %s", forbidden, logged)
		}
	}
	if !strings.Contains(logged, "http://127.0.0.1:1/ingest") {
		t.Fatalf("expected sanitized host/path in SIEM failure log, got: %s", logged)
	}

	// Verify SanitizeError directly on *url.Error.
	sanErr := logger.SanitizeError(&url.Error{
		Op:  "Post",
		URL: "https://tokuser:tokpass@example.com/hook?key=secretval",
		Err: context.DeadlineExceeded,
	})
	for _, forbidden := range []string{"tokuser", "tokpass", "secretval"} {
		if strings.Contains(sanErr, forbidden) {
			t.Fatalf("SanitizeError leaked %q: %s", forbidden, sanErr)
		}
	}
}
