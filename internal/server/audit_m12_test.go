package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestAuditM12GuardrailAuditAndObserverAreSanitized(t *testing.T) {
	repo := storage.NewMemoryRepository()
	var observed []byte
	repo.SetAuditLogObserver(func(log *domain.AuditLog) error {
		observed, _ = json.Marshal(log)
		return nil
	})
	srv := &GatewayServer{repo: repo}
	score := 0.91
	marker := "synthetic-prompt-M12-8a7b"
	credential := "sk-syntheticM12credential"
	srv.recordGuardrailAuditHook(t.Context(), domain.GuardrailHookPreCall, guardrailContextForAuditTest(), &domain.GuardrailEvalResult{
		Decision:     domain.GuardrailDecisionBlock,
		ErrorMessage: marker,
		Violations: []domain.GuardrailViolation{{
			GuardrailName: "external-policy", Category: "prompt_injection", Rule: "safe-rule", Action: domain.GuardrailActionBlock,
			Message: marker, Score: &score,
			Details: map[string]any{"nested": []any{map[string]any{"message": marker, "token": credential}}},
		}},
	})
	logs, err := repo.ListAuditLogs(t.Context(), "org-audit-m12", 10)
	if err != nil || len(logs) != 1 {
		t.Fatalf("expected one stored audit record: %+v, %v", logs, err)
	}
	stored, _ := json.Marshal(logs[0])
	for _, serialized := range [][]byte{stored, observed} {
		if bytes.Contains(serialized, []byte(marker)) || bytes.Contains(serialized, []byte(credential)) {
			t.Fatalf("raw guardrail content escaped into audit output: %s", serialized)
		}
		for _, safe := range []string{"safe-rule", "prompt_injection", "0.91", "block"} {
			if !bytes.Contains(serialized, []byte(safe)) {
				t.Fatalf("operational metadata %q missing from audit output: %s", safe, serialized)
			}
		}
	}
}

func guardrailContextForAuditTest() guardrails.PipelineRequestContext {
	return guardrails.PipelineRequestContext{OrgID: "org-audit-m12", RequestID: "req-audit-m12", TraceID: "trace-audit-m12"}
}

func TestAuditM12NestedAuditDetailsAndSIEMEnqueueAreSanitized(t *testing.T) {
	repo := storage.NewMemoryRepository()
	srv := &GatewayServer{repo: repo}
	marker := "synthetic-prompt-M12-nested"
	srv.auditWithDiff(t.Context(), "org-audit-m12", "guardrail.triggered", "test", "resource-1", map[string]any{
		"action": "block",
		"nested": []any{map[string]any{"message": marker, "safe": "category"}},
	}, nil, map[string]any{"error": marker})
	logs, _ := repo.ListAuditLogs(t.Context(), "org-audit-m12", 10)
	stored, _ := json.Marshal(logs)
	if bytes.Contains(stored, []byte(marker)) || !bytes.Contains(stored, []byte("category")) {
		t.Fatalf("nested audit sanitization failed: %s", stored)
	}

	sink := &AuditSIEMSink{repo: repo, maxQueueSize: 10}
	if err := sink.Enqueue(logs[0]); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	queued, err := repo.ClaimAuditSIEMEvents(t.Context(), "audit-m12-test", 1, time.Minute)
	if err != nil || len(queued) != 1 {
		t.Fatalf("durable queue len=%d err=%v", len(queued), err)
	}
	serialized, _ := json.Marshal(queued[0].Log)
	if bytes.Contains(serialized, []byte(marker)) {
		t.Fatalf("raw marker escaped into SIEM queue: %s", serialized)
	}
}

type auditM12RoundTripFunc func(*http.Request) (*http.Response, error)

func (fn auditM12RoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func TestAuditM12SIEMFailureLogsAndAdminURLsRemoveCredentials(t *testing.T) {
	rawURL := "https://synthetic-user:synthetic-password@siem.example.com/audit?signature=signed-marker"
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)

	sink := &AuditSIEMSink{
		url: rawURL, timeout: time.Second,
		httpClient: &http.Client{Transport: auditM12RoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("dial synthetic-password failed")
		})},
	}
	_ = sink.deliverBatch(t.Context(), []*domain.AuditLog{{ID: "audit-1"}}, []string{"audit-1"})
	output := logs.String()
	for _, marker := range []string{"synthetic-user", "synthetic-password", "signed-marker", "signature="} {
		if strings.Contains(output, marker) {
			t.Fatalf("SIEM failure log leaked %q: %s", marker, output)
		}
	}
	if !strings.Contains(output, "https://siem.example.com/audit") {
		t.Fatalf("sanitized endpoint missing from diagnostic: %s", output)
	}
	adminURL := redactURLPassword(rawURL)
	if strings.Contains(adminURL, "synthetic-user") || strings.Contains(adminURL, "synthetic-password") || strings.Contains(adminURL, "signature=") {
		t.Fatalf("admin config URL retained credentials: %s", adminURL)
	}
	if adminURL != "https://siem.example.com/audit" {
		t.Fatalf("unexpected sanitized admin URL: %s", adminURL)
	}
}
