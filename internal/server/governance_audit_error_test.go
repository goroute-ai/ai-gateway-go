package server

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestGovernanceAuditPersistenceFailureIsLoggedAndMetered(t *testing.T) {
	repo := storage.NewMemoryRepository()
	repo.SetAuditLogObserver(func(*domain.AuditLog) error {
		return errors.New("synthetic audit persistence failure")
	})
	var logBuf bytes.Buffer
	prev := logger.Default()
	logger.SetGlobal(logger.New(logger.Config{Level: "debug", Format: "text", Output: &logBuf}))
	defer logger.SetGlobal(prev)

	srv := &GatewayServer{serverInfra: serverInfra{repo: repo}}
	srv.recordGuardrailAuditHook(context.Background(), domain.GuardrailHookPreCall, guardrails.PipelineRequestContext{
		OrgID:        "org-audit-error",
		VirtualKeyID: "vk-audit-error",
		RequestID:    "req-audit-error",
		TraceID:      "trace-audit-error",
		Model:        "gpt-4o",
	}, &domain.GuardrailEvalResult{
		Decision: domain.GuardrailDecisionFlag,
	})

	logged := logBuf.String()
	if !strings.Contains(logged, "Audit persistence or durable SIEM enqueue failed") {
		t.Fatalf("expected surfaced audit persistence error, got: %s", logged)
	}
	if !strings.Contains(logged, "synthetic audit persistence failure") {
		t.Fatalf("expected original audit persistence failure, got: %s", logged)
	}
	logs, err := repo.ListAuditLogs(context.Background(), "org-audit-error", 10)
	if err != nil || len(logs) != 1 {
		t.Fatalf("authoritative local audit logs=%d err=%v, want 1", len(logs), err)
	}
}
