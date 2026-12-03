package storage

import (
	"errors"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestMemoryStreamAccountingLifecycleAndRecovery(t *testing.T) {
	ctx := t.Context()
	repo := NewMemoryRepository()

	session := &domain.StreamAccountingSession{
		RequestID:         "req-stream-lifecycle",
		OrgID:             "org-stream",
		VirtualKeyID:      "vk-stream",
		Endpoint:          "/v1/chat/completions",
		RequestedModel:    "gpt-4.1-mini",
		ReservationTokens: 50,
		CostMicros:        250,
	}
	if err := repo.StartStreamAccounting(ctx, session); err != nil {
		t.Fatalf("StartStreamAccounting: %v", err)
	}
	if err := repo.StartStreamAccounting(ctx, session); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate start, got %v", err)
	}

	session.WinningDeploymentID = "dep-stream-1"
	session.CandidateDeploymentIDs = []string{"dep-stream-1"}
	if err := repo.UpdateStreamAccounting(ctx, session); err != nil {
		t.Fatalf("UpdateStreamAccounting: %v", err)
	}

	session.Status = domain.StreamAccountingSettled
	session.Usage = domain.TokenUsage{PromptTokens: 50, CompletionTokens: 25, TotalTokens: 75}
	session.CostMicros = 500
	if err := repo.SettleStreamAccounting(ctx, session); err != nil {
		t.Fatalf("SettleStreamAccounting: %v", err)
	}
	if err := repo.SettleStreamAccounting(ctx, session); err == nil {
		t.Fatalf("expected error settling already terminal session")
	}

	got, err := repo.GetStreamAccounting(ctx, session.RequestID)
	if err != nil || got.Status != domain.StreamAccountingSettled || got.CostMicros != 500 || got.Usage.CompletionTokens != 25 {
		t.Fatalf("unexpected settled session: %+v err=%v", got, err)
	}

	abandoned := &domain.StreamAccountingSession{
		RequestID:         "req-stream-abandoned",
		OrgID:             "org-stream",
		Endpoint:          "/v1/responses",
		RequestedModel:    "gpt-4.1-mini",
		ReservationTokens: 40,
		CostMicros:        300,
	}
	if err := repo.StartStreamAccounting(ctx, abandoned); err != nil {
		t.Fatalf("StartStreamAccounting abandoned: %v", err)
	}
	recovered, err := repo.RecoverAbandonedStreamAccounting(ctx, time.Now().UTC().Add(time.Hour), 10)
	if err != nil || len(recovered) != 1 || recovered[0].RequestID != abandoned.RequestID || recovered[0].CostMicros != 300 {
		t.Fatalf("unexpected recovered sessions: %+v err=%v", recovered, err)
	}
	stored, err := repo.GetStreamAccounting(ctx, abandoned.RequestID)
	if err != nil || stored.Status != domain.StreamAccountingAbandoned {
		t.Fatalf("expected abandoned status, got %+v err=%v", stored, err)
	}
}
