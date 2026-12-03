package storage_test

import (
	"context"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestAuditM16StreamAccountingLifecycleAndRecovery(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	started := &domain.StreamAccountingSession{
		RequestID: "req-stream-started", OrgID: "org-stream", VirtualKeyID: "vk-stream", Endpoint: "/v1/chat/completions",
		RequestedModel: "synthetic-model", ReservationTokens: 64,
	}
	if err := repo.StartStreamAccounting(ctx, started); err != nil {
		t.Fatal(err)
	}
	if err := repo.StartStreamAccounting(ctx, started); err == nil {
		t.Fatal("duplicate request start unexpectedly succeeded")
	}
	started.WinningDeploymentID = "dep-1"
	started.CandidateDeploymentIDs = []string{"dep-1", "dep-2"}
	if err := repo.UpdateStreamAccounting(ctx, started); err != nil {
		t.Fatal(err)
	}
	started.Status = domain.StreamAccountingSettled
	started.Usage = domain.TokenUsage{PromptTokens: 10, CompletionTokens: 7, TotalTokens: 17}
	if err := repo.SettleStreamAccounting(ctx, started); err != nil {
		t.Fatal(err)
	}
	settled, err := repo.GetStreamAccounting(ctx, started.RequestID)
	if err != nil || settled.Status != domain.StreamAccountingSettled || settled.Usage.TotalTokens != 17 || settled.SettledAt == nil {
		t.Fatalf("unexpected settled session: %+v, %v", settled, err)
	}
	if err := repo.UpdateStreamAccounting(ctx, started); err == nil {
		t.Fatal("terminal session unexpectedly accepted an update")
	}

	abandoned := &domain.StreamAccountingSession{
		RequestID: "req-stream-abandoned", OrgID: "org-stream", RequestedModel: "synthetic-model", ReservationTokens: 32,
	}
	if err := repo.StartStreamAccounting(ctx, abandoned); err != nil {
		t.Fatal(err)
	}
	recovered, err := repo.RecoverAbandonedStreamAccounting(ctx, time.Now().Add(time.Hour), 10)
	if err != nil || len(recovered) != 1 || recovered[0].RequestID != abandoned.RequestID {
		t.Fatalf("unexpected recovery result: %+v, %v", recovered, err)
	}
	stored, err := repo.GetStreamAccounting(ctx, abandoned.RequestID)
	if err != nil || stored.Status != domain.StreamAccountingAbandoned || stored.ErrorCode != "stream_accounting_abandoned" {
		t.Fatalf("abandoned state was not persisted: %+v, %v", stored, err)
	}
}
