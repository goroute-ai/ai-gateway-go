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
	if _, err := repo.SettleStreamAccounting(ctx, session); err != nil {
		t.Fatalf("SettleStreamAccounting: %v", err)
	}
	if second, err := repo.SettleStreamAccounting(ctx, session); err != nil || second.Action != domain.StreamSettlementAlreadySettled {
		t.Fatalf("expected idempotent already-settled result, got %+v err=%v", second, err)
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

func TestMemoryStreamAccountingClaimLeaseAndPrune(t *testing.T) {
	ctx := t.Context()
	repo := NewMemoryRepository()

	settled := &domain.StreamAccountingSession{
		RequestID:         "req-stream-settled-prune",
		OrgID:             "org-stream",
		Endpoint:          "/v1/chat/completions",
		RequestedModel:    "gpt-4.1-mini",
		ReservationTokens: 20,
		Status:            domain.StreamAccountingSettled,
	}
	if err := repo.StartStreamAccounting(ctx, settled); err != nil {
		t.Fatalf("StartStreamAccounting settled: %v", err)
	}
	settled.Status = domain.StreamAccountingSettled
	if _, err := repo.SettleStreamAccounting(ctx, settled); err != nil {
		t.Fatalf("SettleStreamAccounting: %v", err)
	}

	staleClaim := &domain.StreamAccountingSession{
		RequestID:         "req-stream-claim-lease",
		OrgID:             "org-stream",
		Endpoint:          "/v1/chat/completions",
		RequestedModel:    "gpt-4.1-mini",
		ReservationTokens: 25,
	}
	if err := repo.StartStreamAccounting(ctx, staleClaim); err != nil {
		t.Fatalf("StartStreamAccounting staleClaim: %v", err)
	}
	claimed, err := repo.ClaimStaleStreamAccountingSessions(ctx, time.Now().UTC().Add(time.Hour), 10)
	if err != nil || len(claimed) != 1 || claimed[0].RequestID != staleClaim.RequestID {
		t.Fatalf("expected 1 claimed stale session, got %+v err=%v", claimed, err)
	}
	stillOpen, err := repo.GetStreamAccounting(ctx, staleClaim.RequestID)
	if err != nil || stillOpen.Status != domain.StreamAccountingStarted {
		t.Fatalf("expected claimed session to remain request_started until settled, got %+v err=%v", stillOpen, err)
	}
	secondClaim, err := repo.ClaimStaleStreamAccountingSessions(ctx, time.Now().UTC().Add(-time.Second), 10)
	if err != nil || len(secondClaim) != 0 {
		t.Fatalf("expected fresh claim lease to block duplicate claim, got %+v err=%v", secondClaim, err)
	}

	pruned, err := repo.PruneTerminalStreamAccountingSessionsBefore(ctx, time.Now().UTC().Add(time.Hour))
	if err != nil || pruned != 1 {
		t.Fatalf("expected 1 terminal session pruned, got pruned=%d err=%v", pruned, err)
	}
	if _, err := repo.GetStreamAccounting(ctx, staleClaim.RequestID); err != nil {
		t.Fatalf("expected active request_started session retained after prune, err=%v", err)
	}
}
