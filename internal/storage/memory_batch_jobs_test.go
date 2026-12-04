package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestMemoryBatchJobs_LeaseExpiryAndCrossWorkerRecovery(t *testing.T) {
	ctx := context.Background()
	repo := NewMemoryRepository()
	batch := &domain.CanonicalBatch{
		ID:               "batch-ha",
		OrgID:            "org-ha",
		InputFileID:      "file-ha",
		Endpoint:         "/v1/chat/completions",
		Status:           "validating",
		CompletionWindow: "24h",
		CreatedAt:        time.Now().UTC().Add(-time.Minute),
	}
	if err := repo.CreateBatch(ctx, batch); err != nil {
		t.Fatalf("create batch: %v", err)
	}

	claimed, err := repo.ClaimNextBatchJob(ctx, "worker-a", 20*time.Millisecond, 1)
	if err != nil || claimed == nil {
		t.Fatalf("worker-a claim: batch=%v err=%v", claimed, err)
	}
	if claimed.LeaseOwner != "worker-a" || claimed.AttemptCount != 1 || claimed.Status != "in_progress" {
		t.Fatalf("unexpected worker-a claim: %+v", claimed)
	}
	ok, err := repo.RenewBatchJobLease(ctx, claimed.ID, "worker-a", 20*time.Millisecond, 5)
	if err != nil || !ok {
		t.Fatalf("renew worker-a lease: ok=%v err=%v", ok, err)
	}
	checkpointed, _ := repo.GetBatch(ctx, batch.OrgID, batch.ID)
	if checkpointed.CheckpointLine != 5 {
		t.Fatalf("expected checkpoint 5, got %d", checkpointed.CheckpointLine)
	}

	time.Sleep(30 * time.Millisecond)

	// worker-a can no longer renew after expiry.
	if ok, err := repo.RenewBatchJobLease(ctx, claimed.ID, "worker-a", 20*time.Millisecond, 6); err != nil || ok {
		t.Fatalf("expected expired worker-a renewal to fail, ok=%v err=%v", ok, err)
	}

	// worker-b claims the expired lease, resets nothing, and increments attempts.
	recovered, err := repo.ClaimNextBatchJob(ctx, "worker-b", time.Minute, 1)
	if err != nil || recovered == nil {
		t.Fatalf("worker-b claim: batch=%v err=%v", recovered, err)
	}
	if recovered.ID != claimed.ID || recovered.LeaseOwner != "worker-b" || recovered.AttemptCount != 2 {
		t.Fatalf("unexpected recovered claim: %+v", recovered)
	}

	finished := time.Now().UTC()
	if err := repo.FinalizeBatchJob(ctx, recovered.ID, "worker-b", "completed", "file-out", "", domain.BatchCounts{Total: 20, Completed: 20}, "", &finished); err != nil {
		t.Fatalf("finalize recovered batch: %v", err)
	}
	final, _ := repo.GetBatch(ctx, batch.OrgID, batch.ID)
	if final.Status != "completed" || final.OutputFileID != "file-out" || final.LeaseOwner != "" {
		t.Fatalf("unexpected final batch: %+v", final)
	}
}

func TestMemoryBatchJobs_PerOrgConcurrencyCap(t *testing.T) {
	ctx := context.Background()
	repo := NewMemoryRepository()
	now := time.Now().UTC()
	for _, id := range []string{"batch-1", "batch-2"} {
		if err := repo.CreateBatch(ctx, &domain.CanonicalBatch{
			ID: id, OrgID: "org-cap", InputFileID: "file-cap", Endpoint: "/v1/chat/completions",
			Status: "validating", CompletionWindow: "24h", CreatedAt: now,
		}); err != nil {
			t.Fatalf("create %s: %v", id, err)
		}
	}
	first, err := repo.ClaimNextBatchJob(ctx, "worker-1", time.Minute, 1)
	if err != nil || first == nil {
		t.Fatalf("first claim: %v %v", first, err)
	}
	second, err := repo.ClaimNextBatchJob(ctx, "worker-2", time.Minute, 1)
	if err != nil {
		t.Fatalf("second claim error: %v", err)
	}
	if second != nil {
		t.Fatalf("expected per-org cap to block second claim, got %+v", second)
	}

	finished := time.Now().UTC()
	if err := repo.FinalizeBatchJob(ctx, first.ID, "worker-1", "completed", "", "", first.RequestCounts, "", &finished); err != nil {
		t.Fatalf("finalize first: %v", err)
	}
	second, err = repo.ClaimNextBatchJob(ctx, "worker-2", time.Minute, 1)
	if err != nil || second == nil {
		t.Fatalf("expected claim after finalize: %v %v", second, err)
	}
}

func TestMemoryBatchJobs_TerminalCancelAndFinalizeGuards(t *testing.T) {
	ctx := context.Background()
	repo := NewMemoryRepository()
	if err := repo.CreateBatch(ctx, &domain.CanonicalBatch{
		ID: "batch-cancel", OrgID: "org-cancel", InputFileID: "file-cancel", Endpoint: "/v1/chat/completions",
		Status: "validating", CompletionWindow: "24h", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("create batch: %v", err)
	}
	cancelled, err := repo.CancelBatchIfNonTerminal(ctx, "org-cancel", "batch-cancel")
	if err != nil || cancelled.Status != "cancelled" {
		t.Fatalf("cancel validating batch: %+v err=%v", cancelled, err)
	}
	if _, err := repo.CancelBatchIfNonTerminal(ctx, "org-cancel", "batch-cancel"); !errors.Is(err, ErrBatchAlreadyTerminal) {
		t.Fatalf("expected ErrBatchAlreadyTerminal on second cancel, got %v", err)
	}
	if err := repo.FinalizeBatchJob(ctx, "batch-cancel", "worker", "completed", "", "", domain.BatchCounts{}, "", nil); !errors.Is(err, ErrBatchAlreadyTerminal) {
		t.Fatalf("expected terminal finalize guard, got %v", err)
	}
}
