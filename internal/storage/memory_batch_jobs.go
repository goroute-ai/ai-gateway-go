package storage

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func sanitizeLeaseOwner(workerID string) string {
	if workerID == "" {
		return "batch-worker"
	}
	return workerID
}

// ClaimNextBatchJob leases the oldest claimable in-memory batch for workerID.
func (r *MemoryRepository) ClaimNextBatchJob(ctx context.Context, workerID string, leaseTTL time.Duration, maxPerOrgInFlight int) (*domain.CanonicalBatch, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	workerID = sanitizeLeaseOwner(workerID)

	candidates := make([]*domain.CanonicalBatch, 0, len(r.batches))
	for _, b := range r.batches {
		if b.Status == "validating" {
			candidates = append(candidates, b)
			continue
		}
		if b.Status == "in_progress" && (b.LeaseUntil == nil || !b.LeaseUntil.After(now)) {
			candidates = append(candidates, b)
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].CreatedAt.Before(candidates[j].CreatedAt) })

	for _, b := range candidates {
		if maxPerOrgInFlight > 0 && r.activeOrgLeasesLocked(b.OrgID, b.ID, now) >= maxPerOrgInFlight {
			continue
		}
		if b.Status == "validating" {
			b.CheckpointLine = 0
			b.LastError = ""
		}
		leaseUntil := now.Add(leaseTTL)
		b.Status = "in_progress"
		b.LeaseOwner = workerID
		b.LeaseUntil = &leaseUntil
		b.AttemptCount++
		cp := *b
		return &cp, nil
	}
	return nil, nil
}

func (r *MemoryRepository) activeOrgLeasesLocked(orgID, excludeBatchID string, now time.Time) int {
	count := 0
	for _, b := range r.batches {
		if b.ID == excludeBatchID || b.OrgID != orgID || b.LeaseOwner == "" {
			continue
		}
		if b.Status != "in_progress" && b.Status != "cancelling" {
			continue
		}
		if b.LeaseUntil != nil && b.LeaseUntil.After(now) {
			count++
		}
	}
	return count
}

// RenewBatchJobLease extends an in-memory lease for workerID.
func (r *MemoryRepository) RenewBatchJobLease(ctx context.Context, batchID, workerID string, leaseTTL time.Duration, checkpointLine int64) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.batches[batchID]
	if !ok {
		return false, nil
	}
	now := time.Now().UTC()
	workerID = sanitizeLeaseOwner(workerID)
	if b.Status != "in_progress" || b.LeaseOwner != workerID || b.LeaseUntil == nil || !b.LeaseUntil.After(now) {
		return false, nil
	}
	leaseUntil := now.Add(leaseTTL)
	b.LeaseUntil = &leaseUntil
	if checkpointLine > b.CheckpointLine {
		b.CheckpointLine = checkpointLine
	}
	return true, nil
}

// CancelBatchIfNonTerminal transitions a non-terminal in-memory batch to cancelled.
func (r *MemoryRepository) CancelBatchIfNonTerminal(ctx context.Context, orgID, batchID string) (*domain.CanonicalBatch, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.batches[batchID]
	if !ok || b.OrgID != orgID {
		return nil, fmt.Errorf("batch %s not found", batchID)
	}
	if batchStatusTerminal(b.Status) {
		return nil, ErrBatchAlreadyTerminal
	}
	now := time.Now().UTC()
	b.Status = "cancelled"
	b.CompletedAt = &now
	b.LeaseUntil = &now
	b.LeaseOwner = ""
	cp := *b
	return &cp, nil
}

// FinalizeBatchJob transitions a leased in-memory batch only while workerID owns it.
func (r *MemoryRepository) FinalizeBatchJob(ctx context.Context, batchID, workerID, status, outputFileID, errorFileID string, counts domain.BatchCounts, lastError string, completedAt *time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.batches[batchID]
	if !ok {
		return fmt.Errorf("batch %s not found", batchID)
	}
	workerID = sanitizeLeaseOwner(workerID)
	if batchStatusTerminal(b.Status) || b.LeaseOwner != workerID {
		return ErrBatchAlreadyTerminal
	}
	b.Status = status
	if outputFileID != "" {
		b.OutputFileID = outputFileID
	}
	if errorFileID != "" {
		b.ErrorFileID = errorFileID
	}
	b.RequestCounts = counts
	b.LastError = lastError
	b.CompletedAt = completedAt
	b.LeaseOwner = ""
	b.LeaseUntil = nil
	return nil
}
