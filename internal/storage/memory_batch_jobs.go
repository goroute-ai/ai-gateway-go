package storage

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func (r *MemoryRepository) ClaimBatchJobs(ctx context.Context, owner string, limit int, lease time.Duration) ([]*domain.CanonicalBatch, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if owner == "" {
		return nil, fmt.Errorf("batch job owner is required")
	}
	if limit <= 0 {
		limit = 1
	}
	if lease <= 0 {
		lease = 30 * time.Second
	}
	now := time.Now().UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	candidates := make([]*domain.CanonicalBatch, 0)
	for _, batch := range r.batches {
		if (batch.Status == "validating" || batch.Status == "in_progress") && !batch.JobNextAttemptAt.After(now) {
			candidates = append(candidates, batch)
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].CreatedAt.Before(candidates[j].CreatedAt) })
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	out := make([]*domain.CanonicalBatch, 0, len(candidates))
	for _, batch := range candidates {
		batch.Status = "in_progress"
		batch.JobOwner = owner
		batch.JobAttemptCount++
		expires := now.Add(lease)
		batch.JobLeaseExpiresAt = &expires
		batch.JobNextAttemptAt = expires
		cp := *batch
		out = append(out, &cp)
	}
	return out, nil
}

func (r *MemoryRepository) RenewBatchJob(ctx context.Context, owner, batchID string, lease time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if lease <= 0 {
		lease = 30 * time.Second
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	batch := r.batches[batchID]
	if batch == nil || batch.JobOwner != owner || isTerminalBatchStatus(batch.Status) {
		return ErrBatchJobNotOwned
	}
	expires := time.Now().UTC().Add(lease)
	batch.JobLeaseExpiresAt = &expires
	batch.JobNextAttemptAt = expires
	return nil
}

func (r *MemoryRepository) RetryBatchJob(ctx context.Context, owner, batchID string, retryAt time.Time, maxAttempts int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	batch := r.batches[batchID]
	if batch == nil || batch.JobOwner != owner || isTerminalBatchStatus(batch.Status) {
		return ErrBatchJobNotOwned
	}
	batch.JobOwner = ""
	batch.JobLeaseExpiresAt = nil
	batch.JobNextAttemptAt = retryAt.UTC()
	if maxAttempts > 0 && batch.JobAttemptCount >= maxAttempts {
		now := time.Now().UTC()
		batch.Status = "failed"
		batch.CompletedAt = &now
	} else {
		batch.Status = "validating"
	}
	return nil
}

func (r *MemoryRepository) CancelBatch(ctx context.Context, orgID, batchID string) (*domain.CanonicalBatch, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	batch := r.batches[batchID]
	if batch == nil || orgID != "" && batch.OrgID != orgID {
		return nil, fmt.Errorf("batch %s: %w", batchID, ErrNotFound)
	}
	if isTerminalBatchStatus(batch.Status) {
		return nil, ErrBatchTerminal
	}
	now := time.Now().UTC()
	batch.Status = "cancelled"
	batch.JobCancelRequested = true
	batch.JobOwner = ""
	batch.JobLeaseExpiresAt = nil
	batch.CompletedAt = &now
	cp := *batch
	return &cp, nil
}
