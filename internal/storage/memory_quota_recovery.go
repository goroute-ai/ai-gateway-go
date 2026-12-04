package storage

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

func cloneQuotaRecoveryOperation(in *QuotaRecoveryOperation) *QuotaRecoveryOperation {
	if in == nil {
		return nil
	}
	cp := *in
	cp.Compensations = make([]QuotaCompensation, len(in.Compensations))
	for i, step := range in.Compensations {
		cp.Compensations[i] = QuotaCompensation{Script: step.Script, Keys: append([]string(nil), step.Keys...), Args: append([]any(nil), step.Args...)}
	}
	return &cp
}

func (r *MemoryRepository) CreateQuotaRecoveryOperation(_ context.Context, op *QuotaRecoveryOperation) error {
	if op == nil || strings.TrimSpace(op.OperationID) == "" || len(op.Compensations) == 0 {
		return fmt.Errorf("quota recovery operation_id and compensations are required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.quotaRecovery[op.OperationID]; exists {
		return fmt.Errorf("quota recovery operation %q: %w", op.OperationID, ErrConflict)
	}
	cp := cloneQuotaRecoveryOperation(op)
	now := time.Now().UTC()
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = now
	}
	cp.UpdatedAt = now
	cp.Status = "pending"
	r.quotaRecovery[cp.OperationID] = cp
	return nil
}

func (r *MemoryRepository) CompleteQuotaRecoveryOperation(_ context.Context, operationID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	op, ok := r.quotaRecovery[strings.TrimSpace(operationID)]
	if !ok {
		return fmt.Errorf("quota recovery operation %q: %w", operationID, ErrNotFound)
	}
	if op.Status == "completed" {
		return nil
	}
	op.Status = "completed"
	op.LastError = ""
	op.UpdatedAt = time.Now().UTC()
	return nil
}

func (r *MemoryRepository) ClaimQuotaRecoveryOperations(_ context.Context, limit int, lease time.Duration) ([]*QuotaRecoveryOperation, error) {
	if limit <= 0 {
		limit = 100
	}
	if lease <= 0 {
		lease = time.Minute
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	var pending []*QuotaRecoveryOperation
	for _, op := range r.quotaRecovery {
		if op.Status == "pending" && !op.LeaseUntil.After(now) {
			pending = append(pending, op)
		}
	}
	sort.Slice(pending, func(i, j int) bool {
		if pending[i].CreatedAt.Equal(pending[j].CreatedAt) {
			return pending[i].OperationID < pending[j].OperationID
		}
		return pending[i].CreatedAt.Before(pending[j].CreatedAt)
	})
	if len(pending) > limit {
		pending = pending[:limit]
	}
	out := make([]*QuotaRecoveryOperation, 0, len(pending))
	for _, op := range pending {
		op.LeaseUntil = now.Add(lease)
		op.UpdatedAt = now
		out = append(out, cloneQuotaRecoveryOperation(op))
	}
	return out, nil
}

func (r *MemoryRepository) RetryQuotaRecoveryOperation(_ context.Context, operationID, lastError string, leaseUntil time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	op, ok := r.quotaRecovery[strings.TrimSpace(operationID)]
	if !ok {
		return fmt.Errorf("quota recovery operation %q: %w", operationID, ErrNotFound)
	}
	op.Status = "pending"
	op.LastError = lastError
	op.LeaseUntil = leaseUntil.UTC()
	op.UpdatedAt = time.Now().UTC()
	return nil
}

func (r *MemoryRepository) PruneQuotaRecoveryOperations(_ context.Context, before time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 1000
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cutoff := before.UTC()
	var removed int64
	for id, op := range r.quotaRecovery {
		if removed >= int64(limit) {
			break
		}
		if op.Status == "completed" && op.UpdatedAt.Before(cutoff) {
			delete(r.quotaRecovery, id)
			removed++
		}
	}
	return removed, nil
}
