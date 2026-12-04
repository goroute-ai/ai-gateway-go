package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/redaction"
)

const auditSIEMOutboxGaugeName = "audit_siem"

func auditSIEMIdempotencyKey(logID string) string {
	key := "audit:" + logID
	if len(key) > 128 {
		sum := sha256.Sum256([]byte(logID))
		key = "audit:" + hex.EncodeToString(sum[:])
	}
	return key
}

func sanitizeAuditSIEMLog(log *domain.AuditLog) *domain.AuditLog {
	cp := *log
	cp.ID = strings.TrimSpace(cp.ID)
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	cp.Details = redaction.Map(cp.Details)
	cp.BeforeValue = redaction.Map(cp.BeforeValue)
	cp.AfterValue = redaction.Map(cp.AfterValue)
	return &cp
}

func (r *MemoryRepository) ConfigureAuditSIEMOutbox(limit int) {
	r.mu.Lock()
	r.auditSIEMOutboxEnabled = true
	r.auditSIEMOutboxLimit = limit
	r.mu.Unlock()
}

func (r *MemoryRepository) EnqueueAuditSIEMOutboxEvent(ctx context.Context, log *domain.AuditLog, limit int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if log == nil {
		return fmt.Errorf("enqueue audit SIEM event: nil log")
	}
	cp := sanitizeAuditSIEMLog(log)
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err := r.enqueueAuditSIEMOutboxLocked(cp, limit)
	return err
}

func (r *MemoryRepository) EnqueueAuditSIEMEvent(ctx context.Context, log *domain.AuditLog, limit int) error {
	return r.EnqueueAuditSIEMOutboxEvent(ctx, log, limit)
}

func (r *MemoryRepository) enqueueAuditSIEMOutboxLocked(log *domain.AuditLog, limit int) (bool, error) {
	key := auditSIEMIdempotencyKey(log.ID)
	if _, exists := r.auditSIEMOutboxKeys[key]; exists {
		return false, nil
	}
	if limit > 0 {
		var pending int
		for _, event := range r.auditSIEMOutbox {
			if event.Status == "pending" || event.Status == "processing" {
				pending++
			}
		}
		if pending >= limit {
			return false, ErrAuditSIEMOutboxCapacity
		}
	}
	now := time.Now().UTC()
	createdAt := log.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = now
	}
	event := &AuditSIEMOutboxEvent{
		ID:             uuid.NewString(),
		AuditLogID:     log.ID,
		IdempotencyKey: key,
		Log:            log,
		Status:         "pending",
		NextAttemptAt:  now,
		CreatedAt:      createdAt,
		UpdatedAt:      now,
	}
	r.auditSIEMOutbox[event.ID] = event
	r.auditSIEMOutboxKeys[key] = event.ID
	return true, nil
}

func (r *MemoryRepository) ClaimAuditSIEMOutboxBatch(ctx context.Context, owner string, limit int, lease time.Duration) ([]AuditSIEMOutboxEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(owner) == "" {
		return nil, fmt.Errorf("claim audit SIEM events: empty owner")
	}
	if limit <= 0 {
		limit = 50
	}
	if lease <= 0 {
		lease = time.Minute
	}
	now := time.Now().UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := make([]string, 0, len(r.auditSIEMOutbox))
	for id, event := range r.auditSIEMOutbox {
		if event.Status == "pending" && !event.NextAttemptAt.After(now) {
			ids = append(ids, id)
			continue
		}
		if event.Status == "processing" && event.LeaseUntil != nil && !event.LeaseUntil.After(now) {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := r.auditSIEMOutbox[ids[i]], r.auditSIEMOutbox[ids[j]]
		if a.CreatedAt.Equal(b.CreatedAt) {
			return ids[i] < ids[j]
		}
		return a.CreatedAt.Before(b.CreatedAt)
	})
	if len(ids) > limit {
		ids = ids[:limit]
	}
	leaseUntil := now.Add(lease)
	out := make([]AuditSIEMOutboxEvent, 0, len(ids))
	for _, id := range ids {
		event := r.auditSIEMOutbox[id]
		event.Status = "processing"
		event.AttemptCount++
		event.LeaseOwner = owner
		event.LeaseUntil = &leaseUntil
		event.UpdatedAt = now
		logCopy := *event.Log
		eventCopy := *event
		eventCopy.Log = &logCopy
		out = append(out, eventCopy)
	}
	return out, nil
}

func (r *MemoryRepository) ClaimAuditSIEMEvents(ctx context.Context, owner string, limit int, lease time.Duration) ([]AuditSIEMOutboxEvent, error) {
	return r.ClaimAuditSIEMOutboxBatch(ctx, owner, limit, lease)
}

func (r *MemoryRepository) ownedAuditSIEMEvents(owner string, ids []string) ([]*AuditSIEMOutboxEvent, error) {
	events := make([]*AuditSIEMOutboxEvent, 0, len(ids))
	for _, id := range ids {
		event := r.auditSIEMOutbox[id]
		if event == nil {
			return nil, fmt.Errorf("audit SIEM event %s: %w", id, ErrNotFound)
		}
		if event.Status != "processing" || event.LeaseOwner != owner {
			return nil, fmt.Errorf("audit SIEM event %s is not owned by %s", id, owner)
		}
		events = append(events, event)
	}
	return events, nil
}

func (r *MemoryRepository) RenewAuditSIEMOutboxLease(ctx context.Context, owner string, ids []string, lease time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	if lease <= 0 {
		lease = time.Minute
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	events, err := r.ownedAuditSIEMEvents(owner, ids)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	leaseUntil := now.Add(lease)
	for _, event := range events {
		event.LeaseUntil = &leaseUntil
		event.UpdatedAt = now
	}
	return nil
}

func (r *MemoryRepository) RenewAuditSIEMLease(ctx context.Context, owner string, ids []string, lease time.Duration) error {
	return r.RenewAuditSIEMOutboxLease(ctx, owner, ids, lease)
}

func (r *MemoryRepository) MarkAuditSIEMOutboxDelivered(ctx context.Context, owner string, ids []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	events, err := r.ownedAuditSIEMEvents(owner, ids)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, event := range events {
		event.Status = "delivered"
		event.LeaseOwner = ""
		event.LeaseUntil = nil
		event.LastError = ""
		event.DeliveredAt = &now
		event.UpdatedAt = now
	}
	return nil
}

func (r *MemoryRepository) MarkAuditSIEMEventsDelivered(ctx context.Context, owner string, ids []string) error {
	return r.MarkAuditSIEMOutboxDelivered(ctx, owner, ids)
}

func (r *MemoryRepository) MarkAuditSIEMOutboxRetry(ctx context.Context, owner string, ids []string, cause error, retryAt time.Time, maxAttempts int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	events, err := r.ownedAuditSIEMEvents(owner, ids)
	if err != nil {
		return err
	}
	message := auditSIEMErrorMessage(cause)
	now := time.Now().UTC()
	for _, event := range events {
		event.Status = "pending"
		if maxAttempts > 0 && event.AttemptCount >= maxAttempts {
			event.Status = "dead_letter"
		}
		event.NextAttemptAt = retryAt.UTC()
		event.LeaseOwner = ""
		event.LeaseUntil = nil
		event.LastError = message
		event.UpdatedAt = now
	}
	return nil
}

func (r *MemoryRepository) RetryAuditSIEMEvents(ctx context.Context, owner string, ids []string, cause error, retryAt time.Time, maxAttempts int) error {
	return r.MarkAuditSIEMOutboxRetry(ctx, owner, ids, cause, retryAt, maxAttempts)
}

func (r *MemoryRepository) MarkAuditSIEMOutboxDeadLetter(ctx context.Context, owner string, ids []string, cause error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	events, err := r.ownedAuditSIEMEvents(owner, ids)
	if err != nil {
		return err
	}
	message := auditSIEMErrorMessage(cause)
	now := time.Now().UTC()
	for _, event := range events {
		event.Status = "dead_letter"
		event.LeaseOwner = ""
		event.LeaseUntil = nil
		event.LastError = message
		event.UpdatedAt = now
	}
	return nil
}

func (r *MemoryRepository) GetAuditSIEMOutboxDepths(ctx context.Context) (int64, int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	var pending, dead int64
	for _, event := range r.auditSIEMOutbox {
		switch event.Status {
		case "pending", "processing":
			pending++
		case "dead_letter":
			dead++
		}
	}
	return pending, dead, nil
}

func (r *MemoryRepository) CountAuditSIEMEvents(ctx context.Context) (int64, int64, error) {
	return r.GetAuditSIEMOutboxDepths(ctx)
}

func (r *MemoryRepository) PruneDeliveredAuditSIEMOutbox(_ context.Context, before time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 1000
	}
	cutoff := before.UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	var removed int64
	for id, event := range r.auditSIEMOutbox {
		if removed >= int64(limit) {
			break
		}
		if event != nil && event.Status == "delivered" && event.DeliveredAt != nil && event.DeliveredAt.Before(cutoff) {
			delete(r.auditSIEMOutbox, id)
			delete(r.auditSIEMOutboxKeys, event.IdempotencyKey)
			removed++
		}
	}
	return removed, nil
}

func (r *MemoryRepository) PruneAuditSIEMEvents(ctx context.Context, before time.Time, limit int) (int64, error) {
	return r.PruneDeliveredAuditSIEMOutbox(ctx, before, limit)
}

func auditSIEMErrorMessage(cause error) string {
	if cause == nil {
		return ""
	}
	message := redaction.Error(cause)
	if len(message) > 2048 {
		message = message[:2048]
	}
	return message
}
