package storage

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/redaction"
)

func (r *MemoryRepository) EnqueueAuditSIEMEvent(ctx context.Context, log *domain.AuditLog, limit int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if log == nil {
		return fmt.Errorf("enqueue audit SIEM event: nil log")
	}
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
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.auditSIEMOutbox[cp.ID]; exists {
		return nil
	}
	if limit > 0 {
		var pending int
		for _, event := range r.auditSIEMOutbox {
			if event.Status == "pending" || event.Status == "processing" {
				pending++
			}
		}
		if pending >= limit {
			return ErrAuditSIEMOutboxCapacity
		}
	}
	r.auditSIEMOutbox[cp.ID] = &AuditSIEMOutboxEvent{ID: cp.ID, Log: &cp, Status: "pending", NextAttemptAt: time.Now().UTC(), CreatedAt: cp.CreatedAt}
	return nil
}

func (r *MemoryRepository) ClaimAuditSIEMEvents(ctx context.Context, owner string, limit int, lease time.Duration) ([]AuditSIEMOutboxEvent, error) {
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
		if event.Status == "pending" && !event.NextAttemptAt.After(now) || event.Status == "processing" && !event.NextAttemptAt.After(now) {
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
	out := make([]AuditSIEMOutboxEvent, 0, len(ids))
	for _, id := range ids {
		event := r.auditSIEMOutbox[id]
		event.Status = "processing"
		event.AttemptCount++
		event.LockOwner = owner
		lockedAt := now
		event.LockedAt = &lockedAt
		event.NextAttemptAt = now.Add(lease)
		logCopy := *event.Log
		eventCopy := *event
		eventCopy.Log = &logCopy
		out = append(out, eventCopy)
	}
	return out, nil
}

func (r *MemoryRepository) ownedAuditSIEMEvents(owner string, ids []string) ([]*AuditSIEMOutboxEvent, error) {
	events := make([]*AuditSIEMOutboxEvent, 0, len(ids))
	for _, id := range ids {
		event := r.auditSIEMOutbox[id]
		if event == nil {
			return nil, fmt.Errorf("audit SIEM event %s: %w", id, ErrNotFound)
		}
		if event.Status != "processing" || event.LockOwner != owner {
			return nil, fmt.Errorf("audit SIEM event %s is not owned by %s", id, owner)
		}
		events = append(events, event)
	}
	return events, nil
}

func (r *MemoryRepository) RenewAuditSIEMLease(ctx context.Context, owner string, ids []string, lease time.Duration) error {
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
	for _, event := range events {
		event.LockedAt = &now
		event.NextAttemptAt = now.Add(lease)
	}
	return nil
}

func (r *MemoryRepository) MarkAuditSIEMEventsDelivered(ctx context.Context, owner string, ids []string) error {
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
	for _, event := range events {
		event.Status = "delivered"
		event.LockOwner = ""
		event.LockedAt = nil
		event.LastError = ""
	}
	return nil
}

func (r *MemoryRepository) RetryAuditSIEMEvents(ctx context.Context, owner string, ids []string, cause error, retryAt time.Time, maxAttempts int) error {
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
	message := ""
	if cause != nil {
		message = cause.Error()
		if len(message) > 2048 {
			message = message[:2048]
		}
	}
	for _, event := range events {
		event.Status = "pending"
		if event.AttemptCount >= maxAttempts {
			event.Status = "dead_letter"
		}
		event.NextAttemptAt = retryAt.UTC()
		event.LockOwner = ""
		event.LockedAt = nil
		event.LastError = message
	}
	return nil
}

func (r *MemoryRepository) CountAuditSIEMEvents(ctx context.Context) (int64, int64, error) {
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
