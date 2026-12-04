package storage

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func cloneStreamAccountingSession(in *domain.StreamAccountingSession) *domain.StreamAccountingSession {
	if in == nil {
		return nil
	}
	cp := *in
	cp.CandidateDeploymentIDs = append([]string(nil), in.CandidateDeploymentIDs...)
	if in.SettledAt != nil {
		t := *in.SettledAt
		cp.SettledAt = &t
	}
	return &cp
}

func validateStreamAccountingSession(session *domain.StreamAccountingSession) error {
	if session == nil || strings.TrimSpace(session.RequestID) == "" || strings.TrimSpace(session.OrgID) == "" {
		return errors.New("stream accounting request_id and org_id are required")
	}
	return nil
}

// StartStreamAccounting inserts a new request_started stream accounting session in memory.
func (r *MemoryRepository) StartStreamAccounting(_ context.Context, session *domain.StreamAccountingSession) error {
	if err := validateStreamAccountingSession(session); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.streamAccounting[session.RequestID]; exists {
		return fmt.Errorf("stream accounting session %q: %w", session.RequestID, ErrConflict)
	}
	cp := cloneStreamAccountingSession(session)
	now := time.Now().UTC()
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = now
	}
	if strings.TrimSpace(cp.SettlementID) == "" {
		cp.SettlementID = cp.RequestID
	}
	cp.UpdatedAt = now
	cp.Status = domain.StreamAccountingStarted
	r.streamAccounting[cp.RequestID] = cp
	return nil
}

// UpdateStreamAccounting updates an active request_started stream accounting session in memory.
func (r *MemoryRepository) UpdateStreamAccounting(_ context.Context, session *domain.StreamAccountingSession) error {
	if err := validateStreamAccountingSession(session); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	existing, ok := r.streamAccounting[session.RequestID]
	if !ok {
		return fmt.Errorf("stream accounting session %q: %w", session.RequestID, ErrNotFound)
	}
	if existing.Status != domain.StreamAccountingStarted {
		return fmt.Errorf("stream accounting session %q is terminal", session.RequestID)
	}
	cp := cloneStreamAccountingSession(session)
	cp.CreatedAt = existing.CreatedAt
	cp.Status = existing.Status
	cp.UpdatedAt = time.Now().UTC()
	r.streamAccounting[cp.RequestID] = cp
	return nil
}

// SettleStreamAccounting atomically transitions a session and returns the exactly-once billing decision.
func (r *MemoryRepository) SettleStreamAccounting(_ context.Context, session *domain.StreamAccountingSession) (domain.StreamSettlement, error) {
	if err := validateStreamAccountingSession(session); err != nil {
		return domain.StreamSettlement{}, err
	}
	if session.Status != domain.StreamAccountingSettled && session.Status != domain.StreamAccountingAbandoned {
		return domain.StreamSettlement{}, fmt.Errorf("invalid terminal stream accounting status %q", session.Status)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	existing, ok := r.streamAccounting[session.RequestID]
	if !ok {
		return domain.StreamSettlement{}, fmt.Errorf("stream accounting session %q: %w", session.RequestID, ErrNotFound)
	}
	settlementID := strings.TrimSpace(session.SettlementID)
	if settlementID == "" {
		settlementID = existing.SettlementID
	}
	if settlementID == "" {
		settlementID = session.RequestID
	}
	now := time.Now().UTC()
	cp := cloneStreamAccountingSession(session)
	cp.CreatedAt = existing.CreatedAt
	cp.UpdatedAt = now
	cp.SettlementID = settlementID
	cp.SettledAt = &now

	if session.Status == domain.StreamAccountingAbandoned {
		if existing.Status != domain.StreamAccountingStarted {
			return domain.StreamSettlement{Action: domain.StreamSettlementAlreadySettled}, nil
		}
		cp.Status = domain.StreamAccountingAbandoned
		cp.RecoveredEstimatedMicros = session.CostMicros
		r.streamAccounting[cp.RequestID] = cp
		return domain.StreamSettlement{
			Action:          domain.StreamSettlementFullCharge,
			SettlementID:    settlementID,
			DeltaMicros:     session.CostMicros,
			RecoveredMicros: session.CostMicros,
		}, nil
	}

	switch existing.Status {
	case domain.StreamAccountingStarted:
		cp.Status = domain.StreamAccountingSettled
		r.streamAccounting[cp.RequestID] = cp
		return domain.StreamSettlement{
			Action:       domain.StreamSettlementFullCharge,
			SettlementID: settlementID,
			DeltaMicros:  session.CostMicros,
		}, nil
	case domain.StreamAccountingAbandoned:
		delta := session.CostMicros - existing.RecoveredEstimatedMicros
		cp.Status = domain.StreamAccountingSettledAdjusted
		cp.RecoveredEstimatedMicros = existing.RecoveredEstimatedMicros
		cp.SettlementID = settlementID + ":adj"
		r.streamAccounting[cp.RequestID] = cp
		return domain.StreamSettlement{
			Action:          domain.StreamSettlementAdjustment,
			SettlementID:    cp.SettlementID,
			DeltaMicros:     delta,
			RecoveredMicros: existing.RecoveredEstimatedMicros,
		}, nil
	default:
		return domain.StreamSettlement{Action: domain.StreamSettlementAlreadySettled}, nil
	}
}

// TouchStreamAccountingSession refreshes an active session's heartbeat in memory.
func (r *MemoryRepository) TouchStreamAccountingSession(_ context.Context, requestID string, now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	session, ok := r.streamAccounting[strings.TrimSpace(requestID)]
	if !ok {
		return nil
	}
	if session.Status != domain.StreamAccountingStarted {
		return nil
	}
	session.UpdatedAt = now.UTC()
	return nil
}

// GetStreamAccounting loads a stream accounting session by request ID from memory.
func (r *MemoryRepository) GetStreamAccounting(_ context.Context, requestID string) (*domain.StreamAccountingSession, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	session, ok := r.streamAccounting[strings.TrimSpace(requestID)]
	if !ok {
		return nil, fmt.Errorf("stream accounting session %q: %w", requestID, ErrNotFound)
	}
	return cloneStreamAccountingSession(session), nil
}

// ClaimStaleStreamAccountingSessions leases stale request_started sessions by advancing updated_at
// while keeping status='request_started' until recovery spend persistence succeeds.
func (r *MemoryRepository) ClaimStaleStreamAccountingSessions(_ context.Context, olderThan time.Time, limit int) ([]*domain.StreamAccountingSession, error) {
	if limit <= 0 {
		limit = 100
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := make([]string, 0)
	for id, session := range r.streamAccounting {
		if session != nil && session.Status == domain.StreamAccountingStarted && !session.UpdatedAt.After(olderThan) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > limit {
		ids = ids[:limit]
	}
	out := make([]*domain.StreamAccountingSession, 0, len(ids))
	now := time.Now().UTC()
	for _, id := range ids {
		cp := cloneStreamAccountingSession(r.streamAccounting[id])
		cp.UpdatedAt = now
		r.streamAccounting[id] = cp
		out = append(out, cloneStreamAccountingSession(cp))
	}
	return out, nil
}

// RecoverAbandonedStreamAccounting claims stale request_started sessions and marks them abandoned.
func (r *MemoryRepository) RecoverAbandonedStreamAccounting(_ context.Context, olderThan time.Time, limit int) ([]*domain.StreamAccountingSession, error) {
	if limit <= 0 {
		limit = 100
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := make([]string, 0)
	for id, session := range r.streamAccounting {
		if session != nil && session.Status == domain.StreamAccountingStarted && !session.UpdatedAt.After(olderThan) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > limit {
		ids = ids[:limit]
	}
	out := make([]*domain.StreamAccountingSession, 0, len(ids))
	now := time.Now().UTC()
	for _, id := range ids {
		cp := cloneStreamAccountingSession(r.streamAccounting[id])
		cp.Status = domain.StreamAccountingAbandoned
		cp.ErrorCode = "stream_accounting_abandoned"
		cp.UpdatedAt = now
		cp.SettledAt = &now
		r.streamAccounting[id] = cp
		out = append(out, cloneStreamAccountingSession(cp))
	}
	return out, nil
}

// PruneTerminalStreamAccountingSessionsBefore deletes settled or abandoned sessions older than before.
func (r *MemoryRepository) PruneTerminalStreamAccountingSessionsBefore(_ context.Context, before time.Time) (int64, error) {
	cutoff := before.UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	var removed int64
	for id, session := range r.streamAccounting {
		if session == nil || (session.Status != domain.StreamAccountingSettled && session.Status != domain.StreamAccountingSettledAdjusted && session.Status != domain.StreamAccountingAbandoned) {
			continue
		}
		ts := session.UpdatedAt
		if session.SettledAt != nil {
			ts = *session.SettledAt
		}
		if ts.Before(cutoff) {
			delete(r.streamAccounting, id)
			removed++
		}
	}
	return removed, nil
}
