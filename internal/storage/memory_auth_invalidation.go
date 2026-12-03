package storage

import (
	"context"
	"errors"
	"strings"
	"time"
)

func (r *MemoryRepository) appendAuthInvalidationLocked(ev AuthInvalidationRecord) int64 {
	evType := strings.TrimSpace(ev.EventType)
	entityID := strings.TrimSpace(ev.EntityID)
	if evType == "" || entityID == "" {
		return 0
	}
	r.authInvalidationNextSeq++
	now := ev.CreatedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rec := AuthInvalidationRecord{
		Seq:       r.authInvalidationNextSeq,
		EventType: evType,
		EntityID:  entityID,
		KeyHash:   strings.TrimSpace(ev.KeyHash),
		OrgID:     strings.TrimSpace(ev.OrgID),
		TeamID:    strings.TrimSpace(ev.TeamID),
		CreatedAt: now,
	}
	r.authInvalidationEvents = append(r.authInvalidationEvents, rec)
	return rec.Seq
}

// AppendAuthInvalidationEvent appends a durable invalidation event row in memory.
func (r *MemoryRepository) AppendAuthInvalidationEvent(_ context.Context, ev AuthInvalidationRecord) (int64, error) {
	if strings.TrimSpace(ev.EventType) == "" || strings.TrimSpace(ev.EntityID) == "" {
		return 0, errors.New("auth invalidation event_type and entity_id are required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.appendAuthInvalidationLocked(ev), nil
}

// ListAuthInvalidationEventsAfter returns ordered invalidation events with seq > afterSeq
// along with minAvailableSeq and latestSeq so replicas can detect retention gaps.
func (r *MemoryRepository) ListAuthInvalidationEventsAfter(_ context.Context, afterSeq int64, limit int) ([]AuthInvalidationRecord, int64, int64, error) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	var minSeq, maxSeq int64
	if len(r.authInvalidationEvents) > 0 {
		minSeq = r.authInvalidationEvents[0].Seq
		maxSeq = r.authInvalidationEvents[len(r.authInvalidationEvents)-1].Seq
	} else {
		maxSeq = r.authInvalidationNextSeq
	}

	var out []AuthInvalidationRecord
	for _, ev := range r.authInvalidationEvents {
		if ev.Seq <= afterSeq {
			continue
		}
		out = append(out, ev)
		if len(out) >= limit {
			break
		}
	}
	return out, minSeq, maxSeq, nil
}

// GetAuthInvalidationCursor loads the last replayed sequence for replicaID.
func (r *MemoryRepository) GetAuthInvalidationCursor(_ context.Context, replicaID string) (int64, bool, error) {
	replicaID = strings.TrimSpace(replicaID)
	if replicaID == "" {
		return 0, false, errors.New("replica_id is required")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	seq, ok := r.authInvalidationCursors[replicaID]
	return seq, ok, nil
}

// UpsertAuthInvalidationCursor persists the monotonic replay cursor for replicaID.
func (r *MemoryRepository) UpsertAuthInvalidationCursor(_ context.Context, replicaID string, lastSeq int64) error {
	replicaID = strings.TrimSpace(replicaID)
	if replicaID == "" {
		return errors.New("replica_id is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur, ok := r.authInvalidationCursors[replicaID]; !ok || lastSeq > cur {
		r.authInvalidationCursors[replicaID] = lastSeq
	}
	if r.authInvalidationCursorUpdatedAt == nil {
		r.authInvalidationCursorUpdatedAt = make(map[string]time.Time)
	}
	r.authInvalidationCursorUpdatedAt[replicaID] = time.Now().UTC()
	return nil
}

// PruneStaleAuthInvalidationCursorsBefore deletes inactive replica cursors not updated since before.
func (r *MemoryRepository) PruneStaleAuthInvalidationCursorsBefore(_ context.Context, before time.Time) (int64, error) {
	cutoff := before.UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	var removed int64
	for replicaID := range r.authInvalidationCursors {
		updatedAt := r.authInvalidationCursorUpdatedAt[replicaID]
		if updatedAt.Before(cutoff) {
			delete(r.authInvalidationCursors, replicaID)
			delete(r.authInvalidationCursorUpdatedAt, replicaID)
			removed++
		}
	}
	return removed, nil
}

// PruneAuthInvalidationEventsBefore deletes retained invalidation events older than before
// while preserving any events still needed by active replay cursors.
func (r *MemoryRepository) PruneAuthInvalidationEventsBefore(_ context.Context, before time.Time) (int64, error) {
	cutoff := before.UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	hasCursors := len(r.authInvalidationCursors) > 0
	var minCursorSeq int64
	first := true
	for _, seq := range r.authInvalidationCursors {
		if first || seq < minCursorSeq {
			minCursorSeq = seq
			first = false
		}
	}
	kept := r.authInvalidationEvents[:0]
	var removed int64
	for _, ev := range r.authInvalidationEvents {
		if ev.CreatedAt.Before(cutoff) && (!hasCursors || ev.Seq <= minCursorSeq) {
			removed++
			continue
		}
		kept = append(kept, ev)
	}
	r.authInvalidationEvents = kept
	return removed, nil
}
