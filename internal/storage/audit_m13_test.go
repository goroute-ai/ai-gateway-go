package storage

import (
	"context"
	"testing"
	"time"
)

func TestAuditM13InvalidationPruningProtectsActiveCursors(t *testing.T) {
	ctx := context.Background()
	repo := NewMemoryRepository()
	for _, entityID := range []string{"key-1", "key-2", "key-3"} {
		if _, err := repo.AppendAuthInvalidationEvent(ctx, AuthInvalidationRecord{
			EventType: InvalidationEventTypeKey, EntityID: entityID, KeyHash: entityID + "-hash", CreatedAt: time.Now().Add(-time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.UpsertAuthInvalidationCursor(ctx, "lagging-replica", 2); err != nil {
		t.Fatal(err)
	}
	removed, err := repo.PruneAuthInvalidationEventsBefore(ctx, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if removed != 2 {
		t.Fatalf("expected only the two replayed events to be pruned, got %d", removed)
	}
	events, minSeq, maxSeq, err := repo.ListAuthInvalidationEventsAfter(ctx, 0, 10)
	if err != nil || len(events) != 1 || events[0].Seq != 3 || minSeq != 3 || maxSeq != 3 {
		t.Fatalf("event needed by lagging cursor was pruned: events=%+v min=%d max=%d err=%v", events, minSeq, maxSeq, err)
	}

	if err := repo.UpsertAuthInvalidationCursor(ctx, "lagging-replica", 3); err != nil {
		t.Fatal(err)
	}
	removed, err = repo.PruneAuthInvalidationEventsBefore(ctx, time.Now().Add(time.Hour))
	if err != nil || removed != 1 {
		t.Fatalf("expected final event to prune after cursor advance, removed=%d err=%v", removed, err)
	}
}

func TestAuditM13InvalidationPruningWithoutCursorsIsConservative(t *testing.T) {
	repo := NewMemoryRepository()
	if _, err := repo.AppendAuthInvalidationEvent(context.Background(), AuthInvalidationRecord{
		EventType: InvalidationEventTypeKey, EntityID: "key-1", CreatedAt: time.Now().Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	removed, err := repo.PruneAuthInvalidationEventsBefore(context.Background(), time.Now().Add(time.Hour))
	if err != nil || removed != 0 {
		t.Fatalf("pruning without replay cursors must be conservative, removed=%d err=%v", removed, err)
	}
}
