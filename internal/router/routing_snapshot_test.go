package router

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubRevisionRepo struct {
	rev atomic.Uint64
}

func (r *stubRevisionRepo) RoutingRevision() uint64 {
	return r.rev.Load()
}

func TestRoutingSnapshot_RevisionBumpDuringLoadDoesNotDeadlockOrCacheStale(t *testing.T) {
	t.Parallel()

	repo := &stubRevisionRepo{}
	snap := newRoutingSnapshot(repo, time.Minute)

	done := make(chan struct{})
	var got string
	var err error
	go func() {
		defer close(done)
		got, err = fetchSnapshotEntry(
			snap,
			&snap.groupListMu,
			&map[string]snapshotEntry[string]{},
			"org_1",
			func() (string, error) {
				// Simulate a concurrent admin mutation bumping RoutingRevision
				// while the cache-miss DB load is in flight.
				repo.rev.Add(1)
				return "stale-value", nil
			},
			func(v string) string { return v },
		)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("fetchSnapshotEntry deadlocked when RoutingRevision bumped during load")
	}

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "stale-value" {
		t.Fatalf("got %q, want stale-value", got)
	}

	// Verify the stale value was NOT cached under the bumped generation.
	cache := map[string]snapshotEntry[string]{}
	var calls atomic.Int32
	v1, err := fetchSnapshotEntry(
		snap,
		&snap.groupListMu,
		&cache,
		"org_1",
		func() (string, error) {
			if calls.Add(1) == 1 {
				repo.rev.Add(1)
				return "v1-stale", nil
			}
			return "v2-fresh", nil
		},
		func(v string) string { return v },
	)
	if err != nil || v1 != "v1-stale" {
		t.Fatalf("first load = (%q, %v), want (v1-stale, nil)", v1, err)
	}
	v2, err := fetchSnapshotEntry(
		snap,
		&snap.groupListMu,
		&cache,
		"org_1",
		func() (string, error) {
			calls.Add(1)
			return "v2-fresh", nil
		},
		func(v string) string { return v },
	)
	if err != nil || v2 != "v2-fresh" {
		t.Fatalf("second load = (%q, %v), want (v2-fresh, nil) (stale value was cached)", v2, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 loads (stale miss not cached), got %d", calls.Load())
	}
}

func TestRoutingSnapshot_ConcurrentRevisionBumpsAndInvalidations(t *testing.T) {
	t.Parallel()

	repo := &stubRevisionRepo{}
	snap := newRoutingSnapshot(repo, time.Minute)
	cache := map[string]snapshotEntry[int]{}

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 200 {
				if (worker+i)%5 == 0 {
					repo.rev.Add(1)
				}
				if (worker+i)%11 == 0 {
					snap.invalidate()
				}
				_, _ = fetchSnapshotEntry(
					snap,
					&snap.groupListMu,
					&cache,
					"org_hot",
					func() (int, error) {
						if i%7 == 0 {
							repo.rev.Add(1)
						}
						return i, nil
					},
					func(v int) int { return v },
				)
			}
		}(g)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent routing snapshot operations deadlocked")
	}
}
