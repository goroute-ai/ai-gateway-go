package cache

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCoalesceCollapsesIdenticalMisses(t *testing.T) {
	rc := NewLocalResponseCache(true, time.Hour, 16)
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	var leaders atomic.Int32
	var followers atomic.Int32

	run := func() {
		_, coalesced, err := Coalesce(rc, "same-key", func() (int, error) {
			if calls.Add(1) == 1 {
				close(entered)
			}
			<-release
			return 42, nil
		})
		if err != nil {
			t.Errorf("Coalesce returned error: %v", err)
			return
		}
		if coalesced {
			followers.Add(1)
		} else {
			leaders.Add(1)
		}
	}

	const goroutines = 20
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			run()
		}()
	}
	<-entered
	// Give the remaining goroutines time to join the in-flight singleflight call.
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("upstream calls = %d, want 1 coalesced call", got)
	}
	if got := leaders.Load(); got != 1 {
		t.Fatalf("leaders = %d, want exactly 1 executing leader for billing and cache population", got)
	}
	if got := followers.Load(); got != goroutines-1 {
		t.Fatalf("followers = %d, want %d coalesced followers", got, goroutines-1)
	}
}

func TestCoalesceDoesNotCrossPrincipalKeys(t *testing.T) {
	rc := NewLocalResponseCache(true, time.Hour, 16)
	var calls atomic.Int32
	var wg sync.WaitGroup
	wg.Add(2)
	for _, key := range []string{"principal-a", "principal-b"} {
		key := key
		go func() {
			defer wg.Done()
			_, _, _ = Coalesce(rc, key, func() (int, error) {
				calls.Add(1)
				time.Sleep(20 * time.Millisecond)
				return 1, nil
			})
		}()
	}
	wg.Wait()
	if got := calls.Load(); got != 2 {
		t.Fatalf("upstream calls = %d, want 2 distinct principal calls", got)
	}
}
