package router

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestLoadBalancer_CloseStopsWorkerAndIsIdempotent(t *testing.T) {
	t.Run("nil_and_unstarted_close", func(t *testing.T) {
		var nilLB *LoadBalancer
		nilLB.Close()

		mr := miniredis.RunT(t)
		rf := storage.NewRedisFabric(mr.Addr(), "", 0)
		t.Cleanup(func() { _ = rf.Close() })

		lb := NewLoadBalancer(rf)
		lb.Close()
		lb.Close()

		// Enqueueing after Close must not start a worker or panic.
		lb.OnRequestStartWithTokensCoalesced("dep-after-close", 10, 5)
		lb.OnRequestEndWithUsageCoalesced("dep-after-close", 25, 0, 10, 5, 10, 5)

		written, dropped := lb.AsyncSignalStats()
		if written != 0 || dropped != 0 {
			t.Fatalf("expected 0 async writes and 0 drops after Close, got written=%d dropped=%d", written, dropped)
		}
	})

	t.Run("redis_backed_worker_starts_and_exits_cleanly", func(t *testing.T) {
		mr := miniredis.RunT(t)
		rf := storage.NewRedisFabric(mr.Addr(), "", 0)
		t.Cleanup(func() { _ = rf.Close() })

		lb := NewLoadBalancer(rf)
		lb.OnRequestStartWithTokensCoalesced("dep-redis-close", 10, 5)
		lb.OnRequestEndWithUsageCoalesced("dep-redis-close", 20, 0, 10, 5, 12, 6)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if written, _ := lb.AsyncSignalStats(); written >= 2 {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if written, _ := lb.AsyncSignalStats(); written < 2 {
			t.Fatalf("expected at least 2 async shared signal writes before Close, got %d", written)
		}

		lb.Close()
		lb.Close()
	})

	t.Run("concurrent_enqueue_and_close_race_stress", func(t *testing.T) {
		mr := miniredis.RunT(t)
		rf := storage.NewRedisFabric(mr.Addr(), "", 0)
		t.Cleanup(func() { _ = rf.Close() })

		lb := NewLoadBalancer(rf)
		start := make(chan struct{})
		var wg sync.WaitGroup

		for range 8 {
			wg.Go(func() {
				<-start
				for range 64 {
					lb.OnRequestStartWithTokensCoalesced("dep-stress", 8, 4)
					lb.OnRequestEndWithUsageCoalesced("dep-stress", 12, 0, 8, 4, 8, 4)
				}
			})
		}
		for range 4 {
			wg.Go(func() {
				<-start
				lb.Close()
			})
		}

		close(start)
		wg.Wait()
		lb.Close()
	})
}

func TestReliabilityManager_CloseStopsMapEvictionAndLoadBalancer(t *testing.T) {
	t.Run("nil_close_is_safe", func(t *testing.T) {
		var nilRM *ReliabilityManager
		nilRM.Close()
	})

	t.Run("joins_eviction_and_load_balancer_worker", func(t *testing.T) {
		mr := miniredis.RunT(t)
		rf := storage.NewRedisFabric(mr.Addr(), "", 0)
		t.Cleanup(func() { _ = rf.Close() })

		lb := NewLoadBalancer(rf)
		rm := NewReliabilityManager(storage.NewMemoryRepository(), nil, nil, lb, nil, nil, rf, config.RouterConfig{})

		// Pass an uncanceled context to prove Close stops map eviction on its own.
		rm.StartMapEviction(context.Background())
		rm.StartMapEviction(context.Background())
		lb.OnRequestStartWithTokensCoalesced("dep-rm-close", 5, 5)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if written, _ := lb.AsyncSignalStats(); written >= 1 {
				break
			}
			time.Sleep(time.Millisecond)
		}

		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				rm.Close()
			})
		}
		wg.Wait()

		// Starting eviction after Close must be a no-op and not leak a goroutine.
		rm.StartMapEviction(context.Background())
	})
}
