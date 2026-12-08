package router

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestHedgeDrainGateConcurrentAddWait(t *testing.T) {
	gate := &hedgeDrainGroup{}
	chatResults := make(chan chatRaceResult, 256)
	streamResults := make(chan streamRaceResult, 256)

	var late atomic.Int64
	var spawners sync.WaitGroup
	for i := 0; i < 64; i++ {
		spawners.Add(1)
		go func() {
			defer spawners.Done()
			spawnLateChatDrain(chatResults, 1, func(ChatAttemptResult) {
				late.Add(1)
			}, gate, nil)
			spawnLateStreamDrain(streamResults, 1, func(StreamAttemptResult) {
				late.Add(1)
			}, gate, nil)
		}()
	}

	for i := 0; i < 64; i++ {
		chatResults <- chatRaceResult{}
		streamResults <- streamRaceResult{}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := gate.closeAndWait(ctx); err != nil {
		t.Fatalf("closeAndWait: %v", err)
	}
	spawners.Wait()

	// Adds after close must be rejected instead of racing a completed Wait.
	if gate.tryAdd() {
		t.Fatal("expected tryAdd to fail after gate closed")
	}
}

func TestAffinityStoreConcurrentPinAndWait(t *testing.T) {
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	defer func() { _ = fabric.Close() }()

	store := NewAffinityStore(fabric, AffinityConfig{
		DefaultTTL:          time.Minute,
		RedisWriteTimeout:   250 * time.Millisecond,
		RedisReadTimeout:    250 * time.Millisecond,
		MaxLocalEntries:     512,
		PromptCacheAffinity: true,
	})

	var pinning sync.WaitGroup
	for i := 0; i < 64; i++ {
		pinning.Add(1)
		go func(i int) {
			defer pinning.Done()
			store.PinAsync("org_race", fmt.Sprintf("key-%d", i), "dep-1", time.Minute)
		}(i)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := store.Wait(ctx); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	pinning.Wait()

	// Pins submitted after shutdown must be dropped without panicking.
	store.PinAsync("org_race", "post-shutdown", "dep-1", time.Minute)
	if err := store.Wait(context.Background()); err != nil {
		t.Fatalf("second Wait: %v", err)
	}
}
