package router

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
)

type redisRoundTripHook struct {
	mu            sync.Mutex
	gate          <-chan struct{}
	pipelines     int
	evalPipelines int
	commands      int
	names         []string
}

func (h *redisRoundTripHook) waitGate(ctx context.Context) error {
	if h.gate == nil {
		return nil
	}
	select {
	case <-h.gate:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *redisRoundTripHook) DialHook(next redis.DialHook) redis.DialHook {
	return next
}

func (h *redisRoundTripHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if err := h.waitGate(ctx); err != nil {
			return err
		}
		h.mu.Lock()
		h.commands++
		h.names = append(h.names, cmd.Name())
		h.mu.Unlock()
		return next(ctx, cmd)
	}
}

func (h *redisRoundTripHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		if err := h.waitGate(ctx); err != nil {
			return err
		}
		h.mu.Lock()
		h.pipelines++
		hasEval := false
		for _, cmd := range cmds {
			name := cmd.Name()
			h.names = append(h.names, name)
			if name == "eval" || name == "evalsha" {
				hasEval = true
			}
		}
		if hasEval {
			h.evalPipelines++
		}
		h.mu.Unlock()
		return next(ctx, cmds)
	}
}

func (h *redisRoundTripHook) snapshot() (pipelines, evalPipelines, commands int, names []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.pipelines, h.evalPipelines, h.commands, append([]string(nil), h.names...)
}

func (h *redisRoundTripHook) reset() {
	h.mu.Lock()
	h.pipelines = 0
	h.evalPipelines = 0
	h.commands = 0
	h.names = nil
	h.mu.Unlock()
}

func newRTTTestManager(t *testing.T) (*ReliabilityManager, *redisRoundTripHook) {
	t.Helper()
	server := miniredis.RunT(t)
	redisFabric := storage.NewRedisFabric(server.Addr(), "", 0)
	t.Cleanup(func() { _ = redisFabric.Close() })
	hook := &redisRoundTripHook{}
	redisFabric.AddHook(hook)
	// Warm both underlying connections so go-redis handshake commands are not
	// attributed to the measured operations.
	_ = redisFabric.Ping(context.Background())
	_, _ = redisFabric.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
		return rdb.Ping(context.Background()).Result()
	})
	hook.reset()
	manager := NewReliabilityManager(
		storage.NewMemoryRepository(),
		nil,
		nil,
		NewLoadBalancer(redisFabric),
		nil,
		nil,
		redisFabric,
		config.RouterConfig{},
	)
	t.Cleanup(manager.Close)
	return manager, hook
}

func TestCircuitBreakerAdmissionPipelinesAllCandidates(t *testing.T) {
	manager, hook := newRTTTestManager(t)
	candidates := []*domain.Deployment{{ID: "dep-a"}, {ID: "dep-b"}, {ID: "dep-c"}, {ID: "dep-d"}}
	hook.reset()

	admitted := manager.admitThroughCircuitBreaker(context.Background(), candidates)
	if len(admitted) != len(candidates) {
		t.Fatalf("admitted %d of %d healthy candidates", len(admitted), len(candidates))
	}
	_, evalPipelines, _, names := hook.snapshot()
	if evalPipelines != 1 {
		t.Fatalf("circuit admissions used %d eval pipeline round-trips (%v), want 1", evalPipelines, names)
	}
	if evals := countNames(names, "eval", "evalsha"); evals != len(candidates) {
		t.Fatalf("circuit admissions executed %d eval commands, want %d in one pipeline", evals, len(candidates))
	}
}

func TestHealthySuccessSkipsRedundantFailureKeyDelete(t *testing.T) {
	manager, hook := newRTTTestManager(t)
	dep := &domain.Deployment{ID: "dep-healthy"}

	hook.reset()
	manager.recordSuccess(context.Background(), dep)
	if delCount := countCommand(hook, "del"); delCount != 0 {
		t.Fatalf("healthy success issued %d DEL commands, want 0", delCount)
	}

	manager.markFailureHint(dep.ID)
	hook.reset()
	manager.recordSuccess(context.Background(), dep)
	if delCount := countCommand(hook, "del"); delCount != 1 {
		t.Fatalf("success after observed failure issued %d DEL commands, want 1", delCount)
	}
}

func countCommand(hook *redisRoundTripHook, name string) int {
	_, _, _, names := hook.snapshot()
	count := 0
	for _, actual := range names {
		if actual == name {
			count++
		}
	}
	return count
}

func TestStaticStrategySignalWritesAreAsynchronous(t *testing.T) {
	server := miniredis.RunT(t)
	redisFabric := storage.NewRedisFabric(server.Addr(), "", 0)
	t.Cleanup(func() { _ = redisFabric.Close() })
	gate := make(chan struct{})
	var openOnce sync.Once
	openGate := func() { openOnce.Do(func() { close(gate) }) }
	t.Cleanup(openGate)
	hook := &redisRoundTripHook{gate: gate}
	redisFabric.AddHook(hook)
	lb := NewLoadBalancer(redisFabric)
	t.Cleanup(lb.Close)

	hook.reset()
	// Both calls must return immediately even while all Redis I/O is blocked
	// behind gate, proving static-strategy signal writes never block the
	// request path synchronously.
	lb.OnRequestStartWithTokensCoalesced("dep-static", 10, 5)
	lb.OnRequestEndWithUsageCoalesced("dep-static", 25, 0, 10, 5, 11, 6)
	if _, _, commands, _ := hook.snapshot(); commands != 0 {
		t.Fatalf("static strategy request path issued %d synchronous Redis commands, want 0", commands)
	}
	openGate()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if written, _ := lb.AsyncSignalStats(); written >= 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	written, dropped := lb.AsyncSignalStats()
	if written < 2 {
		t.Fatalf("async coalescer wrote %d updates (dropped %d), want 2", written, dropped)
	}
	if dropped != 0 {
		t.Fatalf("async coalescer dropped %d updates", dropped)
	}
}

func countNames(names []string, wanted ...string) int {
	count := 0
	for _, name := range names {
		for _, want := range wanted {
			if name == want {
				count++
			}
		}
	}
	return count
}
