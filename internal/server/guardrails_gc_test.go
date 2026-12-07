package server

import (
	"runtime"
	"sync"
	"testing"
	"weak"

	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func assertConcurrentGuardrailPipeline(t *testing.T, s *GatewayServer) {
	t.Helper()

	const workers = 16
	results := make([]*guardrails.Pipeline, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			<-start
			results[idx] = s.GuardrailPipeline()
		}(i)
	}
	close(start)
	wg.Wait()

	first := results[0]
	if first == nil {
		t.Fatalf("expected non-nil guardrail pipeline")
	}
	for i := 1; i < workers; i++ {
		if results[i] != first {
			t.Fatalf("goroutine %d got different pipeline pointer: got %p, want %p", i, results[i], first)
		}
	}
}

func assertReclaimed(t *testing.T, wp weak.Pointer[GatewayServer]) {
	t.Helper()

	const maxGCIterations = 20
	for range maxGCIterations {
		runtime.GC()
		runtime.Gosched()
		if wp.Value() == nil {
			return
		}
	}
	t.Fatalf("GatewayServer was not garbage collected after %d GC cycles; reference leak remains", maxGCIterations)
}

func TestGatewayServer_GuardrailPipelineGCReclaimed(t *testing.T) {
	var nilServer *GatewayServer
	if got := nilServer.GuardrailPipeline(); got != nil {
		t.Fatalf("expected nil pipeline for nil GatewayServer, got %p", got)
	}

	t.Run("full_server_shutdown_and_reclaim", func(t *testing.T) {
		wp := func() weak.Pointer[GatewayServer] {
			cfg := defaultTestConfig()
			cfg.Server.Environment = "test"
			s, err := New(cfg, storage.NewMemoryRepository(), nil, nil)
			if err != nil {
				t.Fatalf("server.New: %v", err)
			}
			assertConcurrentGuardrailPipeline(t, s)
			if err := s.Shutdown(t.Context()); err != nil {
				t.Fatalf("server.Shutdown: %v", err)
			}
			return weak.Make(s)
		}()

		assertReclaimed(t, wp)
	})

	t.Run("concurrent_lazy_init_and_reclaim", func(t *testing.T) {
		wp := func() weak.Pointer[GatewayServer] {
			s := &GatewayServer{
				serverInfra: serverInfra{repo: storage.NewMemoryRepository()},
			}
			assertConcurrentGuardrailPipeline(t, s)
			return weak.Make(s)
		}()

		assertReclaimed(t, wp)
	})
}
