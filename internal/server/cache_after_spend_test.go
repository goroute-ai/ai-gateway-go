package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/cache"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
)

type cacheAfterSpendAdapter struct {
	*budgetStreamTestAdapter
}

func (a *cacheAfterSpendAdapter) TextCompletion(context.Context, *domain.Deployment, *domain.CanonicalCompletionRequest) (*domain.CanonicalCompletionResponse, error) {
	return &domain.CanonicalCompletionResponse{
		ID:       "cmpl-ok",
		Model:    "gpt-4.1",
		Provider: domain.ProviderOpenAI,
		Choices:  []domain.CanonicalCompletionChoice{{Index: 0, Text: "hello", FinishReason: "stop"}},
		Usage:    domain.TokenUsage{PromptTokens: 4, CompletionTokens: 2, TotalTokens: 6},
	}, nil
}

var _ adapter.CompletionAdapter = (*cacheAfterSpendAdapter)(nil)

func TestCachedEndpointsDoNotPublishAfterSpendFailure(t *testing.T) {
	endpoints := []struct {
		name string
		path string
		body string
		call func(s *GatewayServer, w http.ResponseWriter, r *http.Request)
	}{
		{
			name: "chat_completions",
			path: "/v1/chat/completions",
			body: `{"model":"gpt-4.1","temperature":0,"max_tokens":64,"messages":[{"role":"user","content":"cache after spend chat"}]}`,
			call: func(s *GatewayServer, w http.ResponseWriter, r *http.Request) { s.handleChatCompletions(w, r) },
		},
		{
			name: "embeddings",
			path: "/v1/embeddings",
			body: `{"model":"gpt-4.1","input":"cache after spend embeddings"}`,
			call: func(s *GatewayServer, w http.ResponseWriter, r *http.Request) { s.handleEmbeddings(w, r) },
		},
		{
			name: "completions",
			path: "/v1/completions",
			body: `{"model":"gpt-4.1","temperature":0,"max_tokens":64,"prompt":"cache after spend completions"}`,
			call: func(s *GatewayServer, w http.ResponseWriter, r *http.Request) { s.handleLegacyCompletions(w, r) },
		},
		{
			name: "responses",
			path: "/v1/responses",
			body: `{"model":"gpt-4.1","temperature":0,"max_output_tokens":64,"input":"cache after spend responses"}`,
			call: func(s *GatewayServer, w http.ResponseWriter, r *http.Request) { s.handleResponses(w, r) },
		},
		{
			name: "messages",
			path: "/v1/messages",
			body: `{"model":"gpt-4.1","temperature":0,"max_tokens":64,"messages":[{"role":"user","content":"cache after spend messages"}]}`,
			call: func(s *GatewayServer, w http.ResponseWriter, r *http.Request) { s.handleAnthropicMessages(w, r) },
		},
	}

	for _, ep := range endpoints {
		t.Run(ep.name, func(t *testing.T) {
			adp := &cacheAfterSpendAdapter{budgetStreamTestAdapter: &budgetStreamTestAdapter{}}
			s, _, repo, _, org := setupBudgetSettlementServer(t, adp)
			s.respCache = cache.NewResponseCacheWithBackend(true, time.Hour, cache.NewLocalBackend(64, 1<<20), nil, 8)
			s.spendWorker = finops.NewSpendWorker(unavailableSpendOutbox{Repository: repo}, s.limiter, config.FinOpsConfig{})

			id := &domain.IdentityContext{
				VirtualKeyID:        "vk-cache-spend-" + ep.name,
				UserID:              "user-cache-spend-" + ep.name,
				OrgID:               org.ID,
				UserMaxBudgetMicros: 5_000_000,
			}
			req := httptest.NewRequest(http.MethodPost, ep.path, bytes.NewReader([]byte(ep.body)))
			req.Header.Set("X-Gateway-Request-Id", "req-cache-spend-"+ep.name)
			req = req.WithContext(auth.WithIdentity(req.Context(), id))
			rec := httptest.NewRecorder()

			ep.call(s, rec, req)

			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503 when spend persistence fails; body=%s", rec.Code, rec.Body.String())
			}
			if entries := s.respCache.Metrics().Entries; entries != 0 {
				t.Fatalf("cache published %d entries after spend persistence failure; want 0", entries)
			}
		})
	}
}

type blockingChatAdapter struct {
	*budgetStreamTestAdapter
	calls   atomic.Int32
	entered chan struct{}
	release chan struct{}
}

func (a *blockingChatAdapter) ChatCompletion(context.Context, *domain.Deployment, *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, error) {
	if a.calls.Add(1) == 1 {
		close(a.entered)
	}
	<-a.release
	return &domain.CanonicalChatResponse{
		ID:       "chat-coalesced",
		Model:    "gpt-4.1",
		Provider: domain.ProviderOpenAI,
		Choices: []domain.CanonicalChoice{{
			Index:        0,
			Message:      domain.CanonicalMessage{Role: "assistant", Content: "coalesced response"},
			FinishReason: "stop",
		}},
		Usage: domain.TokenUsage{PromptTokens: 8, CompletionTokens: 4, TotalTokens: 12},
	}, nil
}

func TestConcurrentIdenticalCacheMissesCoalesceToOneUpstreamCall(t *testing.T) {
	adp := &blockingChatAdapter{
		budgetStreamTestAdapter: &budgetStreamTestAdapter{},
		entered:                 make(chan struct{}),
		release:                 make(chan struct{}),
	}
	s, _, _, _, org := setupBudgetSettlementServer(t, adp)
	s.respCache = cache.NewResponseCacheWithBackend(true, time.Hour, cache.NewLocalBackend(64, 1<<20), nil, 8)

	body := []byte(`{"model":"gpt-4.1","temperature":0,"max_tokens":64,"messages":[{"role":"user","content":"coalesce identical cold prompts"}]}`)
	const callers = 20
	var wg sync.WaitGroup
	recorders := make([]*httptest.ResponseRecorder, callers)
	wg.Add(callers)
	for i := 0; i < callers; i++ {
		i := i
		go func() {
			defer wg.Done()
			id := &domain.IdentityContext{
				VirtualKeyID:        "vk-coalesce",
				UserID:              "user-coalesce",
				OrgID:               org.ID,
				UserMaxBudgetMicros: 50_000_000,
			}
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
			req.Header.Set("X-Gateway-Request-Id", "req-coalesce-"+time.Now().Format("150405.000000000")+"-"+string(rune('a'+i)))
			req = req.WithContext(auth.WithIdentity(req.Context(), id))
			rec := httptest.NewRecorder()
			recorders[i] = rec
			s.handleChatCompletions(rec, req)
		}()
	}

	<-adp.entered
	// Let every remaining caller reach the in-flight singleflight join.
	time.Sleep(250 * time.Millisecond)
	close(adp.release)
	wg.Wait()

	if got := adp.calls.Load(); got != 1 {
		t.Fatalf("upstream calls = %d, want 1 coalesced call", got)
	}
	for i, rec := range recorders {
		if rec == nil || rec.Code != http.StatusOK {
			t.Fatalf("caller %d status = %v, want 200 (body=%s)", i, rec, rec.Body.String())
		}
	}
}
