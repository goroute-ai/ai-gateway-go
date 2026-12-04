package cache

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

type fakeSemanticCache struct {
	*LocalBackend
	mu        sync.Mutex
	searches  int
	stores    []SemanticStore
	payload   []byte
	scopeHash string
}

func newFakeSemanticCache() *fakeSemanticCache {
	return &fakeSemanticCache{LocalBackend: NewLocalBackend(32, 1<<20)}
}

func (f *fakeSemanticCache) SearchSemantic(_ context.Context, q SemanticLookup) (SemanticLookupOutcome, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.searches++
	if f.payload != nil && q.ScopeHash == f.scopeHash {
		return SemanticLookupOutcome{Payload: f.payload, Hit: true, Similarity: 0.99, Embedding: []float32{1, 2, 3}}, nil
	}
	return SemanticLookupOutcome{Embedding: []float32{1, 2, 3}}, nil
}

func (f *fakeSemanticCache) StoreSemantic(_ context.Context, s SemanticStore) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stores = append(f.stores, s)
	f.scopeHash = s.ScopeHash
	f.payload = s.Payload
	return nil
}

func (f *fakeSemanticCache) searchCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.searches
}

func (f *fakeSemanticCache) storeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.stores)
}

func semanticTestRequest(tool bool) *domain.CanonicalChatRequest {
	req := &domain.CanonicalChatRequest{
		Model:    "gpt-4.1",
		Messages: []domain.CanonicalMessage{{Role: "user", Content: "what is the weather in paris"}},
	}
	if tool {
		req.Tools = []domain.CanonicalTool{{
			Type:     "function",
			Function: domain.CanonicalFunction{Name: "get_weather"},
		}}
	}
	return req
}

func semanticCacheForTest(fake *fakeSemanticCache) *ResponseCache {
	return NewResponseCacheWithBackend(true, time.Hour, fake, nil, 8)
}

func TestSemanticCacheBypassesToolBearingRequests(t *testing.T) {
	ctx := context.Background()
	fake := newFakeSemanticCache()
	rc := semanticCacheForTest(fake)
	principal := PrincipalScope{OrgID: "org-1", TeamID: "team-1", ProjectID: "proj-1", UserID: "user-1", VirtualKeyID: "vk-1"}

	req := semanticTestRequest(true)
	lookup := rc.LookupChatWithPrincipal(ctx, principal, "", req, RequestCacheOptions{})
	if lookup.Hit {
		t.Fatal("tool-bearing request unexpectedly hit a semantic cache entry")
	}
	if got := fake.searchCount(); got != 0 {
		t.Fatalf("semantic search ran %d times for tool-bearing request; want 0", got)
	}

	rc.StoreChat(ctx, lookup, principal.OrgID, &domain.CanonicalChatResponse{
		ID:      "resp-tools",
		Model:   "gpt-4.1",
		Choices: []domain.CanonicalChoice{{Index: 0, Message: domain.CanonicalMessage{Role: "assistant", Content: "sunny"}}},
	})
	if got := fake.storeCount(); got != 0 {
		t.Fatalf("semantic store ran %d times for tool-bearing request; want 0", got)
	}
}

func TestSemanticCacheNeverReturnsOrStoresToolCallResponses(t *testing.T) {
	ctx := context.Background()
	fake := newFakeSemanticCache()
	rc := semanticCacheForTest(fake)
	principal := PrincipalScope{OrgID: "org-1", TeamID: "team-1", ProjectID: "proj-1", UserID: "user-1", VirtualKeyID: "vk-1"}
	req := semanticTestRequest(false)

	toolResp := &domain.CanonicalChatResponse{
		ID:    "resp-tool-call",
		Model: "gpt-4.1",
		Choices: []domain.CanonicalChoice{{
			Index:        0,
			FinishReason: "tool_calls",
			Message: domain.CanonicalMessage{
				Role:      "assistant",
				ToolCalls: []domain.CanonicalToolCall{{ID: "call-1", Type: "function", Function: domain.CanonicalFunctionCall{Name: "get_weather"}}},
			},
		}},
	}
	raw, err := json.Marshal(toolResp)
	if err != nil {
		t.Fatal(err)
	}
	prompt, priorTurns, ok := extractSemanticPrompt(req, 8)
	if !ok {
		t.Fatal("expected semantic prompt extraction to succeed")
	}
	fake.payload = raw
	fake.scopeHash = computeSemanticScopeHashWithPrincipal(principal, "", req, priorTurns)

	lookup := rc.LookupChatWithPrincipal(ctx, principal, "", req, RequestCacheOptions{})
	if lookup.Hit {
		t.Fatal("semantic lookup replayed a cached tool-call response")
	}
	if fake.searchCount() != 1 {
		t.Fatalf("semantic searches = %d, want 1", fake.searchCount())
	}

	// Now allow a semantic store path but hand it a tool-call response.
	noToolLookup := lookup
	noToolLookup.scopeHash = fake.scopeHash
	noToolLookup.prompt = prompt
	noToolLookup.semanticAllowed = true
	noToolLookup.embedding = []float32{1, 2, 3}
	rc.StoreChat(ctx, noToolLookup, principal.OrgID, toolResp)
	if got := fake.storeCount(); got != 0 {
		t.Fatalf("semantic store persisted %d tool-call responses; want 0", got)
	}
}

func TestSemanticCacheScopeBindsFullPrincipalIdentity(t *testing.T) {
	ctx := context.Background()
	fake := newFakeSemanticCache()
	rc := semanticCacheForTest(fake)
	userA := PrincipalScope{OrgID: "org-1", TeamID: "team-1", ProjectID: "proj-1", UserID: "user-a", VirtualKeyID: "vk-a"}
	userB := PrincipalScope{OrgID: "org-1", TeamID: "team-1", ProjectID: "proj-1", UserID: "user-b", VirtualKeyID: "vk-b"}
	req := semanticTestRequest(false)

	if computeSemanticScopeHashWithPrincipal(userA, "", req, nil) == computeSemanticScopeHashWithPrincipal(userB, "", req, nil) {
		t.Fatal("semantic scope hash must differ across user/virtual-key identities on the same team")
	}
	if rc.ComputeKeyWithPrincipal(userA, "", req) == rc.ComputeKeyWithPrincipal(userB, "", req) {
		t.Fatal("exact cache key must differ across user/virtual-key identities on the same team")
	}

	lookupA := rc.LookupChatWithPrincipal(ctx, userA, "", req, RequestCacheOptions{})
	rc.StoreChat(ctx, lookupA, userA.OrgID, &domain.CanonicalChatResponse{
		ID:      "resp-a",
		Model:   "gpt-4.1",
		Choices: []domain.CanonicalChoice{{Index: 0, Message: domain.CanonicalMessage{Role: "assistant", Content: "paris is sunny"}}},
	})
	if fake.storeCount() != 1 {
		t.Fatalf("semantic stores = %d, want 1", fake.storeCount())
	}

	// User B has a different exact key and a different semantic scope hash, so the
	// paraphrased prompt must not cross-hit user A's entry.
	lookupB := rc.LookupChatWithPrincipal(ctx, userB, "", req, RequestCacheOptions{})
	if lookupB.Hit {
		t.Fatal("user B cross-hit a semantic entry stored for user A on the same team")
	}
}
