package router

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/adapter/openai"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type stubChatAdapter struct {
	provider domain.ProviderType
	fn       func(ctx context.Context, dep *domain.Deployment, req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, error)
	streamFn func(ctx context.Context, dep *domain.Deployment, req *domain.CanonicalChatRequest, onChunk adapter.StreamChunkHandler) (*domain.TokenUsage, error)
}

func (s *stubChatAdapter) Provider() domain.ProviderType { return s.provider }
func (s *stubChatAdapter) ChatCompletion(ctx context.Context, dep *domain.Deployment, req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, error) {
	return s.fn(ctx, dep, req)
}
func (s *stubChatAdapter) StreamChatCompletion(ctx context.Context, dep *domain.Deployment, req *domain.CanonicalChatRequest, onChunk adapter.StreamChunkHandler) (*domain.TokenUsage, error) {
	if s.streamFn != nil {
		return s.streamFn(ctx, dep, req, onChunk)
	}
	return nil, errors.New("not implemented")
}
func (s *stubChatAdapter) Embeddings(context.Context, *domain.Deployment, *domain.CanonicalEmbeddingRequest) (*domain.CanonicalEmbeddingResponse, error) {
	return nil, errors.New("not implemented")
}
func (s *stubChatAdapter) HealthCheck(context.Context, *domain.Deployment) error { return nil }
func (s *stubChatAdapter) ListModels(context.Context, *domain.ProviderCredential) ([]domain.DiscoveredModel, error) {
	return nil, nil
}

func TestExecuteEmbeddings_RetryFallbackAndCircuitBreaker(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	vault, _ := auth.NewVault("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	rbac := auth.NewRBACEngine(repo)

	org := &domain.Organization{Name: "EmbOrg", Slug: "emb-org", IsActive: true}
	_ = repo.CreateOrganization(ctx, org)

	var primaryCalls atomic.Int32
	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, `{"error":{"message":"upstream error"}}`)
	}))
	defer primarySrv.Close()

	var fallbackCalls atomic.Int32
	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackCalls.Add(1)
		fmt.Fprint(w, `{"object":"list","data":[{"object":"embedding","index":0,"embedding":[0.1,0.2]}],"model":"text-embedding-3-small","usage":{"prompt_tokens":4,"total_tokens":4}}`)
	}))
	defer fallbackSrv.Close()

	pCred := &domain.ProviderCredential{OrgID: org.ID, Provider: domain.ProviderOpenAI, Name: "p", BaseURL: primarySrv.URL, IsActive: true}
	_ = vault.EncryptCredential(pCred, "sk-p")
	_ = repo.CreateProviderCredential(ctx, pCred)

	fbCred := &domain.ProviderCredential{OrgID: org.ID, Provider: domain.ProviderOpenAI, Name: "fb", BaseURL: fallbackSrv.URL, IsActive: true}
	_ = vault.EncryptCredential(fbCred, "sk-fb")
	_ = repo.CreateProviderCredential(ctx, fbCred)

	fbGroup := &domain.ModelGroup{
		OrgID:           org.ID,
		Alias:           "emb-fallback",
		RoutingStrategy: domain.StrategyLeastBusy,
		MaxRetries:      0,
		IsActive:        true,
	}
	_ = repo.CreateModelGroup(ctx, fbGroup)
	fbDep := &domain.Deployment{
		ModelGroupID:   fbGroup.ID,
		GlobalModelID:  "openai/text-embedding-3-small",
		CredentialID:   fbCred.ID,
		DeploymentName: "emb-fb-dep",
		Status:         domain.DeploymentStatusActive,
	}
	_ = repo.CreateDeployment(ctx, fbDep)

	primaryGroup := &domain.ModelGroup{
		OrgID:            org.ID,
		Alias:            "emb-primary",
		RoutingStrategy:  domain.StrategyLeastBusy,
		MaxRetries:       1,
		FailureThreshold: 2,
		CooldownSeconds:  5,
		FallbackGroupIDs: []string{fbGroup.ID},
		IsActive:         true,
	}
	_ = repo.CreateModelGroup(ctx, primaryGroup)
	primaryDep := &domain.Deployment{
		ModelGroupID:   primaryGroup.ID,
		GlobalModelID:  "openai/text-embedding-3-small",
		CredentialID:   pCred.ID,
		DeploymentName: "emb-primary-dep",
		Status:         domain.DeploymentStatusActive,
	}
	_ = repo.CreateDeployment(ctx, primaryDep)

	pol, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatalf("network.NewPolicy: %v", err)
	}
	oaiAdp := openai.NewAdapter(primarySrv.Client())
	oaiAdp.SetSSRFPolicy(pol)
	reg := adapter.NewRegistry()
	reg.Register(oaiAdp)
	lb := NewLoadBalancer()
	ir := NewIntelligentRouter(repo, config.RouterConfig{})
	rm := NewReliabilityManager(repo, reg, ir, lb, vault, rbac, nil, config.RouterConfig{
		BaseRetryDelay: 1 * time.Millisecond,
		MaxRetryDelay:  5 * time.Millisecond,
		FailureWindow:  time.Minute,
	})

	resp, meta, err := rm.ExecuteEmbeddings(ctx, &domain.IdentityContext{OrgID: org.ID}, &domain.CanonicalEmbeddingRequest{
		Model: "emb-primary",
		Input: []string{"hello world"},
	})
	if err != nil {
		t.Fatalf("ExecuteEmbeddings failed: %v", err)
	}
	if resp == nil || len(resp.Data) != 1 {
		t.Fatalf("unexpected embedding response: %+v", resp)
	}
	if !meta.FallbackAttempted {
		t.Fatal("expected FallbackAttempted=true")
	}
	if meta.RetryCount != 1 {
		t.Fatalf("expected RetryCount=1, got %d", meta.RetryCount)
	}
	if meta.WinningDeployment == nil || meta.WinningDeployment.ID != fbDep.ID {
		t.Fatalf("expected winning deployment %s, got %+v", fbDep.ID, meta.WinningDeployment)
	}
	if meta.TTFTMs != 0 {
		t.Fatalf("expected TTFTMs=0 for non-streaming embeddings, got %d", meta.TTFTMs)
	}
	if primaryCalls.Load() != 2 {
		t.Fatalf("expected 2 primary calls (1 initial + 1 retry), got %d", primaryCalls.Load())
	}
	if fallbackCalls.Load() != 1 {
		t.Fatalf("expected 1 fallback call, got %d", fallbackCalls.Load())
	}
	if state := rm.GetCircuitState(ctx, primaryDep.ID); state != CircuitOpen {
		t.Fatalf("expected primary circuit state OPEN after 2 failures, got %s", state)
	}
}

func TestCircuitFailureAggregationAcrossManagers(t *testing.T) {
	ctx := context.Background()
	redisServer := miniredis.RunT(t)
	cfg := config.RouterConfig{
		FailureThreshold: 3,
		DefaultCooldown:  5 * time.Second,
		FailureWindow:    time.Minute,
	}
	rf1 := storage.NewRedisFabric(redisServer.Addr(), "", 0)
	rf2 := storage.NewRedisFabric(redisServer.Addr(), "", 0)
	t.Cleanup(func() { _ = rf1.Close() })
	t.Cleanup(func() { _ = rf2.Close() })
	first := NewReliabilityManager(nil, nil, nil, nil, nil, nil, rf1, cfg)
	second := NewReliabilityManager(nil, nil, nil, nil, nil, nil, rf2, cfg)
	dep := &domain.Deployment{ID: "shared-agg-dep"}

	first.recordFailure(ctx, dep, 3, 5)
	if first.GetCircuitState(ctx, dep.ID) != CircuitClosed {
		t.Fatal("circuit should remain closed after 1 failure")
	}

	second.recordFailure(ctx, dep, 3, 5)
	if second.GetCircuitState(ctx, dep.ID) != CircuitClosed {
		t.Fatal("circuit should remain closed after 2 cross-manager failures")
	}

	first.recordFailure(ctx, dep, 3, 5)
	if first.GetCircuitState(ctx, dep.ID) != CircuitOpen || second.GetCircuitState(ctx, dep.ID) != CircuitOpen {
		t.Fatal("expected shared circuit to trip to OPEN on the 3rd cross-manager failure")
	}
}

func TestRetryLoopNormalizesUntypedErrorsAndExcludesCaller4xxAndCancel(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	vault, _ := auth.NewVault("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	rbac := auth.NewRBACEngine(repo)

	org := &domain.Organization{Name: "ErrOrg", Slug: "err-org", IsActive: true}
	_ = repo.CreateOrganization(ctx, org)

	cred := &domain.ProviderCredential{OrgID: org.ID, Provider: domain.ProviderOpenAI, Name: "c", BaseURL: "http://localhost", IsActive: true}
	_ = vault.EncryptCredential(cred, "sk-test")
	_ = repo.CreateProviderCredential(ctx, cred)

	mg := &domain.ModelGroup{
		OrgID:            org.ID,
		Alias:            "err-group",
		RoutingStrategy:  domain.StrategyLeastBusy,
		MaxRetries:       1,
		FailureThreshold: 2,
		CooldownSeconds:  5,
		IsActive:         true,
	}
	_ = repo.CreateModelGroup(ctx, mg)
	dep := &domain.Deployment{
		ModelGroupID:   mg.ID,
		GlobalModelID:  "openai/gpt-4.1-mini",
		CredentialID:   cred.ID,
		DeploymentName: "err-dep",
		Status:         domain.DeploymentStatusActive,
	}
	_ = repo.CreateDeployment(ctx, dep)

	var mode atomic.Int32 // 0 = 400 non-retryable, 1 = context.Canceled, 2 = untyped transport error
	reg := adapter.NewRegistry()
	reg.Register(&stubChatAdapter{
		provider: domain.ProviderOpenAI,
		fn: func(ctx context.Context, dep *domain.Deployment, req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, error) {
			switch mode.Load() {
			case 0:
				return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Message: "bad input", Retryable: false}
			case 1:
				return nil, context.Canceled
			default:
				return nil, errors.New("dial tcp: connection reset by peer")
			}
		},
	})

	rm := NewReliabilityManager(repo, reg, NewIntelligentRouter(repo, config.RouterConfig{}), NewLoadBalancer(), vault, rbac, nil, config.RouterConfig{
		BaseRetryDelay: 1 * time.Millisecond,
		MaxRetryDelay:  5 * time.Millisecond,
		FailureWindow:  time.Minute,
	})
	idCtx := &domain.IdentityContext{OrgID: org.ID}
	req := &domain.CanonicalChatRequest{Model: "err-group", Messages: []domain.CanonicalMessage{{Role: "user", Content: "hi"}}}

	// 1. Caller 4xx must not trip breaker.
	mode.Store(0)
	if _, _, err := rm.ExecuteChat(ctx, idCtx, req); err == nil {
		t.Fatal("expected 400 error")
	}
	if state := rm.GetCircuitState(ctx, dep.ID); state != CircuitClosed {
		t.Fatalf("caller 4xx must not trip circuit, got %s", state)
	}

	// 2. Context cancellation must not trip breaker.
	mode.Store(1)
	if _, _, err := rm.ExecuteChat(ctx, idCtx, req); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if state := rm.GetCircuitState(ctx, dep.ID); state != CircuitClosed {
		t.Fatalf("context cancellation must not trip circuit, got %s", state)
	}

	// 3. Untyped transport error must be normalized, retried (2 attempts), and trip breaker (threshold=2).
	mode.Store(2)
	_, _, err := rm.ExecuteChat(ctx, idCtx, req)
	var gwErr *domain.GatewayError
	if !errors.As(err, &gwErr) || gwErr.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected normalized 502 GatewayError, got %v", err)
	}
	if state := rm.GetCircuitState(ctx, dep.ID); state != CircuitOpen {
		t.Fatalf("untyped transport errors should trip circuit to OPEN, got %s", state)
	}
}

func TestLoadBalancer_LeastBusyAtomicReservation(t *testing.T) {
	lb := NewLoadBalancer()
	depA := &domain.Deployment{ID: "dep-a"}
	depB := &domain.Deployment{ID: "dep-b"}
	candidates := []*domain.Deployment{depA, depB}

	// Concurrent burst before OnRequestStart is called must alternate instead of herding onto dep-a.
	picks := make([]string, 4)
	for i := range picks {
		picks[i] = lb.Select(domain.StrategyLeastBusy, candidates).ID
	}
	if picks[0] == picks[1] || picks[2] == picks[3] {
		t.Fatalf("expected alternating reservations across dep-a and dep-b, got %v", picks)
	}

	// OnRequestStart consumes one reservation while incrementing inFlight, keeping total effective load balanced.
	lb.OnRequestStart("dep-a")
	lb.mu.RLock()
	mA := lb.metrics["dep-a"]
	if mA.inFlight != 1 || len(mA.reservations) != 1 {
		t.Fatalf("expected dep-a inFlight=1 and 1 remaining reservation, got inFlight=%d reservations=%d", mA.inFlight, len(mA.reservations))
	}
	lb.mu.RUnlock()

	// Expired reservations are pruned.
	lb.mu.Lock()
	lb.metrics["dep-a"].reservations = []time.Time{time.Now().Add(-time.Second)}
	lb.metrics["dep-a"].inFlight = 0
	lb.metrics["dep-b"].reservations = nil
	lb.metrics["dep-b"].inFlight = 0
	lb.mu.Unlock()

	sel := lb.Select(domain.StrategyLeastBusy, candidates)
	if sel == nil {
		t.Fatal("expected non-nil deployment after expired reservation pruning")
	}
	lb.mu.RLock()
	if sel.ID == "dep-b" && len(lb.metrics["dep-a"].reservations) != 0 {
		t.Fatalf("expected dep-a expired reservation to be pruned, got %d", len(lb.metrics["dep-a"].reservations))
	}
	lb.mu.RUnlock()
}

func TestLatencyVsTTFTSeparation(t *testing.T) {
	ctx := context.Background()
	redisServer := miniredis.RunT(t)
	redisFabric := storage.NewRedisFabric(redisServer.Addr(), "", 0)
	defer redisFabric.Close()

	repo := storage.NewMemoryRepository()
	vault, _ := auth.NewVault("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	rbac := auth.NewRBACEngine(repo)

	org := &domain.Organization{Name: "LatOrg", Slug: "lat-org", IsActive: true}
	_ = repo.CreateOrganization(ctx, org)
	cred := &domain.ProviderCredential{OrgID: org.ID, Provider: domain.ProviderOpenAI, Name: "c", BaseURL: "http://localhost", IsActive: true}
	_ = vault.EncryptCredential(cred, "sk-test")
	_ = repo.CreateProviderCredential(ctx, cred)

	mg := &domain.ModelGroup{
		OrgID:           org.ID,
		Alias:           "lat-group",
		RoutingStrategy: domain.StrategyLatencyBased,
		IsActive:        true,
	}
	_ = repo.CreateModelGroup(ctx, mg)
	dep := &domain.Deployment{
		ModelGroupID:   mg.ID,
		GlobalModelID:  "openai/gpt-4.1-mini",
		CredentialID:   cred.ID,
		DeploymentName: "lat-dep",
		Status:         domain.DeploymentStatusActive,
	}
	_ = repo.CreateDeployment(ctx, dep)

	reg := adapter.NewRegistry()
	reg.Register(&stubChatAdapter{
		provider: domain.ProviderOpenAI,
		fn: func(ctx context.Context, dep *domain.Deployment, req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, error) {
			time.Sleep(15 * time.Millisecond)
			return &domain.CanonicalChatResponse{
				ID:      "resp-1",
				Choices: []domain.CanonicalChoice{{Message: domain.CanonicalMessage{Role: "assistant", Content: "ok"}}},
				Usage:   domain.TokenUsage{TotalTokens: 10},
			}, nil
		},
		streamFn: func(ctx context.Context, dep *domain.Deployment, req *domain.CanonicalChatRequest, onChunk adapter.StreamChunkHandler) (*domain.TokenUsage, error) {
			time.Sleep(10 * time.Millisecond)
			if err := onChunk(&domain.CanonicalStreamChunk{ID: "c1"}); err != nil {
				return nil, err
			}
			time.Sleep(20 * time.Millisecond)
			return &domain.TokenUsage{TotalTokens: 12}, nil
		},
	})

	lb := NewLoadBalancer(redisFabric)
	rm := NewReliabilityManager(repo, reg, NewIntelligentRouter(repo, config.RouterConfig{}), lb, vault, rbac, redisFabric, config.RouterConfig{})
	defer rm.Close()
	idCtx := &domain.IdentityContext{OrgID: org.ID}
	req := &domain.CanonicalChatRequest{Model: "lat-group", Messages: []domain.CanonicalMessage{{Role: "user", Content: "hi"}}}

	// Non-streaming must set LatencyMs > 0, TTFTMs == 0, and only populate ewma_latency_ms in Redis.
	_, chatMeta, err := rm.ExecuteChat(ctx, idCtx, req)
	if err != nil {
		t.Fatalf("ExecuteChat failed: %v", err)
	}
	if chatMeta.LatencyMs <= 0 {
		t.Fatalf("expected non-streaming LatencyMs > 0, got %d", chatMeta.LatencyMs)
	}
	if chatMeta.TTFTMs != 0 {
		t.Fatalf("expected non-streaming TTFTMs == 0, got %d", chatMeta.TTFTMs)
	}
	fields, err := redisFabric.Client().HGetAll(ctx, routingSignalKey(dep.ID)).Result()
	if err != nil {
		t.Fatalf("HGetAll failed: %v", err)
	}
	if fields["ewma_latency_ms"] == "" {
		t.Fatal("expected ewma_latency_ms to be populated after non-streaming chat")
	}
	if fields["ewma_ttft_ms"] != "" {
		t.Fatalf("expected ewma_ttft_ms to remain empty after non-streaming chat, got %q", fields["ewma_ttft_ms"])
	}

	// Streaming must set TTFTMs > 0, LatencyMs >= TTFTMs, and populate ewma_ttft_ms in Redis.
	_, streamMeta, err := rm.ExecuteStream(ctx, idCtx, req, func(*domain.CanonicalStreamChunk) error { return nil }, nil)
	if err != nil {
		t.Fatalf("ExecuteStream failed: %v", err)
	}
	if streamMeta.TTFTMs <= 0 || streamMeta.LatencyMs < streamMeta.TTFTMs {
		t.Fatalf("expected streaming TTFTMs > 0 and LatencyMs >= TTFTMs, got ttft=%d latency=%d", streamMeta.TTFTMs, streamMeta.LatencyMs)
	}
	fields, err = redisFabric.Client().HGetAll(ctx, routingSignalKey(dep.ID)).Result()
	if err != nil {
		t.Fatalf("HGetAll failed: %v", err)
	}
	if fields["ewma_ttft_ms"] == "" {
		t.Fatal("expected ewma_ttft_ms to be populated after streaming chat")
	}
}

func TestExecuteStream_MidStreamFailureRecordsCBAndMetadata(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	vault, _ := auth.NewVault("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

	org := &domain.Organization{Name: "Org Stream", Slug: "org-stream", IsActive: true}
	_ = repo.CreateOrganization(ctx, org)

	cred := &domain.ProviderCredential{OrgID: org.ID, Provider: domain.ProviderOpenAI, Name: "c", IsActive: true}
	_ = vault.EncryptCredential(cred, "sk-test")
	_ = repo.CreateProviderCredential(ctx, cred)

	gm := &domain.GlobalModel{ID: "openai/gpt-4o", Provider: domain.ProviderOpenAI, ModelName: "gpt-4o", SupportsInference: true, SupportsStreaming: true, LifecycleStatus: domain.ModelStatusActive}
	_ = repo.UpsertGlobalModel(ctx, gm)

	group := &domain.ModelGroup{OrgID: org.ID, Alias: "stream-cb", RoutingStrategy: domain.StrategyWeightedShuffle, FailureThreshold: 2, CooldownSeconds: 30, IsActive: true}
	_ = repo.CreateModelGroup(ctx, group)
	dep := &domain.Deployment{
		ModelGroupID:   group.ID,
		GlobalModelID:  gm.ID,
		CredentialID:   cred.ID,
		DeploymentName: "dep-stream",
		Status:         domain.DeploymentStatusActive,
		Weight:         100,
	}
	_ = repo.CreateDeployment(ctx, dep)

	reg := adapter.NewRegistry()
	reg.Register(&stubChatAdapter{
		provider: domain.ProviderOpenAI,
		streamFn: func(ctx context.Context, dep *domain.Deployment, req *domain.CanonicalChatRequest, onChunk adapter.StreamChunkHandler) (*domain.TokenUsage, error) {
			if err := onChunk(&domain.CanonicalStreamChunk{ID: "c1", Choices: []domain.CanonicalStreamChoice{{Delta: domain.CanonicalStreamDelta{Content: "hello"}}}}); err != nil {
				return nil, err
			}
			return nil, errors.New("mid-stream EOF")
		},
	})

	rm := NewReliabilityManager(repo, reg, NewIntelligentRouter(repo, config.RouterConfig{}), NewLoadBalancer(), vault, nil, nil, config.RouterConfig{})
	idCtx := &domain.IdentityContext{OrgID: org.ID}

	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, meta, err := rm.ExecuteStream(ctx, idCtx, &domain.CanonicalChatRequest{
				Model:    "stream-cb",
				Messages: []domain.CanonicalMessage{{Role: "user", Content: "hi"}},
			}, func(chunk *domain.CanonicalStreamChunk) error { return nil }, nil)
			if err == nil {
				t.Errorf("expected mid-stream error")
				return
			}
			if meta == nil {
				t.Errorf("expected non-nil meta on mid-stream error: %v", err)
				return
			}
			if meta.WinningDeployment == nil || meta.WinningDeployment.ID != dep.ID {
				t.Errorf("expected WinningDeployment %s, got %+v", dep.ID, meta.WinningDeployment)
			}
			if meta.LatencyMs < 0 {
				t.Errorf("expected non-negative LatencyMs, got %d", meta.LatencyMs)
			}
		}()
	}
	wg.Wait()

	if state := rm.GetCircuitState(ctx, dep.ID); state != CircuitOpen {
		t.Fatalf("expected circuit state OPEN after 2 mid-stream failures, got %s", state)
	}
}

func TestGetHealthyDeployments_PreservesClosedWhenHalfOpenExists(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	gm := &domain.GlobalModel{ID: "openai/m1", Provider: domain.ProviderOpenAI, ModelName: "m1", SupportsInference: true, LifecycleStatus: domain.ModelStatusActive}
	_ = repo.UpsertGlobalModel(ctx, gm)
	cred := &domain.ProviderCredential{OrgID: "org-1", Provider: domain.ProviderOpenAI, Name: "c", IsActive: true}
	_ = repo.CreateProviderCredential(ctx, cred)

	group := &domain.ModelGroup{OrgID: "org-1", Alias: "g-half-open"}
	_ = repo.CreateModelGroup(ctx, group)
	depHalfOpen := &domain.Deployment{ModelGroupID: group.ID, GlobalModelID: gm.ID, CredentialID: cred.ID, DeploymentName: "half-open", Status: domain.DeploymentStatusActive}
	depClosed1 := &domain.Deployment{ModelGroupID: group.ID, GlobalModelID: gm.ID, CredentialID: cred.ID, DeploymentName: "closed-1", Status: domain.DeploymentStatusActive}
	depClosed2 := &domain.Deployment{ModelGroupID: group.ID, GlobalModelID: gm.ID, CredentialID: cred.ID, DeploymentName: "closed-2", Status: domain.DeploymentStatusActive}
	_ = repo.CreateDeployment(ctx, depHalfOpen)
	_ = repo.CreateDeployment(ctx, depClosed1)
	_ = repo.CreateDeployment(ctx, depClosed2)

	rm := NewReliabilityManager(repo, adapter.NewRegistry(), NewIntelligentRouter(repo, config.RouterConfig{}), NewLoadBalancer(), nil, nil, nil, config.RouterConfig{})

	// Trip depHalfOpen and expire its cooldown so it is in HALF_OPEN state.
	rm.tripCooldown(ctx, depHalfOpen.ID, 1)
	rm.mu.Lock()
	rm.cooldowns[depHalfOpen.ID].cooldownUntil = time.Now().Add(-time.Second)
	rm.mu.Unlock()

	healthy, err := rm.getHealthyDeployments(ctx, "", group)
	if err != nil {
		t.Fatalf("getHealthyDeployments failed: %v", err)
	}
	if len(healthy) != 2 {
		t.Fatalf("expected 2 healthy CLOSED deployments, got %d", len(healthy))
	}
	for _, d := range healthy {
		if d.ID == depHalfOpen.ID {
			t.Fatal("did not expect HALF_OPEN deployment when healthy CLOSED deployments exist")
		}
	}
	// Verify the unused HALF_OPEN probe lease was released.
	rm.mu.Lock()
	inFlight := rm.cooldowns[depHalfOpen.ID].halfOpenProbeInFlight
	rm.mu.Unlock()
	if inFlight {
		t.Fatal("expected unused HALF_OPEN probe lease to be released when CLOSED deployments exist")
	}

	// Now when only depHalfOpen is available, it should be isolated and returned.
	groupOnlyProbe := &domain.ModelGroup{OrgID: "org-1", Alias: "g-only-probe"}
	_ = repo.CreateModelGroup(ctx, groupOnlyProbe)
	depProbeOnly := &domain.Deployment{ModelGroupID: groupOnlyProbe.ID, GlobalModelID: gm.ID, CredentialID: cred.ID, DeploymentName: "probe-only", Status: domain.DeploymentStatusActive}
	_ = repo.CreateDeployment(ctx, depProbeOnly)
	rm.tripCooldown(ctx, depProbeOnly.ID, 1)
	rm.mu.Lock()
	rm.cooldowns[depProbeOnly.ID].cooldownUntil = time.Now().Add(-time.Second)
	rm.mu.Unlock()

	onlyProbe, err := rm.getHealthyDeployments(ctx, "", groupOnlyProbe)
	if err != nil {
		t.Fatalf("getHealthyDeployments failed: %v", err)
	}
	if len(onlyProbe) != 1 || onlyProbe[0].ID != depProbeOnly.ID || onlyProbe[0].CircuitProbeToken == "" {
		t.Fatalf("expected isolated HALF_OPEN probe with token, got %+v", onlyProbe)
	}
}

func assertCircuitState(t *testing.T, ctx context.Context, rm *ReliabilityManager, depID string, want CircuitState) {
	t.Helper()
	if got := rm.GetCircuitState(ctx, depID); got != want {
		t.Fatalf("GetCircuitState(%q) = %s, want %s", depID, got, want)
	}
}

func TestReliabilityManager_SetNowFunc_RestoreWallClockAndNilSafety(t *testing.T) {
	t.Parallel()

	t.Run("nil_receiver_safe", func(t *testing.T) {
		t.Parallel()
		var nilRM *ReliabilityManager
		fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		nilRM.SetNowFunc(func() time.Time { return fixed })
		nilRM.SetNowFunc(nil)

		before := time.Now()
		got := nilRM.now()
		after := time.Now()
		if got.Before(before) || got.After(after) {
			t.Fatalf("expected nil receiver now() within [%v, %v], got %v", before, after, got)
		}
	})

	t.Run("restores_wall_clock_on_nil", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		repo := storage.NewMemoryRepository()
		rm := NewReliabilityManager(repo, adapter.NewRegistry(), NewIntelligentRouter(repo, config.RouterConfig{}), NewLoadBalancer(), nil, nil, nil, config.RouterConfig{})
		t.Cleanup(rm.Close)

		past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
		rm.SetNowFunc(func() time.Time { return past })
		if got := rm.now(); !got.Equal(past) {
			t.Fatalf("expected injected clock %v, got %v", past, got)
		}

		rm.SetNowFunc(nil)
		before := time.Now()
		got := rm.now()
		after := time.Now()
		if got.Before(before) || got.After(after) {
			t.Fatalf("expected restored wall clock within [%v, %v], got %v", before, after, got)
		}

		rm.tripCooldownDuration(ctx, "dep-wall", time.Hour)
		assertCircuitState(t, ctx, rm, "dep-wall", CircuitOpen)
	})
}

func TestReliabilityManager_SetNowFunc_DeterministicCooldownAndPrune(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	repo := storage.NewMemoryRepository()
	cfg := config.RouterConfig{
		FailureWindow:    10 * time.Second,
		DefaultCooldown:  30 * time.Second,
		FailureThreshold: 2,
	}
	rm := NewReliabilityManager(repo, adapter.NewRegistry(), NewIntelligentRouter(repo, cfg), NewLoadBalancer(), nil, nil, nil, cfg)
	t.Cleanup(rm.Close)

	var cur atomic.Pointer[time.Time]
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	cur.Store(&t0)
	rm.SetNowFunc(func() time.Time {
		if !rm.mu.TryLock() {
			t.Errorf("nowFunc called while rm.mu is held")
		} else {
			rm.mu.Unlock()
		}
		return *cur.Load()
	})

	advance := func(d time.Duration) {
		next := cur.Load().Add(d)
		cur.Store(&next)
	}

	dep := &domain.Deployment{ID: "dep-clock"}

	// Failure 1 at t0 stays CLOSED.
	if tripped := rm.recordFailureWithDuration(ctx, dep, 2, 30*time.Second); tripped {
		t.Fatal("expected first failure not to trip circuit")
	}
	assertCircuitState(t, ctx, rm, dep.ID, CircuitClosed)

	// Advancing past FailureWindow resets the window so the next failure still does not trip.
	advance(11 * time.Second)
	if tripped := rm.recordFailureWithDuration(ctx, dep, 2, 30*time.Second); tripped {
		t.Fatal("expected failure after expired FailureWindow to reset counter")
	}
	assertCircuitState(t, ctx, rm, dep.ID, CircuitClosed)

	// Failure within window trips circuit to OPEN for 30s.
	advance(time.Second)
	if tripped := rm.recordFailureWithDuration(ctx, dep, 2, 30*time.Second); !tripped {
		t.Fatal("expected second failure within window to trip circuit")
	}
	assertCircuitState(t, ctx, rm, dep.ID, CircuitOpen)

	// Just before cooldown expiry: still OPEN and blocked.
	advance(29 * time.Second)
	assertCircuitState(t, ctx, rm, dep.ID, CircuitOpen)
	if allowed, _ := rm.allowDeploymentRequest(ctx, dep.ID); allowed {
		t.Fatal("expected request to be blocked while circuit is OPEN")
	}

	// Past cooldown expiry: HALF_OPEN admits exactly one probe, then closes on success.
	advance(2 * time.Second)
	assertCircuitState(t, ctx, rm, dep.ID, CircuitHalfOpen)
	allowed, token := rm.allowDeploymentRequest(ctx, dep.ID)
	if !allowed || token == "" {
		t.Fatalf("expected single HALF_OPEN probe to be admitted with token, got allowed=%v token=%q", allowed, token)
	}
	if secondAllowed, _ := rm.allowDeploymentRequest(ctx, dep.ID); secondAllowed {
		t.Fatal("expected concurrent caller to be blocked while HALF_OPEN probe is in flight")
	}

	dep.CircuitProbeToken = token
	rm.recordSuccess(ctx, dep)
	assertCircuitState(t, ctx, rm, dep.ID, CircuitClosed)

	// Trip another deployment and advance past cooldown + telemetry TTL to verify PruneTelemetryMaps uses rm.now().
	rm.tripCooldownDuration(ctx, "dep-prune", 30*time.Second)
	advance(defaultCooldownStateTTL + time.Minute)
	rm.PruneTelemetryMaps(ctx)

	rm.mu.Lock()
	_, hasCooldown := rm.cooldowns["dep-prune"]
	_, hasHint := rm.failureHints["dep-prune"]
	rm.mu.Unlock()
	if hasCooldown || hasHint {
		t.Fatalf("expected PruneTelemetryMaps to evict expired cooldown and hint, got cooldown=%v hint=%v", hasCooldown, hasHint)
	}
}

func TestReliabilityManager_SetNowFunc_ConcurrentAccess(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	repo := storage.NewMemoryRepository()
	rm := NewReliabilityManager(repo, adapter.NewRegistry(), NewIntelligentRouter(repo, config.RouterConfig{}), NewLoadBalancer(), nil, nil, nil, config.RouterConfig{})
	t.Cleanup(rm.Close)

	rm.tripCooldownDuration(ctx, "dep-race", time.Hour)

	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	future := time.Now().Add(2 * time.Hour)
	pastFn := func() time.Time { return past }
	futureFn := func() time.Time { return future }

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 200 {
				rm.SetNowFunc(pastFn)
				rm.SetNowFunc(futureFn)
				rm.SetNowFunc(nil)
			}
		})
	}
	for range 4 {
		wg.Go(func() {
			for range 200 {
				state := rm.GetCircuitState(ctx, "dep-race")
				if state != CircuitOpen && state != CircuitHalfOpen {
					t.Errorf("unexpected circuit state %s", state)
				}
				_ = rm.IsInCooldown(ctx, "dep-race")
			}
		})
	}
	wg.Wait()
}
