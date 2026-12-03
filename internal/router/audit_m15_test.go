package router_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/adapter/openai"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestAuditM15NonIdempotentDispatchNeverRepeats(t *testing.T) {
	for _, tc := range []struct {
		name      string
		operation string
		status    int
		mode      string
	}{
		{name: "image network response loss", operation: "image", mode: "drop"},
		{name: "image timeout", operation: "image", mode: "timeout"},
		{name: "image 429", operation: "image", status: http.StatusTooManyRequests},
		{name: "image 500", operation: "image", status: http.StatusInternalServerError},
		{name: "image 502", operation: "image", status: http.StatusBadGateway},
		{name: "image malformed response body", operation: "image", mode: "malformed"},
		{name: "image truncated response body", operation: "image", mode: "truncated"},
		{name: "tts 500", operation: "tts", status: http.StatusInternalServerError},
		{name: "tts network response loss", operation: "tts", mode: "drop"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				switch tc.mode {
				case "drop":
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Errorf("hijack: %v", err)
						return
					}
					_ = conn.Close()
					return
				case "timeout":
					time.Sleep(100 * time.Millisecond)
					return
				case "malformed":
					w.Header().Set("Content-Type", "application/json")
					_, _ = fmt.Fprint(w, `{"data":`)
					return
				case "truncated":
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Content-Length", "1024")
					_, _ = fmt.Fprint(w, `{"data":`)
					return
				default:
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					_, _ = fmt.Fprint(w, `{"error":{"message":"synthetic upstream rejection"}}`)
				}
			}))
			defer server.Close()

			rm, org := newAuditM15Router(t, server)
			var err error
			if tc.operation == "image" {
				_, _, err = rm.ExecuteImage(context.Background(), &domain.IdentityContext{OrgID: org.ID}, &domain.CanonicalImageRequest{
					Model: "audit-m15-image", Prompt: "synthetic image",
				})
			} else {
				stream, _, _, callErr := rm.ExecuteAudioSpeech(context.Background(), &domain.IdentityContext{OrgID: org.ID}, &domain.CanonicalAudioSpeechRequest{
					Model: "audit-m15-tts", Input: "synthetic speech", Voice: "alloy",
				})
				if stream != nil {
					_ = stream.Close()
				}
				err = callErr
			}
			if err == nil {
				t.Fatal("expected synthetic upstream failure")
			}
			if calls.Load() != 1 {
				t.Fatalf("non-idempotent %s request was dispatched %d times", tc.operation, calls.Load())
			}
		})
	}
}

func newAuditM15Router(t *testing.T, server *httptest.Server) (*router.ReliabilityManager, *domain.Organization) {
	t.Helper()
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	vault, err := auth.NewVault("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	org := &domain.Organization{ID: "org-audit-m15", Name: "Audit M15", Slug: "audit-m15", IsActive: true}
	if err := repo.CreateOrganization(ctx, org); err != nil {
		t.Fatal(err)
	}
	cred := &domain.ProviderCredential{OrgID: org.ID, Provider: domain.ProviderOpenAI, Name: "synthetic", BaseURL: server.URL + "/v1", IsActive: true}
	if err := vault.EncryptCredential(cred, "sk-synthetic-m15"); err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateProviderCredential(ctx, cred); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		alias      string
		operation  domain.OperationType
		capability domain.ModelCapabilities
	}{
		{alias: "audit-m15-image", operation: domain.OperationImageGeneration, capability: domain.ModelCapabilities{ImageGen: domain.CapabilitySupported}},
		{alias: "audit-m15-tts", operation: domain.OperationAudioTTS, capability: domain.ModelCapabilities{AudioTTS: domain.CapabilitySupported}},
	} {
		fallback := &domain.ModelGroup{OrgID: org.ID, Alias: tc.alias + "-fallback", RoutingStrategy: domain.StrategyRoundRobin, IsActive: true}
		if err := repo.CreateModelGroup(ctx, fallback); err != nil {
			t.Fatal(err)
		}
		primary := &domain.ModelGroup{OrgID: org.ID, Alias: tc.alias, RoutingStrategy: domain.StrategyRoundRobin, MaxRetries: 3, FallbackGroupIDs: []string{fallback.ID}, IsActive: true}
		if err := repo.CreateModelGroup(ctx, primary); err != nil {
			t.Fatal(err)
		}
		gm := &domain.GlobalModel{
			ID: "openai/" + tc.alias, Provider: domain.ProviderOpenAI, ModelName: tc.alias,
			SupportsInference: true, LifecycleStatus: domain.ModelStatusActive,
			SupportedOperations: []domain.OperationType{tc.operation}, Capabilities: tc.capability,
		}
		if err := repo.UpsertGlobalModel(ctx, gm); err != nil {
			t.Fatal(err)
		}
		for _, group := range []*domain.ModelGroup{primary, fallback} {
			for i := 0; i < 2; i++ {
				dep := &domain.Deployment{
					ModelGroupID: group.ID, GlobalModelID: gm.ID, CredentialID: cred.ID,
					DeploymentName: fmt.Sprintf("dep-%s-%d", group.ID, i), Status: domain.DeploymentStatusActive, TimeoutMs: 20,
				}
				if err := repo.CreateDeployment(ctx, dep); err != nil {
					t.Fatal(err)
				}
			}
		}
	}

	policy, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	adp := openai.NewAdapter(server.Client())
	adp.SetSSRFPolicy(policy)
	registry := adapter.NewRegistry()
	registry.Register(adp)
	cfg := config.Default().Router
	cfg.BaseRetryDelay = time.Millisecond
	cfg.MaxRetryDelay = 5 * time.Millisecond
	return router.NewReliabilityManager(repo, registry, router.NewIntelligentRouter(repo, cfg), router.NewLoadBalancer(), vault, auth.NewRBACEngine(repo), nil, cfg), org
}
