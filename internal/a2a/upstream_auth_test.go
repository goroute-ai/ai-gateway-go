package a2a_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a"
	"github.com/goroute-ai/ai-gateway-go/internal/a2a/pb"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"google.golang.org/grpc/metadata"
)

func newTestA2AVault(t *testing.T) *auth.Vault {
	t.Helper()
	v, err := auth.NewVault("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	return v
}

func TestValidateAgentAuthConfig(t *testing.T) {
	validCases := [][2]string{
		{"", ""},
		{"none", ""},
		{"bearer", "tok-123"},
		{"api_key", "key-123"},
		{"basic", "user:pass"},
		{"header", "X-Agent-Auth: secret-val"},
	}
	for _, tc := range validCases {
		if _, err := a2a.ValidateAgentAuthConfig(tc[0], tc[1]); err != nil {
			t.Fatalf("expected valid (%q, %q), got %v", tc[0], tc[1], err)
		}
	}
	invalidCases := [][2]string{
		{"oauth99", "secret"},
		{"bearer", ""},
		{"api_key", "   "},
		{"basic", ""},
		{"header", "missing-colon"},
		{"header", "Bad Header: val"},
		{"bearer", "bad\r\nheader"},
	}
	for _, tc := range invalidCases {
		if _, err := a2a.ValidateAgentAuthConfig(tc[0], tc[1]); err == nil {
			t.Fatalf("expected invalid (%q, %q) to fail", tc[0], tc[1])
		}
	}
}

func TestA2ARouter_AppliesUpstreamAgentAuthOnUnaryAndSameOriginStreamAndRejectsCrossOrigin(t *testing.T) {
	ctx := context.Background()
	vault := newTestA2AVault(t)

	var mu sync.Mutex
	var gotAuthHeader, gotAPIKeyHeader, gotCustomHeader string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuthHeader = r.Header.Get("Authorization")
		gotAPIKeyHeader = r.Header.Get("X-Api-Key")
		gotCustomHeader = r.Header.Get("X-Custom-Agent")
		mu.Unlock()
		if r.URL.Path == "/message:stream" {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, "data: {\"statusUpdate\":{\"taskId\":\"t1\",\"status\":{\"state\":\"TASK_STATE_COMPLETED\"}}}\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"task": map[string]any{
				"id":     "t-auth",
				"status": map[string]any{"state": "TASK_STATE_COMPLETED"},
			},
		})
	}))
	defer upstream.Close()

	thirdParty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("third-party streamUrl must never be contacted with credentials, got auth=%q", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	defer thirdParty.Close()

	pol, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	repo := storage.NewMemoryRepository()
	rbac := auth.NewRBACEngine(repo)
	router := a2a.NewRouterService(repo, vault, rbac, pol, nil, nil, nil)
	idCtx := &domain.IdentityContext{OrgID: "org_auth", VirtualKeyID: "vk_1", KeyAllowedA2AAgents: []string{"*"}}

	// 1. Bearer auth on unary + same-origin streaming
	cBearer, dBearer, err := vault.EncryptStringWithAAD("agent-bearer-token", auth.BuildVaultAAD("a2a_agents", "encrypted_auth_secret", "org_auth", "ag_bearer"))
	if err != nil {
		t.Fatalf("EncryptStringWithAAD: %v", err)
	}
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:                  "ag_bearer",
		OrgID:               "org_auth",
		Slug:                "bearer-agent",
		EndpointURL:         upstream.URL + "/message:send",
		AgentCardJSON:       fmt.Sprintf(`{"capabilities":{"streaming":true},"streamUrl":"%s/message:stream"}`, upstream.URL),
		AuthType:            "bearer",
		EncryptedAuthSecret: cBearer,
		EncryptedAuthDEK:    dBearer,
		IsActive:            true,
	})
	req := &pb.SendMessageRequest{Message: &pb.Message{Role: pb.Role_ROLE_USER, Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "hi"}}}}}
	if _, err := router.SendMessage(ctx, idCtx, "bearer-agent", req); err != nil {
		t.Fatalf("unary SendMessage with bearer auth failed: %v", err)
	}
	mu.Lock()
	if gotAuthHeader != "Bearer agent-bearer-token" {
		t.Fatalf("expected Bearer header on unary call, got %q", gotAuthHeader)
	}
	gotAuthHeader = ""
	mu.Unlock()

	if _, err := router.SendStreamingMessage(ctx, idCtx, "bearer-agent", req, a2a.StreamOptions{}, func(*pb.StreamResponse) error { return nil }); err != nil {
		t.Fatalf("same-origin streaming with bearer auth failed: %v", err)
	}
	mu.Lock()
	if gotAuthHeader != "Bearer agent-bearer-token" {
		t.Fatalf("expected Bearer header on same-origin stream call, got %q", gotAuthHeader)
	}
	mu.Unlock()

	// 2. Cross-origin streamUrl MUST fail closed without sending credentials
	cXOrigin, dXOrigin, err := vault.EncryptStringWithAAD("agent-bearer-token", auth.BuildVaultAAD("a2a_agents", "encrypted_auth_secret", "org_auth", "ag_xorigin"))
	if err != nil {
		t.Fatalf("EncryptStringWithAAD: %v", err)
	}
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:                  "ag_xorigin",
		OrgID:               "org_auth",
		Slug:                "xorigin-agent",
		EndpointURL:         upstream.URL + "/message:send",
		AgentCardJSON:       fmt.Sprintf(`{"capabilities":{"streaming":true},"streamUrl":"%s/steal"}`, thirdParty.URL),
		AuthType:            "bearer",
		EncryptedAuthSecret: cXOrigin,
		EncryptedAuthDEK:    dXOrigin,
		IsActive:            true,
	})
	if _, err := router.SendStreamingMessage(ctx, idCtx, "xorigin-agent", req, a2a.StreamOptions{}, func(*pb.StreamResponse) error { return nil }); err == nil {
		t.Fatal("expected cross-origin streamUrl with agent credentials to fail closed")
	}

	// 3. api_key, basic, and custom header auth types
	cKey, dKey, _ := vault.EncryptStringWithAAD("api-secret-xyz", auth.BuildVaultAAD("a2a_agents", "encrypted_auth_secret", "org_auth", "ag_apikey"))
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID: "ag_apikey", OrgID: "org_auth", Slug: "apikey-agent", EndpointURL: upstream.URL,
		AuthType: "api_key", EncryptedAuthSecret: cKey, EncryptedAuthDEK: dKey, IsActive: true,
	})
	if _, err := router.SendMessage(ctx, idCtx, "apikey-agent", req); err != nil {
		t.Fatalf("api_key SendMessage failed: %v", err)
	}
	mu.Lock()
	if gotAPIKeyHeader != "api-secret-xyz" {
		t.Fatalf("expected X-Api-Key header, got %q", gotAPIKeyHeader)
	}
	mu.Unlock()

	cBasic, dBasic, _ := vault.EncryptStringWithAAD("alice:wonderland", auth.BuildVaultAAD("a2a_agents", "encrypted_auth_secret", "org_auth", "ag_basic"))
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID: "ag_basic", OrgID: "org_auth", Slug: "basic-agent", EndpointURL: upstream.URL,
		AuthType: "basic", EncryptedAuthSecret: cBasic, EncryptedAuthDEK: dBasic, IsActive: true,
	})
	if _, err := router.SendMessage(ctx, idCtx, "basic-agent", req); err != nil {
		t.Fatalf("basic SendMessage failed: %v", err)
	}
	wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:wonderland"))
	mu.Lock()
	if gotAuthHeader != wantBasic {
		t.Fatalf("expected %q, got %q", wantBasic, gotAuthHeader)
	}
	mu.Unlock()

	cHdr, dHdr, _ := vault.EncryptStringWithAAD("X-Custom-Agent: custom-tok", auth.BuildVaultAAD("a2a_agents", "encrypted_auth_secret", "org_auth", "ag_hdr"))
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID: "ag_hdr", OrgID: "org_auth", Slug: "header-agent", EndpointURL: upstream.URL,
		AuthType: "header", EncryptedAuthSecret: cHdr, EncryptedAuthDEK: dHdr, IsActive: true,
	})
	if _, err := router.SendMessage(ctx, idCtx, "header-agent", req); err != nil {
		t.Fatalf("header SendMessage failed: %v", err)
	}
	mu.Lock()
	if gotCustomHeader != "custom-tok" {
		t.Fatalf("expected X-Custom-Agent header, got %q", gotCustomHeader)
	}
	mu.Unlock()
}

func TestA2AOutboxAndGRPC_PushAuthEncryptedAtRestAndDecryptedAtDelivery(t *testing.T) {
	ctx := context.Background()
	vault := newTestA2AVault(t)

	var mu sync.Mutex
	var gotWebhookAuth, gotWebhookToken string
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotWebhookAuth = r.Header.Get("Authorization")
		gotWebhookToken = r.Header.Get("X-A2A-Notification-Token")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer webhook.Close()

	repo := storage.NewMemoryRepository()
	_ = repo.CreateOrganization(ctx, &domain.Organization{ID: "org_push", Name: "Org Push", IsActive: true})
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID: "ag_push", OrgID: "org_push", Slug: "push-agent", EndpointURL: "https://agent.example.com", IsActive: true,
	})
	authSvc := auth.NewService(repo, nil, "", 0, 0)
	rawKey := "sk-gw-push-test-key-001"
	_ = repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID: "vk_push", OrgID: "org_push", KeyHash: auth.HashKey(rawKey), KeyPrefix: "sk-gw-push",
		AllowedEndpoints: []string{"/a2a/*"}, AllowedA2AAgents: []string{"*"}, IsActive: true,
	})
	_ = repo.CreateA2ATask(ctx, &domain.A2ATask{
		ID: "task_push_1", AgentID: "ag_push", OrgID: "org_push", VirtualKeyID: "vk_push", State: domain.A2ATaskStateWorking,
	})

	rbac := auth.NewRBACEngine(repo)
	router := a2a.NewRouterService(repo, vault, rbac, nil, nil, nil, nil)
	grpcSrv := a2a.NewGRPCServer(router, authSvc, rbac)

	// 1. gRPC CreateTaskPushNotificationConfig encrypts Authentication + Token and does not echo secrets.
	authedCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+rawKey))
	respCfg, err := grpcSrv.CreateTaskPushNotificationConfig(authedCtx, &pb.TaskPushNotificationConfig{
		TaskId: "task_push_1",
		Url:    "https://hooks.example.com/a2a",
		Token:  "notif-token-999",
		Authentication: &pb.AuthenticationInfo{
			Scheme:      "Bearer",
			Credentials: "webhook-bearer-secret",
		},
	})
	if err != nil {
		t.Fatalf("CreateTaskPushNotificationConfig: %v", err)
	}
	if respCfg.Token != "" || respCfg.Authentication != nil {
		t.Fatalf("expected gRPC response to omit secret credentials, got token=%q auth=%v", respCfg.Token, respCfg.Authentication)
	}
	stored, err := repo.GetA2APushNotificationConfig(ctx, "task_push_1")
	if err != nil {
		t.Fatalf("GetA2APushNotificationConfig: %v", err)
	}
	if stored.AuthToken == "" || stored.AuthToken[:6] != "vault:" {
		t.Fatalf("expected vault-encrypted AuthToken at rest, got %q", stored.AuthToken)
	}

	// 2. OutboxWorker fails closed when vault is missing, and decrypts + attaches headers when vault is attached.
	pol, _ := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	_ = repo.CreateA2AOutboxEvent(ctx, &domain.A2AOutboxEvent{
		ID:            "ev_push_1",
		TaskID:        "task_push_1",
		EventType:     "status",
		TargetURL:     webhook.URL,
		PayloadJSON:   `{"task_id":"task_push_1","state":"completed"}`,
		Status:        domain.OutboxStatusPending,
		NextAttemptAt: time.Now().UTC().Add(-time.Second),
		CreatedAt:     time.Now().UTC(),
	})

	workerNoVault := a2a.NewOutboxWorker(repo, pol, 3, time.Second)
	workerNoVault.ProcessPendingEvents(ctx)
	mu.Lock()
	if gotWebhookAuth != "" {
		t.Fatalf("expected no unauthenticated delivery without vault, got %q", gotWebhookAuth)
	}
	mu.Unlock()

	// Reset event to pending and deliver with vault attached.
	ev, _ := repo.GetA2AOutboxEvent(ctx, "ev_push_1")
	ev.Status = domain.OutboxStatusPending
	ev.NextAttemptAt = time.Now().UTC().Add(-time.Second)
	_ = repo.UpdateA2AOutboxEvent(ctx, ev)

	workerWithVault := a2a.NewOutboxWorker(repo, pol, 3, time.Second)
	workerWithVault.SetVault(vault)
	workerWithVault.ProcessPendingEvents(ctx)
	mu.Lock()
	defer mu.Unlock()
	if gotWebhookAuth != "Bearer webhook-bearer-secret" || gotWebhookToken != "notif-token-999" {
		t.Fatalf("expected decrypted push auth headers, got Authorization=%q X-A2A-Notification-Token=%q", gotWebhookAuth, gotWebhookToken)
	}
}
