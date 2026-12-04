package a2a

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a/pb"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestRouterService_BlocksCrossAgentTaskAccessBypass(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	rbac := auth.NewRBACEngine(repo)
	router := NewRouterService(repo, nil, rbac, nil, nil, nil, nil)

	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:                 "agent_restricted",
		OrgID:              "org_1",
		Name:               "Restricted Agent",
		Slug:               "restricted",
		EndpointURL:        "https://restricted.example.com/a2a",
		TaskVisibilityMode: domain.TaskVisibilityKeyStrict,
		IsActive:           true,
	})
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:                 "agent_public",
		OrgID:              "org_1",
		Name:               "Public Team Agent",
		Slug:               "public-team",
		EndpointURL:        "https://public.example.com/a2a",
		TaskVisibilityMode: domain.TaskVisibilityTeam,
		IsActive:           true,
	})
	_ = repo.CreateA2ATask(ctx, &domain.A2ATask{
		ID:           "task_secret_1",
		AgentID:      "agent_restricted",
		OrgID:        "org_1",
		TeamID:       "team_1",
		VirtualKeyID: "vk_owner",
		State:        domain.A2ATaskStateWorking,
	})

	// Attacker in same team is ONLY allowed to access "public-team", NOT "restricted".
	attacker := &domain.IdentityContext{
		OrgID:               "org_1",
		TeamID:              "team_1",
		VirtualKeyID:        "vk_attacker",
		KeyAllowedA2AAgents: []string{"public-team"},
	}

	if _, err := router.GetTask(ctx, attacker, "public-team", "task_secret_1"); err == nil {
		t.Fatalf("expected GetTask cross-agent bypass to fail")
	}
	if _, err := router.CancelTask(ctx, attacker, "public-team", "task_secret_1"); err == nil {
		t.Fatalf("expected CancelTask cross-agent bypass to fail")
	}
	if _, err := router.SendMessage(ctx, attacker, "public-team", &pb.SendMessageRequest{
		Message: &pb.Message{
			TaskId: "task_secret_1",
			Role:   pb.Role_ROLE_USER,
			Parts:  []*pb.Part{{Content: &pb.Part_Text{Text: "hijack"}}},
		},
	}); err == nil {
		t.Fatalf("expected SendMessage cross-agent bypass to fail")
	}

	sub := NewStreamSubscriber(repo, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/a2a/v1/agents/public-team/tasks/task_secret_1:subscribe", nil)
	sub.SubscribeTaskStreamForAgent(rec, req, attacker, "agent_public", "public-team", "task_secret_1", domain.TaskVisibilityTeam)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-agent SubscribeTaskStreamForAgent, got %d", rec.Code)
	}

	// Fail closed: empty expectedAgentID or unknown agent slug MUST return 404 even for task owner.
	owner := &domain.IdentityContext{
		OrgID:        "org_1",
		TeamID:       "team_1",
		VirtualKeyID: "vk_owner",
	}
	recEmpty := httptest.NewRecorder()
	sub.SubscribeTaskStreamForAgent(recEmpty, req, owner, "", "restricted", "task_secret_1", domain.TaskVisibilityKeyStrict)
	if recEmpty.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when expectedAgentID is empty, got %d", recEmpty.Code)
	}
	recUnknownSlug := httptest.NewRecorder()
	sub.SubscribeTaskStream(recUnknownSlug, req, owner, "nonexistent-slug", "task_secret_1", domain.TaskVisibilityKeyStrict)
	if recUnknownSlug.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when agent slug lookup fails, got %d", recUnknownSlug.Code)
	}
}

func TestServeWellKnownAgentCard_RequiresIsPublicAndConcurrentSignerRaceFree(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:          "agent_priv",
		OrgID:       "org_a",
		Name:        "Private Tenant Agent",
		Slug:        "private-agent",
		EndpointURL: "https://priv.example.com/a2a",
		IsActive:    true,
		IsPublic:    false,
	})
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:          "agent_pub",
		OrgID:       "org_a",
		Name:        "Public Discovery Agent",
		Slug:        "public-agent",
		EndpointURL: "https://pub.example.com/a2a",
		IsActive:    true,
		IsPublic:    true,
	})

	signer := NewGatewayCardSigner("gw-key-1", "ES256", nil, nil)

	// 1. No ?agent= param must return generic hub card, NOT first tenant's private agent
	recDefault := httptest.NewRecorder()
	reqDefault := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil)
	ServeWellKnownAgentCard(recDefault, reqDefault, repo, signer, "https://gw.example.com", "")
	if recDefault.Code != http.StatusOK || strings.Contains(recDefault.Body.String(), "Private Tenant Agent") {
		t.Fatalf("default well-known card leaked private tenant agent: status=%d body=%s", recDefault.Code, recDefault.Body.String())
	}

	// 2. Private agent explicitly requested must return 404
	recPriv := httptest.NewRecorder()
	reqPriv := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json?agent=private-agent", nil)
	ServeWellKnownAgentCard(recPriv, reqPriv, repo, signer, "https://gw.example.com", "")
	if recPriv.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for non-public agent, got %d (%s)", recPriv.Code, recPriv.Body.String())
	}

	// 3. Public agent requested concurrently must succeed without data race in signDigest
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json?agent=public-agent", nil)
			ServeWellKnownAgentCard(rec, req, repo, signer, "https://gw.example.com", "")
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Public Discovery Agent") {
				t.Errorf("expected 200 public card, got %d (%s)", rec.Code, rec.Body.String())
			}
		}()
	}
	wg.Wait()
}

func TestUpstreamCardVerifier_RS256UsesCryptoSHA256(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	card := &pb.AgentCard{Name: "RS256 Agent", Version: "1.0.0"}
	cardJSON, err := protojson.Marshal(card)
	if err != nil {
		t.Fatalf("protojson.Marshal: %v", err)
	}
	var cardMap map[string]any
	_ = json.Unmarshal(cardJSON, &cardMap)
	canon, err := CanonicalizeJCS(cardMap)
	if err != nil {
		t.Fatalf("CanonicalizeJCS: %v", err)
	}
	hdrJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "rsa-1"})
	hdrB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
	payB64 := base64.RawURLEncoding.EncodeToString(canon)
	sigInput := hdrB64 + "." + payB64
	digest := sha256.Sum256([]byte(sigInput))

	validSig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("rsa.SignPKCS1v15: %v", err)
	}
	jws := sigInput + "." + base64.RawURLEncoding.EncodeToString(validSig)

	verifier := NewUpstreamCardVerifier(map[string]any{"rsa-1": &priv.PublicKey})
	if err := verifier.VerifyAgentCard(card, jws); err != nil {
		t.Fatalf("expected valid RFC 7515 RS256 signature to verify, got %v", err)
	}

	// Raw hash(0) signature without DigestInfo must be rejected
	rawSig, err := rsa.SignPKCS1v15(rand.Reader, priv, 0, digest[:])
	if err != nil {
		t.Fatalf("rsa.SignPKCS1v15(0): %v", err)
	}
	badJWS := sigInput + "." + base64.RawURLEncoding.EncodeToString(rawSig)
	if err := verifier.VerifyAgentCard(card, badJWS); err == nil {
		t.Fatalf("expected raw hash(0) signature without SHA-256 DigestInfo to be rejected")
	}
}

func TestGRPCServer_CreateTaskPushNotificationConfig_RejectsPrivateAndHTTPURLs(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	authSvc := auth.NewService(repo, nil, "", 0, 0)
	_ = repo.CreateOrganization(ctx, &domain.Organization{ID: "org_grpc", Name: "Org", IsActive: true})
	issued, err := authSvc.IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:            "org_grpc",
		Name:             "key-grpc",
		AllowedEndpoints: []string{"/a2a/*"},
		AllowedA2AAgents: []string{"*"},
	})
	if err != nil {
		t.Fatalf("IssueVirtualKey: %v", err)
	}
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:          "ag_1",
		OrgID:       "org_grpc",
		Name:        "Agent",
		Slug:        "ag1",
		EndpointURL: "https://agent.example.com/a2a",
		IsActive:    true,
	})
	_ = repo.CreateA2ATask(ctx, &domain.A2ATask{
		ID:           "task_1",
		AgentID:      "ag_1",
		OrgID:        "org_grpc",
		VirtualKeyID: issued.ID,
		State:        domain.A2ATaskStateWorking,
	})

	rbac := auth.NewRBACEngine(repo)
	router := NewRouterService(repo, nil, rbac, nil, nil, nil, nil)
	grpcSrv := NewGRPCServer(router, authSvc, rbac)
	authedCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+issued.RawKey))

	for _, badURL := range []string{
		"http://127.0.0.1:8080/hook",
		"http://169.254.169.254/latest/meta-data",
		"https://127.0.0.1/hook",
		"https://10.0.0.5/hook",
	} {
		_, err := grpcSrv.CreateTaskPushNotificationConfig(authedCtx, &pb.TaskPushNotificationConfig{
			TaskId: "task_1",
			Url:    badURL,
		})
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("expected InvalidArgument for %q, got %v", badURL, err)
		}
	}
}
