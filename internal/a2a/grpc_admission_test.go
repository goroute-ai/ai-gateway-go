package a2a_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a"
	"github.com/goroute-ai/ai-gateway-go/internal/a2a/pb"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type captureStreamServer struct {
	grpc.ServerStream
	ctx  context.Context
	sent []*pb.StreamResponse
}

func (c *captureStreamServer) Context() context.Context { return c.ctx }
func (c *captureStreamServer) Send(m *pb.StreamResponse) error {
	c.sent = append(c.sent, m)
	return nil
}

func newGRPCAdmissionFixture(t *testing.T) (*storage.MemoryRepository, *auth.Service, *auth.RBACEngine, *a2a.GRPCServer, *httptest.Server) {
	t.Helper()
	ctx := context.Background()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"task": map[string]any{
				"id":     "upstream-task-1",
				"status": map[string]any{"state": "TASK_STATE_COMPLETED"},
			},
		})
	}))
	t.Cleanup(upstream.Close)

	repo := storage.NewMemoryRepository()
	_ = repo.CreateOrganization(ctx, &domain.Organization{ID: "org_grpc_adm", Name: "Org", IsActive: true})
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:          "ag_allowed",
		OrgID:       "org_grpc_adm",
		Name:        "Allowed Agent",
		Slug:        "allowed-agent",
		EndpointURL: upstream.URL,
		IsActive:    true,
	})
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:          "ag_other",
		OrgID:       "org_grpc_adm",
		Name:        "Other Agent",
		Slug:        "other-agent",
		EndpointURL: upstream.URL,
		IsActive:    true,
	})

	pol, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	authSvc := auth.NewService(repo, nil, "", 0, 0)
	rbac := auth.NewRBACEngine(repo)
	router := a2a.NewRouterService(repo, nil, rbac, pol, nil, nil, nil)
	return repo, authSvc, rbac, a2a.NewGRPCServer(router, authSvc, rbac), upstream
}

func TestGRPCAdmission_EnforcesEndpointReadOnlyDelegationAndClientApp(t *testing.T) {
	ctx := context.Background()
	repo, authSvc, _, grpcSrv, _ := newGRPCAdmissionFixture(t)

	// 1. LLM-only virtual key (AllowedEndpoints: ["/v1/*"]) must be denied on gRPC.
	llmOnlyRaw := "sk-gw-grpc-llm-only-0001"
	_ = repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:               "vk_llm_only",
		OrgID:            "org_grpc_adm",
		KeyHash:          auth.HashKey(llmOnlyRaw),
		KeyPrefix:        "sk-gw-llm",
		AllowedEndpoints: []string{"/v1/*"},
		AllowedA2AAgents: []string{"*"},
		IsActive:         true,
	})
	llmCtx := metadata.NewIncomingContext(ctx, metadata.Pairs(
		"authorization", "Bearer "+llmOnlyRaw,
		"x-a2a-agent-slug", "allowed-agent",
	))
	_, err := grpcSrv.SendMessage(llmCtx, &pb.SendMessageRequest{
		Message: &pb.Message{Role: pb.Role_ROLE_USER, Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "hi"}}}},
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for LLM-only key on gRPC SendMessage, got %v", err)
	}
	if _, err := grpcSrv.ListTasks(llmCtx, &pb.ListTasksRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for LLM-only key on gRPC ListTasks, got %v", err)
	}

	// 2. Read-only virtual key can ListTasks (GET) but cannot SendMessage (POST).
	roRaw := "sk-gw-grpc-readonly-0002"
	_ = repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:               "vk_ro",
		OrgID:            "org_grpc_adm",
		KeyHash:          auth.HashKey(roRaw),
		KeyPrefix:        "sk-gw-ro",
		KeyType:          domain.KeyTypeReadOnly,
		AllowedEndpoints: []string{"/a2a/*"},
		AllowedA2AAgents: []string{"*"},
		IsActive:         true,
	})
	roCtx := metadata.NewIncomingContext(ctx, metadata.Pairs(
		"authorization", "Bearer "+roRaw,
		"x-a2a-agent-slug", "allowed-agent",
	))
	if _, err := grpcSrv.ListTasks(roCtx, &pb.ListTasksRequest{}); err != nil {
		t.Fatalf("expected read_only key to succeed on ListTasks, got %v", err)
	}
	if _, err := grpcSrv.SendMessage(roCtx, &pb.SendMessageRequest{
		Message: &pb.Message{Role: pb.Role_ROLE_USER, Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "write"}}}},
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for read_only key on SendMessage, got %v", err)
	}

	// 3. Delegated team narrowing restricts agent access on gRPC.
	_ = repo.CreateTeam(ctx, &domain.Team{
		ID:               "team_narrow",
		OrgID:            "org_grpc_adm",
		Name:             "Narrow Team",
		AllowedA2AAgents: []string{"allowed-agent"},
		IsActive:         true,
	})
	svcRaw := "sk-gw-grpc-svc-0003"
	_ = repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:               "vk_svc",
		OrgID:            "org_grpc_adm",
		KeyHash:          auth.HashKey(svcRaw),
		KeyPrefix:        "sk-gw-svc",
		AllowedEndpoints: []string{"/a2a/*"},
		AllowedA2AAgents: []string{"*"},
		IsActive:         true,
	})
	delegatedDeniedCtx := metadata.NewIncomingContext(ctx, metadata.Pairs(
		"authorization", "Bearer "+svcRaw,
		"x-a2a-agent-slug", "other-agent",
		"x-gateway-delegated-team-id", "team_narrow",
	))
	if _, err := grpcSrv.ListTasks(delegatedDeniedCtx, &pb.ListTasksRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for delegated team disallowing other-agent, got %v", err)
	}
	delegatedAllowedCtx := metadata.NewIncomingContext(ctx, metadata.Pairs(
		"authorization", "Bearer "+svcRaw,
		"x-a2a-agent-slug", "allowed-agent",
		"x-gateway-delegated-team-id", "team_narrow",
	))
	if _, err := grpcSrv.ListTasks(delegatedAllowedCtx, &pb.ListTasksRequest{}); err != nil {
		t.Fatalf("expected delegated team allowing allowed-agent to succeed, got %v", err)
	}

	// 4. Client app allowlist enforced on gRPC.
	appRaw := "sk-gw-grpc-app-0004"
	_ = repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:                "vk_app",
		OrgID:             "org_grpc_adm",
		KeyHash:           auth.HashKey(appRaw),
		KeyPrefix:         "sk-gw-app",
		AllowedEndpoints:  []string{"/a2a/*"},
		AllowedA2AAgents:  []string{"*"},
		AllowedClientApps: []string{"approved-cli"},
		IsActive:          true,
	})
	noAppCtx := metadata.NewIncomingContext(ctx, metadata.Pairs(
		"authorization", "Bearer "+appRaw,
		"x-a2a-agent-slug", "allowed-agent",
	))
	if _, err := grpcSrv.ListTasks(noAppCtx, &pb.ListTasksRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied when x-gateway-client-app missing for restricted key, got %v", err)
	}
	okAppCtx := metadata.NewIncomingContext(ctx, metadata.Pairs(
		"authorization", "Bearer "+appRaw,
		"x-a2a-agent-slug", "allowed-agent",
		"x-gateway-client-app", "approved-cli",
	))
	if _, err := grpcSrv.ListTasks(okAppCtx, &pb.ListTasksRequest{}); err != nil {
		t.Fatalf("expected matching x-gateway-client-app to succeed, got %v", err)
	}
	_ = authSvc
}

func TestGRPCAdmission_SendStreamingMessageResolvesSlugFromTaskIDAndAccessGroups(t *testing.T) {
	ctx := context.Background()
	repo, _, _, grpcSrv, _ := newGRPCAdmissionFixture(t)

	_ = repo.CreateTeam(ctx, &domain.Team{
		ID:       "team_a2a_grp",
		OrgID:    "org_grpc_adm",
		Name:     "A2A Group Team",
		IsActive: true,
	})
	_ = repo.UpsertModelAccessGroup(ctx, &domain.ModelAccessGroup{
		ID:               "grp_a2a",
		OrgID:            "org_grpc_adm",
		Name:             "a2a-group",
		AllowedA2AAgents: []string{"allowed-agent"},
		IsActive:         true,
		CreatedAt:        time.Now().UTC(),
		UpdatedAt:        time.Now().UTC(),
	})
	_ = repo.AddModelAccessGroupMember(ctx, &domain.ModelAccessGroupMember{
		OrgID:      "org_grpc_adm",
		GroupID:    "grp_a2a",
		MemberType: domain.ModelAccessGroupMemberTeam,
		MemberID:   "team_a2a_grp",
	})
	keyRaw := "sk-gw-grpc-stream-fallback-0005"
	_ = repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:               "vk_stream_fb",
		OrgID:            "org_grpc_adm",
		TeamID:           "team_a2a_grp",
		KeyHash:          auth.HashKey(keyRaw),
		KeyPrefix:        "sk-gw-sfb",
		AllowedEndpoints: []string{"/a2a/*"},
		AllowedA2AAgents: []string{"unrelated-agent"},
		IsActive:         true,
	})
	_ = repo.CreateA2ATask(ctx, &domain.A2ATask{
		ID:           "task_fb_1",
		AgentID:      "ag_allowed",
		OrgID:        "org_grpc_adm",
		VirtualKeyID: "vk_stream_fb",
		State:        domain.A2ATaskStateWorking,
	})

	// No x-a2a-agent-slug header and no message.metadata.agent_slug: must resolve via TaskId.
	streamCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+keyRaw))
	capStream := &captureStreamServer{ctx: streamCtx}
	err := grpcSrv.SendStreamingMessage(&pb.SendMessageRequest{
		Message: &pb.Message{
			TaskId: "task_fb_1",
			Role:   pb.Role_ROLE_USER,
			Parts:  []*pb.Part{{Content: &pb.Part_Text{Text: "continue"}}},
		},
	}, capStream)
	if err != nil {
		t.Fatalf("expected SendStreamingMessage TaskId fallback + access group grant to succeed, got %v", err)
	}
	if len(capStream.sent) == 0 {
		t.Fatal("expected at least one streamed frame")
	}
}
