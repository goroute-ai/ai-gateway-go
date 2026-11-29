package a2a_test

import (
	"context"
	"errors"
	"io"
	"net"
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
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
)

func TestGRPCServer_SendStreamingMessageAndJSONRPCAliases(t *testing.T) {
	ctx := context.Background()

	mockUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		respObj := &pb.SendMessageResponse{
			Payload: &pb.SendMessageResponse_Task{
				Task: &pb.Task{
					Status: &pb.TaskStatus{
						State: pb.TaskState_TASK_STATE_COMPLETED,
					},
					Artifacts: []*pb.Artifact{{
						Name:  "summary",
						Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "streaming-ok"}}},
					}},
				},
			},
		}
		outJSON, _ := a2a.ProtoJSONMarshaler.Marshal(respObj)
		_, _ = w.Write(outJSON)
	}))
	defer mockUpstream.Close()

	repo := storage.NewMemoryRepository()
	vault, err := auth.NewVault("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	rbac := auth.NewRBACEngine(repo)
	netPolicy, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: true,
		AllowInsecureHTTP:    true,
	})
	if err != nil {
		t.Fatalf("netPolicy: %v", err)
	}
	signer := a2a.NewGatewayCardSigner("gw-key-1", "ES256", nil, vault)
	verifier := a2a.NewUpstreamCardVerifier(nil)
	router := a2a.NewRouterService(repo, vault, rbac, netPolicy, nil, signer, verifier)
	authSvc := auth.NewService(repo, nil, "sk-gw-master-admin-secret-key", 10*time.Second, time.Minute)

	orgID := "org_stream_test"
	_ = repo.CreateOrganization(ctx, &domain.Organization{ID: orgID, Name: "Stream Org", IsActive: true})
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:                 "agent_stream_1",
		OrgID:              orgID,
		Name:               "Stream Agent",
		Slug:               "stream-agent",
		EndpointURL:        mockUpstream.URL,
		AuthType:           "none",
		TaskVisibilityMode: domain.TaskVisibilityKeyStrict,
		IsActive:           true,
	})

	rawVK := "sk-gw-stream-secret-key-98765"
	_ = repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:               "vk_stream_1",
		OrgID:            orgID,
		KeyHash:          auth.HashKey(rawVK),
		KeyPrefix:        "sk-gw-stre",
		AllowedEndpoints: []string{"*"},
		AllowedA2AAgents: []string{"*"},
		IsActive:         true,
		CreatedAt:        time.Now().UTC(),
	})

	// 1. Verify JSON-RPC method aliases: message/send, SendMessage, tasks/send
	idCtx, err := authSvc.AuthenticateVirtualKey(ctx, rawVK)
	if err != nil {
		t.Fatalf("auth vk: %v", err)
	}
	for _, method := range []string{"message/send", "SendMessage", "tasks/send"} {
		body := []byte(`{"jsonrpc":"2.0","id":"1","method":"` + method + `","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hello"}]}}}`)
		resp, err := router.DispatchJSONRPC(ctx, idCtx, "stream-agent", body)
		if err != nil {
			t.Fatalf("DispatchJSONRPC(%s): %v", method, err)
		}
		if resp.Error != nil {
			t.Fatalf("DispatchJSONRPC(%s) unexpected error: %+v", method, resp.Error)
		}
		if resp.Result == nil {
			t.Fatalf("DispatchJSONRPC(%s) expected result", method)
		}
	}

	// 2. Verify gRPC SendStreamingMessage
	lis := bufconn.Listen(1024 * 1024)
	grpcServer := grpc.NewServer()
	a2aGRPC := a2a.NewGRPCServer(router, authSvc, rbac)
	a2aGRPC.Register(grpcServer)
	go func() { _ = grpcServer.Serve(lis) }()
	defer grpcServer.Stop()

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("grpc dial: %v", err)
	}
	defer conn.Close()

	client := pb.NewA2AServiceClient(conn)
	md := metadata.Pairs("authorization", "Bearer "+rawVK, "x-a2a-agent-slug", "stream-agent")
	streamCtx := metadata.NewOutgoingContext(ctx, md)
	stream, err := client.SendStreamingMessage(streamCtx, &pb.SendMessageRequest{
		Message: &pb.Message{
			MessageId: "grpc-stream-msg-1",
			Role:      pb.Role_ROLE_USER,
			Parts:     []*pb.Part{{Content: &pb.Part_Text{Text: "stream please"}}},
		},
	})
	if err != nil {
		t.Fatalf("SendStreamingMessage: %v", err)
	}
	var count int
	var sawTask, sawStatus bool
	for {
		ev, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("stream.Recv: %v", err)
		}
		count++
		if ev.GetTask() != nil {
			sawTask = true
		}
		if ev.GetStatusUpdate() != nil {
			sawStatus = true
		}
	}
	if count < 2 || !sawTask || !sawStatus {
		t.Fatalf("expected task + status_update events from SendStreamingMessage, got count=%d sawTask=%v sawStatus=%v", count, sawTask, sawStatus)
	}
}
