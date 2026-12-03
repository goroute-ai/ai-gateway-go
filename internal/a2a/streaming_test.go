package a2a

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a/pb"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/structpb"
)

func newTestStreamingRouter(t *testing.T, repo storage.Repository) *RouterService {
	t.Helper()
	pol, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatalf("network.NewPolicy: %v", err)
	}
	return NewRouterService(repo, nil, auth.NewRBACEngine(repo), pol, nil, nil, nil)
}

func TestSendStreamingMessage_IncrementalTrueUpstreamAndEmulatedFallback(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	router := newTestStreamingRouter(t, repo)

	frame1Received := make(chan struct{})
	releaseFrame2 := make(chan struct{})

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/message:stream") {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)

			// Frame 1: Working status with cost metadata
			f1 := &pb.StreamResponse{
				Payload: &pb.StreamResponse_StatusUpdate{
					StatusUpdate: &pb.TaskStatusUpdateEvent{
						TaskId: "upstream-task",
						Status: &pb.TaskStatus{
							State: pb.TaskState_TASK_STATE_WORKING,
							Message: &pb.Message{
								Role:  pb.Role_ROLE_AGENT,
								Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "step-1-working"}}},
							},
						},
						Metadata: &structpb.Struct{Fields: map[string]*structpb.Value{
							"cost_micros": structpb.NewNumberValue(15),
						}},
					},
				},
			}
			b1, _ := ProtoJSONMarshaler.Marshal(f1)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b1)
			if flusher != nil {
				flusher.Flush()
			}

			// Block until downstream client proves it already received Frame 1!
			select {
			case <-releaseFrame2:
			case <-r.Context().Done():
				return
			}

			// Frame 2: Completed status
			f2 := &pb.StreamResponse{
				Payload: &pb.StreamResponse_StatusUpdate{
					StatusUpdate: &pb.TaskStatusUpdateEvent{
						TaskId: "upstream-task",
						Status: &pb.TaskStatus{
							State: pb.TaskState_TASK_STATE_COMPLETED,
							Message: &pb.Message{
								Role:  pb.Role_ROLE_AGENT,
								Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "step-2-done"}}},
							},
						},
					},
				},
			}
			b2, _ := ProtoJSONMarshaler.Marshal(f2)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b2)
			if flusher != nil {
				flusher.Flush()
			}
			return
		}

		// Unary fallback endpoint (/message:send)
		w.Header().Set("Content-Type", "application/json")
		resp := &pb.SendMessageResponse{
			Payload: &pb.SendMessageResponse_Task{
				Task: &pb.Task{
					Id: "unary-task",
					Status: &pb.TaskStatus{
						State: pb.TaskState_TASK_STATE_COMPLETED,
						Message: &pb.Message{
							Role:  pb.Role_ROLE_AGENT,
							Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "unary-ok"}}},
						},
					},
				},
			},
		}
		b, _ := ProtoJSONMarshaler.Marshal(resp)
		_, _ = w.Write(b)
	}))
	defer upstream.Close()

	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:            "ag-stream",
		OrgID:         "org-1",
		Name:          "Streaming Agent",
		Slug:          "stream-agent",
		EndpointURL:   upstream.URL + "/message:send",
		AgentCardJSON: `{"name":"Streaming Agent","capabilities":{"streaming":true}}`,
		IsActive:      true,
	})
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:            "ag-unary",
		OrgID:         "org-1",
		Name:          "Unary Agent",
		Slug:          "unary-agent",
		EndpointURL:   upstream.URL + "/message:send",
		AgentCardJSON: `{"name":"Unary Agent","capabilities":{"streaming":false}}`,
		IsActive:      true,
	})

	idCtx := &domain.IdentityContext{OrgID: "org-1", VirtualKeyID: "vk-1"}
	req := &pb.SendMessageRequest{
		Message: &pb.Message{
			Role:  pb.Role_ROLE_USER,
			Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "run stream"}}},
		},
	}

	// 1. True incremental upstream streaming: frame 1 MUST arrive before upstream sends frame 2.
	var gotFrames []*pb.StreamResponse
	var gotMode string
	var once sync.Once
	mode, err := router.SendStreamingMessage(ctx, idCtx, "stream-agent", req, StreamOptions{
		OnMode: func(m string) { gotMode = m },
	}, func(ev *pb.StreamResponse) error {
		gotFrames = append(gotFrames, ev)
		if len(gotFrames) == 1 {
			once.Do(func() {
				close(frame1Received)
				close(releaseFrame2)
			})
		}
		return nil
	})
	if err != nil {
		t.Fatalf("SendStreamingMessage(upstream): %v", err)
	}
	if mode != StreamModeUpstream || gotMode != StreamModeUpstream {
		t.Fatalf("expected StreamModeUpstream, got mode=%q callback=%q", mode, gotMode)
	}
	if len(gotFrames) != 2 {
		t.Fatalf("expected 2 streamed frames, got %d", len(gotFrames))
	}
	gwTaskID := gotFrames[0].GetStatusUpdate().GetTaskId()
	if !strings.HasPrefix(gwTaskID, "task_") {
		t.Fatalf("expected rewritten gateway task ID, got %q", gwTaskID)
	}
	// Verify monotonic durable events and accumulated cost in storage
	task, err := repo.GetA2ATask(ctx, gwTaskID)
	if err != nil || task.TotalCostMicros != 15 || task.State != domain.A2ATaskStateCompleted {
		t.Fatalf("unexpected persisted task: %+v err=%v", task, err)
	}
	events, err := repo.ListA2ATaskEvents(ctx, gwTaskID, 0, 10)
	if err != nil || len(events) < 3 {
		t.Fatalf("expected >=3 durable events (1 inbound + 2 streamed), got %d err=%v", len(events), err)
	}
	for i := 1; i < len(events); i++ {
		if events[i].EventSeq <= events[i-1].EventSeq {
			t.Fatalf("event_seq not strictly monotonic: %+v", events)
		}
	}

	// 2. Non-streaming agent falls back automatically to emulated mode.
	var emuFrames []*pb.StreamResponse
	emuMode, err := router.SendStreamingMessage(ctx, idCtx, "unary-agent", req, StreamOptions{}, func(ev *pb.StreamResponse) error {
		emuFrames = append(emuFrames, ev)
		return nil
	})
	if err != nil || emuMode != StreamModeEmulated || len(emuFrames) != 2 {
		t.Fatalf("expected emulated fallback with 2 frames, got mode=%q frames=%d err=%v", emuMode, len(emuFrames), err)
	}
}

func TestSendStreamingMessage_IdleTimeoutOversizedAndCancel(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	router := newTestStreamingRouter(t, repo)

	upstreamCanceled := make(chan struct{}, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)

		switch r.URL.Query().Get("case") {
		case "idle":
			f1 := &pb.StreamResponse{Payload: &pb.StreamResponse_StatusUpdate{StatusUpdate: &pb.TaskStatusUpdateEvent{Status: &pb.TaskStatus{State: pb.TaskState_TASK_STATE_WORKING}}}}
			b1, _ := ProtoJSONMarshaler.Marshal(f1)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b1)
			if flusher != nil {
				flusher.Flush()
			}
			select {
			case <-time.After(2 * time.Second):
			case <-r.Context().Done():
				select {
				case upstreamCanceled <- struct{}{}:
				default:
				}
			}
		case "oversize":
			_, _ = fmt.Fprintf(w, "data: %s\n\n", strings.Repeat("x", 2048))
			if flusher != nil {
				flusher.Flush()
			}
		}
	}))
	defer upstream.Close()

	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:            "ag-idle",
		OrgID:         "org-1",
		Slug:          "idle-agent",
		EndpointURL:   upstream.URL + "/message:send",
		AgentCardJSON: fmt.Sprintf(`{"capabilities":{"streaming":true},"streamUrl":"%s/message:stream?case=idle"}`, upstream.URL),
		IsActive:      true,
	})
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:            "ag-over",
		OrgID:         "org-1",
		Slug:          "over-agent",
		EndpointURL:   upstream.URL + "/message:send",
		AgentCardJSON: fmt.Sprintf(`{"capabilities":{"streaming":true},"streamUrl":"%s/message:stream?case=oversize"}`, upstream.URL),
		IsActive:      true,
	})

	idCtx := &domain.IdentityContext{OrgID: "org-1", VirtualKeyID: "vk-1"}
	req := &pb.SendMessageRequest{Message: &pb.Message{Role: pb.Role_ROLE_USER, Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "go"}}}}}

	// 1. Idle timeout triggers error + terminal TASK_STATE_FAILED frame + cancels upstream.
	var idleFrames []*pb.StreamResponse
	_, err := router.SendStreamingMessage(ctx, idCtx, "idle-agent", req, StreamOptions{IdleTimeout: 80 * time.Millisecond}, func(ev *pb.StreamResponse) error {
		idleFrames = append(idleFrames, ev)
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "idle timeout") {
		t.Fatalf("expected idle timeout error, got %v", err)
	}
	if len(idleFrames) < 2 || idleFrames[len(idleFrames)-1].GetStatusUpdate().GetStatus().GetState() != pb.TaskState_TASK_STATE_FAILED {
		t.Fatalf("expected terminal TASK_STATE_FAILED status frame after mid-stream timeout, got %+v", idleFrames)
	}
	select {
	case <-upstreamCanceled:
	case <-time.After(1 * time.Second):
		t.Fatal("expected upstream request context to be canceled after idle timeout")
	}

	// 2. Oversized frame rejected cleanly.
	_, errOver := router.SendStreamingMessage(ctx, idCtx, "over-agent", req, StreamOptions{MaxFrameBytes: 256}, func(_ *pb.StreamResponse) error { return nil })
	if errOver == nil || !strings.Contains(errOver.Error(), "max frame limit") {
		t.Fatalf("expected max frame limit error, got %v", errOver)
	}
}

func TestSendStreamingMessage_OutboundGuardrailsAndGRPCBufconn(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	router := newTestStreamingRouter(t, repo)

	// Attach outbound guardrail pipeline reusing package-local a2aStubDriver (masks SECRET_TOKEN -> [MASKED_BY_V2]).
	_ = repo.CreateGuardrailDefinition(ctx, &domain.GuardrailDefinition{
		ID:         "gr-a2a-pii",
		OrgID:      "org-1",
		Name:       "Redact Secret",
		Provider:   "a2a-stub-driver",
		EventHooks: []domain.GuardrailHook{domain.GuardrailHookPostCall},
		Enabled:    true,
	})
	pipeline := guardrails.NewPipeline(guardrails.NewEngine(repo), repo)
	pipeline.RegisterDriver("a2a-stub-driver", func(_ context.Context, _ guardrails.DriverConfig) (guardrails.Driver, error) {
		return &a2aStubDriver{}, nil
	})
	router.SetGuardrailPipeline(pipeline)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		f := &pb.StreamResponse{
			Payload: &pb.StreamResponse_StatusUpdate{
				StatusUpdate: &pb.TaskStatusUpdateEvent{
					Status: &pb.TaskStatus{
						State: pb.TaskState_TASK_STATE_COMPLETED,
						Message: &pb.Message{
							Role:  pb.Role_ROLE_AGENT,
							Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "token is SECRET_TOKEN done"}}},
						},
					},
				},
			},
		}
		b, _ := ProtoJSONMarshaler.Marshal(f)
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer upstream.Close()

	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:            "ag-gr",
		OrgID:         "org-1",
		Slug:          "gr-agent",
		EndpointURL:   upstream.URL + "/message:send",
		AgentCardJSON: `{"capabilities":{"streaming":true}}`,
		IsActive:      true,
	})

	// Test over native gRPC bufconn!
	authSvc := auth.NewService(repo, nil, "sk-gw-master-a2a-grpc", time.Minute, time.Minute)
	rawVK := "sk-gw-a2a-grpc-stream-key-123456"
	_ = repo.CreateOrganization(ctx, &domain.Organization{ID: "org-1", Name: "Org 1", IsActive: true})
	_ = repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:               "vk-1",
		OrgID:            "org-1",
		KeyHash:          auth.HashKey(rawVK),
		KeyPrefix:        "sk-gw-a2a-",
		AllowedEndpoints: []string{"/a2a/*"},
		AllowedA2AAgents: []string{"*"},
		IsActive:         true,
	})

	lis := bufconn.Listen(1024 * 1024)
	gSrv := grpc.NewServer()
	NewGRPCServer(router, authSvc, auth.NewRBACEngine(repo)).Register(gSrv)
	go func() { _ = gSrv.Serve(lis) }()
	defer gSrv.Stop()

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()

	client := pb.NewA2AServiceClient(conn)
	mdCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(
		"authorization", "Bearer "+rawVK,
		"x-a2a-agent-slug", "gr-agent",
	))
	stream, err := client.SendStreamingMessage(mdCtx, &pb.SendMessageRequest{
		Message: &pb.Message{
			Role:  pb.Role_ROLE_USER,
			Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "check"}}},
		},
	})
	if err != nil {
		t.Fatalf("gRPC SendStreamingMessage: %v", err)
	}
	ev, err := stream.Recv()
	if err != nil {
		t.Fatalf("stream.Recv: %v", err)
	}
	gotText := ev.GetStatusUpdate().GetStatus().GetMessage().GetParts()[0].GetText()
	if strings.Contains(gotText, "SECRET_TOKEN") || !strings.Contains(gotText, "[MASKED_BY_V2]") {
		t.Fatalf("expected outbound guardrail to redact SECRET_TOKEN in stream, got %q", gotText)
	}
}
