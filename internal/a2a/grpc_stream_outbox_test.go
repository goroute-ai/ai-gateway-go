package a2a

import (
	"context"
	"strings"
	"testing"
	"time"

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

type fakeTaskStream struct {
	grpc.ServerStream
	ctx    context.Context
	events chan *pb.StreamResponse
}

func (f *fakeTaskStream) Context() context.Context { return f.ctx }

func (f *fakeTaskStream) Send(ev *pb.StreamResponse) error {
	select {
	case f.events <- ev:
		return nil
	case <-f.ctx.Done():
		return f.ctx.Err()
	}
}

type grpcStreamOutboxHarness struct {
	repo    *storage.MemoryRepository
	router  *RouterService
	server  *GRPCServer
	task    *domain.A2ATask
	authCtx context.Context
}

func newGRPCStreamOutboxHarness(t *testing.T) *grpcStreamOutboxHarness {
	t.Helper()
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	vault, err := auth.NewVault("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	rbac := auth.NewRBACEngine(repo)
	netPolicy, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatalf("netPolicy: %v", err)
	}
	authSvc := auth.NewService(repo, nil, "sk-gw-master-admin-secret-key", 10*time.Second, time.Minute)
	router := NewRouterService(repo, vault, rbac, netPolicy, nil, nil, nil)
	server := NewGRPCServer(router, authSvc, rbac)

	const (
		orgID = "org_grpc_stream"
		slug  = "grpc-stream-agent"
		rawVK = "sk-gw-grpc-stream-secret-key"
	)
	if err := repo.CreateOrganization(ctx, &domain.Organization{ID: orgID, Name: "gRPC Stream Org", IsActive: true}); err != nil {
		t.Fatalf("create org: %v", err)
	}
	agent := &domain.A2AAgent{
		ID:                 "agent_grpc_stream",
		OrgID:              orgID,
		Name:               "gRPC Stream Agent",
		Slug:               slug,
		EndpointURL:        "https://agent.invalid/a2a",
		TaskVisibilityMode: domain.TaskVisibilityKeyStrict,
		IsActive:           true,
	}
	if err := repo.CreateA2AAgent(ctx, agent); err != nil {
		t.Fatalf("create agent: %v", err)
	}
	vk := &domain.VirtualKey{
		ID:               "vk_grpc_stream",
		OrgID:            orgID,
		KeyHash:          auth.HashKey(rawVK),
		KeyPrefix:        "sk-gw-grp",
		AllowedEndpoints: []string{"*"},
		AllowedA2AAgents: []string{"*"},
		IsActive:         true,
		CreatedAt:        time.Now().UTC(),
	}
	if err := repo.CreateVirtualKey(ctx, vk); err != nil {
		t.Fatalf("create virtual key: %v", err)
	}
	task := &domain.A2ATask{
		ID:           "task_grpc_stream",
		AgentID:      agent.ID,
		OrgID:        orgID,
		VirtualKeyID: vk.ID,
		State:        domain.A2ATaskStateWorking,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := repo.CreateA2ATask(ctx, task); err != nil {
		t.Fatalf("create task: %v", err)
	}
	authCtx := metadata.NewIncomingContext(ctx, metadata.Pairs(
		"authorization", "Bearer "+rawVK,
		"x-a2a-agent-slug", slug,
	))
	return &grpcStreamOutboxHarness{repo: repo, router: router, server: server, task: task, authCtx: authCtx}
}

func TestGRPCEmitLiveEnvelopeDeduplicatesGapFillsAndTerminates(t *testing.T) {
	h := newGRPCStreamOutboxHarness(t)
	ctx := context.Background()
	var sent []*pb.StreamResponse
	send := func(ev *pb.StreamResponse) error {
		sent = append(sent, ev)
		return nil
	}
	var lastSentSeq int64

	versioned := []byte(`{"version":1,"event_id":"evt-3","event_seq":3,"event_type":"message","task_id":"task_grpc_stream","state":"working","payload":{"messageId":"m3","role":"ROLE_AGENT","parts":[{"text":"three"}]}}`)
	terminal, err := h.server.emitA2ALiveEnvelope(ctx, send, h.task.ID, versioned, &lastSentSeq)
	if err != nil || terminal {
		t.Fatalf("first envelope: terminal=%v err=%v", terminal, err)
	}
	if len(sent) != 1 || lastSentSeq != 3 {
		t.Fatalf("sent=%d lastSentSeq=%d", len(sent), lastSentSeq)
	}

	// Duplicate sequence numbers must not be re-emitted.
	if _, err := h.server.emitA2ALiveEnvelope(ctx, send, h.task.ID, versioned, &lastSentSeq); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 {
		t.Fatalf("duplicate envelope was re-emitted: %d", len(sent))
	}

	legacy := []byte(`{"event_seq":4,"event_type":"message","state":"completed","messageId":"m4","role":"ROLE_AGENT","parts":[{"text":"four"}]}`)
	before := legacyA2AStreamEnvelopeCount()
	terminal, err = h.server.emitA2ALiveEnvelope(ctx, send, h.task.ID, legacy, &lastSentSeq)
	if err != nil || !terminal {
		t.Fatalf("legacy terminal envelope: terminal=%v err=%v", terminal, err)
	}
	if len(sent) != 2 || lastSentSeq != 4 {
		t.Fatalf("sent=%d lastSentSeq=%d", len(sent), lastSentSeq)
	}
	if got := legacyA2AStreamEnvelopeCount(); got != before+1 {
		t.Fatalf("legacy counter = %d, want %d", got, before+1)
	}
}

func TestGRPCSubscribeToTaskNoRedisPollsAndTerminates(t *testing.T) {
	h := newGRPCStreamOutboxHarness(t)
	if _, err := h.repo.AppendA2ATaskEvent(context.Background(), h.task.ID, "status", `{"state":"submitted"}`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(h.authCtx, 5*time.Second)
	defer cancel()
	stream := &fakeTaskStream{ctx: ctx, events: make(chan *pb.StreamResponse, 16)}

	done := make(chan error, 1)
	go func() {
		done <- h.server.SubscribeToTask(&pb.SubscribeToTaskRequest{Id: h.task.ID}, stream)
	}()

	select {
	case <-stream.events:
	case <-time.After(2 * time.Second):
		t.Fatal("gRPC subscriber did not backfill the initial event")
	}

	if _, err := h.repo.AppendA2ATaskEvent(context.Background(), h.task.ID, "status", `{"state":"working"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.repo.AppendA2ATaskEvent(context.Background(), h.task.ID, "status", `{"state":"completed"}`); err != nil {
		t.Fatal(err)
	}
	if err := h.repo.UpdateA2ATaskState(context.Background(), h.task.ID, domain.A2ATaskStateCompleted, `{}`, 0); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("SubscribeToTask: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("gRPC subscriber did not terminate on terminal task state")
	}
	close(stream.events)
	var payloads []string
	for ev := range stream.events {
		if su := ev.GetStatusUpdate(); su != nil {
			payloads = append(payloads, su.GetTaskId())
		}
	}
	if len(payloads) < 2 {
		t.Fatalf("expected at least two non-backfill events, got %v", payloads)
	}
}

func TestGRPCCreateTaskPushNotificationConfigRejectsUserinfo(t *testing.T) {
	h := newGRPCStreamOutboxHarness(t)
	_, err := h.server.CreateTaskPushNotificationConfig(h.authCtx, &pb.TaskPushNotificationConfig{
		TaskId: h.task.ID,
		Url:    "https://alice:supersecret@webhook.example.com/hook",
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("userinfo push URL error = %v, want InvalidArgument", err)
	}
	if !strings.Contains(err.Error(), "userinfo") {
		t.Fatalf("error = %v, want userinfo rejection", err)
	}
}
