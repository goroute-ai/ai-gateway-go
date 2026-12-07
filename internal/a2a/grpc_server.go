package a2a

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a/pb"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

// GRPCServer implements the Linux Foundation lf.a2a.v1.A2AServiceServer gRPC interface.
type GRPCServer struct {
	pb.UnimplementedA2AServiceServer
	router   *RouterService
	authSvc  *auth.Service
	rbac     *auth.RBACEngine
	admitter ProtocolAdmitter
}

// NewGRPCServer creates a new A2A gRPC server instance.
func NewGRPCServer(router *RouterService, authSvc *auth.Service, rbac *auth.RBACEngine) *GRPCServer {
	return NewGRPCServerWithAdmitter(router, authSvc, rbac, nil)
}

// NewGRPCServerWithAdmitter creates an A2A gRPC server backed by a transport-neutral ProtocolAdmitter.
func NewGRPCServerWithAdmitter(router *RouterService, authSvc *auth.Service, rbac *auth.RBACEngine, admitter ProtocolAdmitter) *GRPCServer {
	return &GRPCServer{
		router:   router,
		authSvc:  authSvc,
		rbac:     rbac,
		admitter: admitter,
	}
}

// Register registers this gRPC service on the specified gRPC server.
func (s *GRPCServer) Register(srv grpc.ServiceRegistrar) {
	pb.RegisterA2AServiceServer(srv, s)
}

// authenticate extracts inbound gRPC metadata and runs the canonical Data Plane
// authentication, access-rule enrichment, read-only method, delegation narrowing,
// and client-app policies identically to HTTP DataPlaneMiddleware.
func (s *GRPCServer) authenticate(ctx context.Context, httpMethod string) (*domain.IdentityContext, string, http.Header, error) {
	if _, ok := metadata.FromIncomingContext(ctx); !ok {
		return nil, "", nil, status.Error(codes.Unauthenticated, "missing grpc metadata")
	}
	headers := MetadataToHTTPHeaders(ctx)
	agentSlug := strings.TrimSpace(headers.Get("X-A2a-Agent-Slug"))

	var (
		idCtx *domain.IdentityContext
		err   error
	)
	if s.admitter != nil {
		idCtx, err = s.admitter.AuthenticateA2A(ctx, headers, httpMethod)
	} else {
		if s.authSvc == nil {
			return nil, "", nil, status.Error(codes.Internal, "auth service not configured")
		}
		syntheticReq := &http.Request{
			Method: httpMethod,
			URL:    &url.URL{Path: "/a2a/v1/agents"},
			Header: headers.Clone(),
		}
		idCtx, err = auth.AuthenticateDataPlaneRequest(ctx, s.authSvc, s.rbac, syntheticReq, false)
	}
	if err != nil {
		return nil, "", nil, MapErrorToGRPC(err)
	}
	return idCtx, agentSlug, headers, nil
}

func (s *GRPCServer) admitOperation(ctx context.Context, idCtx *domain.IdentityContext, req AdmissionRequest) (*AdmissionLease, error) {
	req.CheckEndpointRBAC = true
	if s.admitter != nil {
		lease, err := s.admitter.AuthorizeAndAcquireA2A(ctx, idCtx, req)
		if err != nil {
			return nil, MapErrorToGRPC(err)
		}
		if lease == nil {
			return &AdmissionLease{Identity: idCtx, Release: func() {}, Settle: func(int64) {}}, nil
		}
		if lease.Release == nil {
			lease.Release = func() {}
		}
		if lease.Settle == nil {
			lease.Settle = func(int64) {}
		}
		return lease, nil
	}
	if err := s.authorizeFallbackRBAC(idCtx, req); err != nil {
		return nil, MapErrorToGRPC(err)
	}
	return &AdmissionLease{Identity: idCtx, Release: func() {}, Settle: func(int64) {}}, nil
}

func (s *GRPCServer) authorizeFallbackRBAC(idCtx *domain.IdentityContext, req AdmissionRequest) error {
	if s.rbac == nil {
		return nil
	}
	if req.LogicalPath != "" {
		if err := s.rbac.AuthorizeEndpoint(idCtx, req.LogicalPath); err != nil {
			return err
		}
	}
	if req.CheckAgentRBAC && req.AgentSlug != "" {
		if err := s.rbac.AuthorizeA2AAgent(idCtx, req.AgentSlug); err != nil {
			return err
		}
	}
	return nil
}

func estimateMessageChars(msg *pb.Message) int {
	if msg == nil {
		return 1
	}
	total := 0
	for _, p := range msg.Parts {
		if p == nil {
			continue
		}
		if txt := p.GetText(); txt != "" {
			total += len(txt)
		}
	}
	return max(1, total)
}

func (s *GRPCServer) resolveAgentSlug(ctx context.Context, idCtx *domain.IdentityContext, agentSlug, taskID string) (string, error) {
	if agentSlug != "" {
		return agentSlug, nil
	}
	if taskID != "" && s.router != nil && s.router.repo != nil {
		task, err := s.router.repo.GetA2ATask(ctx, taskID)
		if err == nil && task != nil && idCtx != nil && task.OrgID == idCtx.OrgID {
			agent, err := s.router.repo.GetA2AAgent(ctx, task.AgentID)
			if err == nil && agent != nil && agent.OrgID == idCtx.OrgID {
				return agent.Slug, nil
			}
		}
	}
	return "", status.Error(codes.InvalidArgument, "missing agent slug (specify via x-a2a-agent-slug metadata header or provide a valid task_id)")
}

// SendMessage implements lf.a2a.v1.A2AService.SendMessage.
func (s *GRPCServer) SendMessage(ctx context.Context, req *pb.SendMessageRequest) (*pb.SendMessageResponse, error) {
	idCtx, agentSlug, headers, err := s.authenticate(ctx, http.MethodPost)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}

	if agentSlug == "" && req.Message != nil {
		if req.Message.Metadata != nil {
			if val, ok := req.Message.Metadata.Fields["agent_slug"]; ok {
				agentSlug = val.GetStringValue()
			}
		}
		if agentSlug == "" && req.Message.TaskId != "" {
			agentSlug, _ = s.resolveAgentSlug(ctx, idCtx, "", req.Message.TaskId)
		}
	}
	if agentSlug == "" {
		return nil, status.Error(codes.InvalidArgument, "missing agent slug (specify via x-a2a-agent-slug metadata or message.metadata.agent_slug)")
	}

	lease, err := s.admitOperation(ctx, idCtx, AdmissionRequest{
		Operation:      "SendMessage",
		HTTPMethod:     http.MethodPost,
		LogicalPath:    "/a2a/v1/agents/" + agentSlug + "/message:send",
		AgentSlug:      agentSlug,
		ResourceID:     agentSlug,
		EstimatedChars: estimateMessageChars(req.Message),
		CheckAgentRBAC: true,
		AcquireQuota:   true,
		Headers:        headers,
		RequestID:      strings.TrimSpace(headers.Get("X-Request-Id")),
	})
	if err != nil {
		return nil, err
	}
	defer lease.Release()

	resp, err := s.router.SendMessage(ctx, lease.Identity, agentSlug, req)
	if err != nil {
		lease.Settle(0)
		return nil, MapErrorToGRPC(err)
	}
	lease.Settle(InvocationCostMicros(resp))

	return resp, nil
}

// GetTask implements lf.a2a.v1.A2AService.GetTask.
func (s *GRPCServer) GetTask(ctx context.Context, req *pb.GetTaskRequest) (*pb.Task, error) {
	idCtx, agentSlug, headers, err := s.authenticate(ctx, http.MethodGet)
	if err != nil {
		return nil, err
	}

	if req.Id == "" {
		return nil, status.Error(codes.InvalidArgument, "task id is required")
	}

	agentSlug, err = s.resolveAgentSlug(ctx, idCtx, agentSlug, req.Id)
	if err != nil {
		return nil, err
	}

	lease, err := s.admitOperation(ctx, idCtx, AdmissionRequest{
		Operation:      "GetTask",
		HTTPMethod:     http.MethodGet,
		LogicalPath:    "/a2a/v1/agents/" + agentSlug + "/tasks/" + req.Id,
		AgentSlug:      agentSlug,
		ResourceID:     req.Id,
		CheckAgentRBAC: true,
		Headers:        headers,
	})
	if err != nil {
		return nil, err
	}
	defer lease.Release()

	task, err := s.router.GetTask(ctx, lease.Identity, agentSlug, req.Id)
	if err != nil {
		return nil, MapErrorToGRPC(err)
	}

	return task, nil
}

// ListTasks implements lf.a2a.v1.A2AService.ListTasks.
func (s *GRPCServer) ListTasks(ctx context.Context, req *pb.ListTasksRequest) (*pb.ListTasksResponse, error) {
	idCtx, agentSlug, headers, err := s.authenticate(ctx, http.MethodGet)
	if err != nil {
		return nil, err
	}

	if agentSlug == "" {
		return nil, status.Error(codes.InvalidArgument, "missing agent slug (specify via x-a2a-agent-slug metadata header)")
	}

	lease, err := s.admitOperation(ctx, idCtx, AdmissionRequest{
		Operation:      "ListTasks",
		HTTPMethod:     http.MethodGet,
		LogicalPath:    "/a2a/v1/agents/" + agentSlug + "/tasks",
		AgentSlug:      agentSlug,
		ResourceID:     agentSlug,
		CheckAgentRBAC: true,
		Headers:        headers,
	})
	if err != nil {
		return nil, err
	}
	defer lease.Release()

	resp, err := s.router.ListTasks(ctx, lease.Identity, agentSlug, req)
	if err != nil {
		return nil, MapErrorToGRPC(err)
	}

	return resp, nil
}

// CancelTask implements lf.a2a.v1.A2AService.CancelTask.
func (s *GRPCServer) CancelTask(ctx context.Context, req *pb.CancelTaskRequest) (*pb.Task, error) {
	idCtx, agentSlug, headers, err := s.authenticate(ctx, http.MethodPost)
	if err != nil {
		return nil, err
	}

	if req.Id == "" {
		return nil, status.Error(codes.InvalidArgument, "task id is required")
	}

	agentSlug, err = s.resolveAgentSlug(ctx, idCtx, agentSlug, req.Id)
	if err != nil {
		return nil, err
	}

	lease, err := s.admitOperation(ctx, idCtx, AdmissionRequest{
		Operation:      "CancelTask",
		HTTPMethod:     http.MethodPost,
		LogicalPath:    "/a2a/v1/agents/" + agentSlug + "/tasks/" + req.Id + ":cancel",
		AgentSlug:      agentSlug,
		ResourceID:     req.Id,
		CheckAgentRBAC: true,
		Headers:        headers,
	})
	if err != nil {
		return nil, err
	}
	defer lease.Release()

	task, err := s.router.CancelTask(ctx, lease.Identity, agentSlug, req.Id)
	if err != nil {
		return nil, MapErrorToGRPC(err)
	}

	return task, nil
}

// SendStreamingMessage implements lf.a2a.v1.A2AService.SendStreamingMessage server streaming.
// It delegates to RouterService.SendStreamingMessage, streaming upstream agent frames
// incrementally when capabilities.streaming is advertised and falling back to unary
// emulation otherwise.
func (s *GRPCServer) SendStreamingMessage(req *pb.SendMessageRequest, stream grpc.ServerStreamingServer[pb.StreamResponse]) error {
	ctx := stream.Context()
	idCtx, agentSlug, headers, err := s.authenticate(ctx, http.MethodPost)
	if err != nil {
		return err
	}
	if req == nil || req.Message == nil {
		return status.Error(codes.InvalidArgument, "message is required")
	}
	if agentSlug == "" && req.Message.Metadata != nil {
		if v, ok := req.Message.Metadata.Fields["agent_slug"]; ok {
			agentSlug = v.GetStringValue()
		}
	}
	if agentSlug == "" && req.Message.TaskId != "" {
		agentSlug, _ = s.resolveAgentSlug(ctx, idCtx, "", req.Message.TaskId)
	}
	if agentSlug == "" {
		return status.Error(codes.InvalidArgument, "missing agent slug (specify via x-a2a-agent-slug metadata, message.metadata.agent_slug, or valid task_id)")
	}
	lease, err := s.admitOperation(ctx, idCtx, AdmissionRequest{
		Operation:      "SendStreamingMessage",
		HTTPMethod:     http.MethodPost,
		LogicalPath:    "/a2a/v1/agents/" + agentSlug + "/message:stream",
		AgentSlug:      agentSlug,
		ResourceID:     agentSlug,
		EstimatedChars: estimateMessageChars(req.Message),
		CheckAgentRBAC: true,
		AcquireQuota:   true,
		Headers:        headers,
		RequestID:      strings.TrimSpace(headers.Get("X-Request-Id")),
	})
	if err != nil {
		return err
	}
	defer lease.Release()

	var streamCost int64
	_, err = s.router.SendStreamingMessage(ctx, lease.Identity, agentSlug, req, StreamOptions{}, func(ev *pb.StreamResponse) error {
		streamCost = domain.AddSafeMicroDollars(streamCost, StreamFrameCostMicros(ev))
		return stream.Send(ev)
	})
	lease.Settle(streamCost)
	if err != nil {
		return MapErrorToGRPC(err)
	}
	return nil
}

// SubscribeToTask implements lf.a2a.v1.A2AService.SubscribeToTask server streaming.
func (s *GRPCServer) SubscribeToTask(req *pb.SubscribeToTaskRequest, stream grpc.ServerStreamingServer[pb.StreamResponse]) error {
	ctx := stream.Context()
	idCtx, agentSlug, headers, err := s.authenticate(ctx, http.MethodGet)
	if err != nil {
		return err
	}

	if req.Id == "" {
		return status.Error(codes.InvalidArgument, "task id is required")
	}

	agentSlug, err = s.resolveAgentSlug(ctx, idCtx, agentSlug, req.Id)
	if err != nil {
		return err
	}

	lease, err := s.admitOperation(ctx, idCtx, AdmissionRequest{
		Operation:      "SubscribeToTask",
		HTTPMethod:     http.MethodGet,
		LogicalPath:    "/a2a/v1/agents/" + agentSlug + "/tasks/" + req.Id + ":subscribe",
		AgentSlug:      agentSlug,
		ResourceID:     req.Id,
		CheckAgentRBAC: true,
		Headers:        headers,
	})
	if err != nil {
		return err
	}
	defer lease.Release()

	// Verify task existence & access
	task, err := s.router.GetTask(ctx, lease.Identity, agentSlug, req.Id)
	if err != nil {
		return MapErrorToGRPC(err)
	}

	// If already in terminal state, return error
	if task.Status != nil && (task.Status.State == pb.TaskState_TASK_STATE_COMPLETED ||
		task.Status.State == pb.TaskState_TASK_STATE_FAILED ||
		task.Status.State == pb.TaskState_TASK_STATE_CANCELED ||
		task.Status.State == pb.TaskState_TASK_STATE_REJECTED) {
		return status.Error(codes.FailedPrecondition, "cannot subscribe to task in terminal state")
	}

	// Backfill historical events and remember the last emitted sequence so live
	// envelopes are deduplicated and gapped ranges can be backfilled in order.
	var lastSentSeq int64
	events, err := s.router.repo.ListA2ATaskEvents(ctx, req.Id, 0, 1000)
	if err != nil {
		return MapErrorToGRPC(err)
	}
	for _, ev := range events {
		streamResp := streamResponseFromTaskEvent(ev)
		if streamResp == nil {
			continue
		}
		if err := stream.Send(streamResp); err != nil {
			return err
		}
		if ev.EventSeq > lastSentSeq {
			lastSentSeq = ev.EventSeq
		}
	}

	emitLiveEnvelope := func(payload []byte) (terminal bool, emitErr error) {
		return s.emitA2ALiveEnvelope(ctx, stream.Send, req.Id, payload, &lastSentSeq)
	}

	// Subscribe to the live Redis channel when configured.
	if s.router.redisFabric != nil {
		channel := fmt.Sprintf("gw:a2a:events:%s", req.Id)
		liveEventCh := make(chan string, 32)
		subCtx, cancelSub := context.WithCancel(ctx)
		defer cancelSub()

		go func() {
			_, _ = s.router.redisFabric.Execute(func(rdb redis.UniversalClient) (any, error) {
				pubsub := rdb.Subscribe(subCtx, channel)
				defer func() { _ = pubsub.Close() }()
				for {
					msg, err := pubsub.ReceiveMessage(subCtx)
					if err != nil {
						return nil, err
					}
					if msg != nil {
						select {
						case liveEventCh <- msg.Payload:
						case <-subCtx.Done():
							return nil, nil
						}
					}
				}
			})
		}()

		terminalCheck := time.NewTicker(15 * time.Second)
		defer terminalCheck.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-terminalCheck.C:
				if latestTask, taskErr := s.router.repo.GetA2ATask(ctx, req.Id); taskErr == nil && latestTask != nil && isTerminalTaskStateString(latestTask.State) {
					return nil
				}
			case payload := <-liveEventCh:
				terminal, emitErr := emitLiveEnvelope([]byte(payload))
				if emitErr != nil {
					return emitErr
				}
				if terminal {
					return nil
				}
			}
		}
	}

	// No Redis: tail the durable event log so streams still deliver ordered events
	// and terminate promptly once the task reaches a terminal state.
	ticker := time.NewTicker(a2aStreamNoRedisPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			events, listErr := s.router.repo.ListA2ATaskEvents(ctx, req.Id, lastSentSeq, 1000)
			if listErr != nil {
				continue
			}
			for _, ev := range events {
				if ev.EventSeq <= lastSentSeq {
					continue
				}
				streamResp := streamResponseFromTaskEvent(ev)
				if streamResp == nil {
					continue
				}
				if err := stream.Send(streamResp); err != nil {
					return err
				}
				lastSentSeq = ev.EventSeq
			}
			if latestTask, taskErr := s.router.repo.GetA2ATask(ctx, req.Id); taskErr == nil && latestTask != nil && isTerminalTaskStateString(latestTask.State) {
				return nil
			}
		}
	}
}

// emitA2ALiveEnvelope decodes one live payload with the shared envelope contract,
// deduplicates by EventSeq, backfills gaps, sends the event, and reports whether a
// terminal task state was observed.
func (s *GRPCServer) emitA2ALiveEnvelope(
	ctx context.Context,
	send func(*pb.StreamResponse) error,
	taskID string,
	payload []byte,
	lastSentSeq *int64,
) (bool, error) {
	envelope, legacy, decodeErr := DecodeA2AStreamEnvelope(payload)
	if decodeErr != nil {
		//nolint:nilerr // skip malformed pubsub envelope without terminating the live gRPC stream
		return false, nil
	}
	if legacy {
		recordLegacyStreamEnvelope(ctx)
	}
	if envelope.TaskID != "" && envelope.TaskID != taskID {
		return false, nil
	}
	if envelope.EventSeq <= *lastSentSeq {
		return false, nil
	}
	if envelope.EventSeq > *lastSentSeq+1 {
		gapEvents, gapErr := s.router.repo.ListA2ATaskEvents(ctx, taskID, *lastSentSeq, int(envelope.EventSeq-*lastSentSeq))
		if gapErr != nil {
			return false, gapErr
		}
		for _, gev := range gapEvents {
			gapResp := streamResponseFromTaskEvent(gev)
			if gapResp == nil {
				continue
			}
			if err := send(gapResp); err != nil {
				return false, err
			}
			if gev.EventSeq > *lastSentSeq {
				*lastSentSeq = gev.EventSeq
			}
		}
	}
	if envelope.EventSeq <= *lastSentSeq {
		return false, nil
	}
	streamResp := streamResponseFromA2APayload(envelope.EventType, string(envelope.Payload), taskID)
	if streamResp == nil {
		return false, nil
	}
	if err := send(streamResp); err != nil {
		return false, err
	}
	*lastSentSeq = envelope.EventSeq
	return isTerminalTaskStateString(envelope.State), nil
}

// streamResponseFromTaskEvent maps a persisted task event to its gRPC stream response.
func streamResponseFromTaskEvent(ev *domain.A2ATaskEvent) *pb.StreamResponse {
	if ev == nil {
		return nil
	}
	return streamResponseFromA2APayload(ev.EventType, ev.PayloadJSON, ev.TaskID)
}

// streamResponseFromA2APayload maps one raw A2A event payload to a gRPC stream response.
func streamResponseFromA2APayload(eventType, payloadJSON, taskID string) *pb.StreamResponse {
	switch eventType {
	case "status":
		var statusEv pb.TaskStatusUpdateEvent
		if err := json.Unmarshal([]byte(payloadJSON), &statusEv); err == nil {
			return &pb.StreamResponse{
				Payload: &pb.StreamResponse_StatusUpdate{StatusUpdate: &statusEv},
			}
		}
		return &pb.StreamResponse{
			Payload: &pb.StreamResponse_StatusUpdate{
				StatusUpdate: &pb.TaskStatusUpdateEvent{TaskId: taskID},
			},
		}
	case "artifact":
		var artEv pb.TaskArtifactUpdateEvent
		if err := json.Unmarshal([]byte(payloadJSON), &artEv); err != nil {
			return nil
		}
		return &pb.StreamResponse{
			Payload: &pb.StreamResponse_ArtifactUpdate{ArtifactUpdate: &artEv},
		}
	default:
		var msg pb.Message
		if err := json.Unmarshal([]byte(payloadJSON), &msg); err == nil {
			return &pb.StreamResponse{
				Payload: &pb.StreamResponse_Message{Message: &msg},
			}
		}
		return &pb.StreamResponse{
			Payload: &pb.StreamResponse_Message{
				Message: &pb.Message{
					TaskId: taskID,
					Role:   pb.Role_ROLE_AGENT,
					Parts:  []*pb.Part{{Content: &pb.Part_Text{Text: payloadJSON}}},
				},
			},
		}
	}
}

// CreateTaskPushNotificationConfig implements lf.a2a.v1.A2AService.CreateTaskPushNotificationConfig.
func (s *GRPCServer) CreateTaskPushNotificationConfig(ctx context.Context, req *pb.TaskPushNotificationConfig) (*pb.TaskPushNotificationConfig, error) {
	idCtx, agentSlug, headers, err := s.authenticate(ctx, http.MethodPost)
	if err != nil {
		return nil, err
	}

	if req.TaskId == "" || req.Url == "" {
		return nil, status.Error(codes.InvalidArgument, "task_id and url are required")
	}

	agentSlug, err = s.resolveAgentSlug(ctx, idCtx, agentSlug, req.TaskId)
	if err != nil {
		return nil, err
	}

	lease, err := s.admitOperation(ctx, idCtx, AdmissionRequest{
		Operation:      "CreateTaskPushNotificationConfig",
		HTTPMethod:     http.MethodPost,
		LogicalPath:    "/a2a/v1/agents/" + agentSlug + "/tasks/" + req.TaskId + "/pushNotificationConfigs",
		AgentSlug:      agentSlug,
		ResourceID:     req.TaskId,
		CheckAgentRBAC: true,
		Headers:        headers,
	})
	if err != nil {
		return nil, err
	}
	defer lease.Release()

	parsedPushURL, parseErr := url.Parse(strings.TrimSpace(req.Url))
	if parseErr != nil || parsedPushURL.Host == "" {
		return nil, status.Error(codes.InvalidArgument, "url must be a valid https URL with host")
	}
	if parsedPushURL.User != nil {
		return nil, status.Error(codes.InvalidArgument, "push notification URL must not contain embedded userinfo credentials")
	}
	pushPolicy, polErr := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: false,
		AllowLoopbackHTTP:    false,
		AllowInsecureHTTP:    false,
		AllowedSchemes:       []string{"https"},
	})
	if polErr != nil {
		return nil, status.Error(codes.Internal, "failed to initialize push webhook security policy")
	}
	if err := pushPolicy.ValidateURL(parsedPushURL); err != nil {
		return nil, status.Error(codes.InvalidArgument, "push notification url rejected by security policy: "+err.Error())
	}

	// Check task access
	if _, err := s.router.GetTask(ctx, lease.Identity, agentSlug, req.TaskId); err != nil {
		return nil, MapErrorToGRPC(err)
	}

	encryptedAuthToken, authErr := EncryptPushAuthWithAAD(s.router.vault, req.TaskId, req.Token, req.Authentication)
	if authErr != nil {
		return nil, status.Error(codes.InvalidArgument, authErr.Error())
	}

	cfg := &domain.A2APushNotificationConfig{
		ID:        req.Id,
		TaskID:    req.TaskId,
		TargetURL: parsedPushURL.String(),
		AuthToken: encryptedAuthToken,
	}
	if cfg.ID == "" {
		cfg.ID = "push_" + req.TaskId
	}
	if err := s.router.repo.SetA2APushNotificationConfig(ctx, cfg); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}

	return &pb.TaskPushNotificationConfig{
		Tenant: req.Tenant,
		Id:     cfg.ID,
		TaskId: cfg.TaskID,
		Url:    cfg.TargetURL,
	}, nil
}

// GetTaskPushNotificationConfig implements lf.a2a.v1.A2AService.GetTaskPushNotificationConfig.
func (s *GRPCServer) GetTaskPushNotificationConfig(ctx context.Context, req *pb.GetTaskPushNotificationConfigRequest) (*pb.TaskPushNotificationConfig, error) {
	idCtx, agentSlug, headers, err := s.authenticate(ctx, http.MethodGet)
	if err != nil {
		return nil, err
	}

	if req.TaskId == "" {
		return nil, status.Error(codes.InvalidArgument, "task_id is required")
	}

	agentSlug, err = s.resolveAgentSlug(ctx, idCtx, agentSlug, req.TaskId)
	if err != nil {
		return nil, err
	}

	lease, err := s.admitOperation(ctx, idCtx, AdmissionRequest{
		Operation:      "GetTaskPushNotificationConfig",
		HTTPMethod:     http.MethodGet,
		LogicalPath:    "/a2a/v1/agents/" + agentSlug + "/tasks/" + req.TaskId + "/pushNotificationConfigs",
		AgentSlug:      agentSlug,
		ResourceID:     req.TaskId,
		CheckAgentRBAC: true,
		Headers:        headers,
	})
	if err != nil {
		return nil, err
	}
	defer lease.Release()

	// Check task access
	if _, err := s.router.GetTask(ctx, lease.Identity, agentSlug, req.TaskId); err != nil {
		return nil, MapErrorToGRPC(err)
	}

	cfg, err := s.router.repo.GetA2APushNotificationConfig(ctx, req.TaskId)
	if err != nil {
		return nil, status.Error(codes.NotFound, "push config not found")
	}

	return &pb.TaskPushNotificationConfig{
		Id:     cfg.ID,
		TaskId: cfg.TaskID,
		Url:    cfg.TargetURL,
	}, nil
}

type a2aPushConfigDeleter interface {
	DeleteA2APushNotificationConfig(ctx context.Context, taskID string) error
}

// DeleteTaskPushNotificationConfig implements lf.a2a.v1.A2AService.DeleteTaskPushNotificationConfig.
func (s *GRPCServer) DeleteTaskPushNotificationConfig(ctx context.Context, req *pb.DeleteTaskPushNotificationConfigRequest) (*emptypb.Empty, error) {
	idCtx, agentSlug, headers, err := s.authenticate(ctx, http.MethodDelete)
	if err != nil {
		return nil, err
	}

	if req.TaskId == "" {
		return nil, status.Error(codes.InvalidArgument, "task_id is required")
	}

	agentSlug, err = s.resolveAgentSlug(ctx, idCtx, agentSlug, req.TaskId)
	if err != nil {
		return nil, err
	}

	lease, err := s.admitOperation(ctx, idCtx, AdmissionRequest{
		Operation:      "DeleteTaskPushNotificationConfig",
		HTTPMethod:     http.MethodDelete,
		LogicalPath:    "/a2a/v1/agents/" + agentSlug + "/tasks/" + req.TaskId + "/pushNotificationConfigs",
		AgentSlug:      agentSlug,
		ResourceID:     req.TaskId,
		CheckAgentRBAC: true,
		Headers:        headers,
	})
	if err != nil {
		return nil, err
	}
	defer lease.Release()

	// Enforce task visibility and authorization via GetTask
	if _, err := s.router.GetTask(ctx, lease.Identity, agentSlug, req.TaskId); err != nil {
		return nil, MapErrorToGRPC(err)
	}

	deleter, ok := s.router.repo.(a2aPushConfigDeleter)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "push notification config deletion not supported by repository")
	}
	if err := deleter.DeleteA2APushNotificationConfig(ctx, req.TaskId); err != nil {
		return nil, status.Error(codes.NotFound, "push config not found")
	}

	return &emptypb.Empty{}, nil
}
