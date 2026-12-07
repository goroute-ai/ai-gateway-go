package a2a

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a/pb"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
	"github.com/goroute-ai/ai-gateway-go/internal/redaction"
	"google.golang.org/protobuf/encoding/protojson"
)

// Stream delivery modes reported via X-A2A-Stream-Mode.
const (
	StreamModeUpstream = "upstream"
	StreamModeEmulated = "emulated"
)

// Default and hard-cap A2A streaming bounds.
const (
	defaultA2AStreamIdleTimeout   = 120 * time.Second
	defaultA2AStreamMaxDuration   = 15 * time.Minute
	maxA2AStreamFrameBytes        = 1 * 1024 * 1024  // 1 MiB per SSE frame
	maxA2AStreamTotalBytes        = 10 * 1024 * 1024 // 10 MiB total payload
	maxA2AStreamFrames            = 10_000
	streamGuardrailsIncremental   = "incremental"
	streamGuardrailsBuffered      = "buffered"
	failedTaskStatePersistTimeout = 5 * time.Second
)

func (s *RouterService) persistFailedTaskState(parentCtx context.Context, task *domain.A2ATask, costDeltaMicros int64, cause string) {
	if s == nil || task == nil {
		return
	}
	task.State = domain.A2ATaskStateFailed
	task.UpdatedAt = time.Now().UTC()
	if s.repo == nil {
		return
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), failedTaskStatePersistTimeout)
	defer cancel()
	if err := s.repo.UpdateA2ATaskState(persistCtx, task.ID, task.State, task.OutputMessageJSON, costDeltaMicros); err != nil {
		s.taskStatePersistErrors.Add(1)
		logger.ErrorContext(persistCtx, "failed to persist A2A task failed state",
			slog.String("component", "a2a"),
			slog.String("task_id", task.ID),
			slog.String("cause", cause),
			slog.String("error", redaction.Error(err)),
		)
	}
}

// StreamOptions configures upstream A2A SSE streaming behavior.
type StreamOptions struct {
	IdleTimeout        time.Duration
	MaxDuration        time.Duration
	OutboundGuardrails string // "incremental" (default) or "buffered"
	MaxFrameBytes      int
	MaxTotalBytes      int
	MaxFrames          int
	OnMode             func(mode string)
}

// SetStreamDefaults configures default streaming timeouts and guardrail modes
// applied by SendStreamingMessage when per-call options leave fields unset.
func (s *RouterService) SetStreamDefaults(opts StreamOptions) {
	if s == nil {
		return
	}
	s.streamDefaults = opts
}

func (s *RouterService) resolveStreamOptions(opts StreamOptions) StreamOptions {
	merged := s.streamDefaults
	if opts.IdleTimeout > 0 {
		merged.IdleTimeout = opts.IdleTimeout
	}
	if opts.MaxDuration > 0 {
		merged.MaxDuration = opts.MaxDuration
	}
	if strings.TrimSpace(opts.OutboundGuardrails) != "" {
		merged.OutboundGuardrails = opts.OutboundGuardrails
	}
	if opts.MaxFrameBytes > 0 {
		merged.MaxFrameBytes = opts.MaxFrameBytes
	}
	if opts.MaxTotalBytes > 0 {
		merged.MaxTotalBytes = opts.MaxTotalBytes
	}
	if opts.MaxFrames > 0 {
		merged.MaxFrames = opts.MaxFrames
	}
	if opts.OnMode != nil {
		merged.OnMode = opts.OnMode
	}

	if merged.IdleTimeout <= 0 {
		merged.IdleTimeout = defaultA2AStreamIdleTimeout
	}
	if merged.MaxDuration <= 0 {
		merged.MaxDuration = defaultA2AStreamMaxDuration
	}
	merged.OutboundGuardrails = strings.ToLower(strings.TrimSpace(merged.OutboundGuardrails))
	if merged.OutboundGuardrails != streamGuardrailsBuffered {
		merged.OutboundGuardrails = streamGuardrailsIncremental
	}
	if merged.MaxFrameBytes <= 0 {
		merged.MaxFrameBytes = maxA2AStreamFrameBytes
	}
	if merged.MaxTotalBytes <= 0 {
		merged.MaxTotalBytes = maxA2AStreamTotalBytes
	}
	if merged.MaxFrames <= 0 {
		merged.MaxFrames = maxA2AStreamFrames
	}
	return merged
}

// agentSupportsStreaming inspects the persisted AgentCardJSON for capabilities.streaming == true.
func agentSupportsStreaming(agent *domain.A2AAgent) bool {
	if agent == nil || strings.TrimSpace(agent.AgentCardJSON) == "" {
		return false
	}
	var card struct {
		Capabilities struct {
			Streaming bool `json:"streaming"`
		} `json:"capabilities"`
	}
	if err := json.Unmarshal([]byte(agent.AgentCardJSON), &card); err != nil {
		return false
	}
	return card.Capabilities.Streaming
}

func resolveUpstreamStreamURL(agent *domain.A2AAgent) (string, error) {
	if agent == nil {
		return "", errors.New("a2a: nil agent")
	}
	cardURLs, err := ExtractAgentCardStreamURLs(agent.AgentCardJSON)
	if err != nil {
		return "", fmt.Errorf("a2a: invalid agent card stream URL: %w", err)
	}
	if len(cardURLs) > 0 {
		candidate := cardURLs[0]
		for _, other := range cardURLs[1:] {
			if other != candidate {
				return "", errors.New("a2a: conflicting streamUrl and stream_url values in agent card")
			}
		}
		if err := validateUpstreamTargetURL(agent.EndpointURL, candidate); err != nil {
			return "", err
		}
		return candidate, nil
	}
	ep := strings.TrimSpace(agent.EndpointURL)
	var derived string
	if before, ok := strings.CutSuffix(ep, "/message:send"); ok {
		derived = before + "/message:stream"
	} else if strings.Contains(ep, "/message:stream") {
		derived = ep
	} else {
		derived = strings.TrimRight(ep, "/") + "/message:stream"
	}
	if err := validateUpstreamTargetURL(agent.EndpointURL, derived); err != nil {
		return "", err
	}
	return derived, nil
}

// BuildStreamResponsesFromUnary converts a unary SendMessageResponse into ordered
// A2A v1.0 StreamResponse frames for emulated fallback mode.
func BuildStreamResponsesFromUnary(sendResp *pb.SendMessageResponse) []*pb.StreamResponse {
	if sendResp == nil {
		return nil
	}
	var events []*pb.StreamResponse
	if task := sendResp.GetTask(); task != nil {
		events = append(events, &pb.StreamResponse{
			Payload: &pb.StreamResponse_Task{Task: task},
		})
		if task.Status != nil {
			events = append(events, &pb.StreamResponse{
				Payload: &pb.StreamResponse_StatusUpdate{
					StatusUpdate: &pb.TaskStatusUpdateEvent{
						TaskId:    task.Id,
						ContextId: task.ContextId,
						Status:    task.Status,
					},
				},
			})
		}
	}
	if msg := sendResp.GetMessage(); msg != nil {
		events = append(events, &pb.StreamResponse{
			Payload: &pb.StreamResponse_Message{Message: msg},
		})
	}
	return events
}

// SendStreamingMessage routes a streaming A2A message. When the agent's AgentCard
// advertises capabilities.streaming=true, it streams frames incrementally from the
// upstream SSE endpoint through SSRF policy, guardrails, and monotonic task-event
// persistence; otherwise it falls back automatically to unary SendMessage emulation.
func (s *RouterService) SendStreamingMessage(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	agentSlug string,
	req *pb.SendMessageRequest,
	opts StreamOptions,
	emit func(*pb.StreamResponse) error,
) (string, error) {
	resolved := s.resolveStreamOptions(opts)
	st, err := s.dispatchPrepare(ctx, idCtx, agentSlug, req, "message/stream")
	if err != nil {
		return "", err
	}

	// Emulated fallback when upstream agent does not advertise streaming capability.
	if !agentSupportsStreaming(st.agent) {
		upstreamResp, err := s.invokeUpstreamAgent(ctx, st.agent, req)
		if err != nil {
			st.task.State = domain.A2ATaskStateFailed
			st.task.UpdatedAt = time.Now().UTC()
			_ = s.repo.UpdateA2ATaskState(ctx, st.task.ID, st.task.State, st.task.OutputMessageJSON, st.costDeltaMicros)
			return StreamModeEmulated, err
		}
		finalResp, err := s.dispatchFinalizeUnary(ctx, idCtx, agentSlug, st, req, upstreamResp)
		if err != nil {
			return StreamModeEmulated, err
		}
		if resolved.OnMode != nil {
			resolved.OnMode(StreamModeEmulated)
		}
		for _, frame := range BuildStreamResponsesFromUnary(finalResp) {
			if emit != nil {
				if err := emit(frame); err != nil {
					return StreamModeEmulated, err
				}
			}
		}
		return StreamModeEmulated, nil
	}

	// True incremental upstream streaming path.
	streamURL, streamURLErr := resolveUpstreamStreamURL(st.agent)
	if streamURLErr != nil {
		st.task.State = domain.A2ATaskStateFailed
		st.task.UpdatedAt = time.Now().UTC()
		_ = s.repo.UpdateA2ATaskState(ctx, st.task.ID, st.task.State, st.task.OutputMessageJSON, st.costDeltaMicros)
		return "", streamURLErr
	}
	streamCtx, cancelMax := context.WithTimeout(ctx, resolved.MaxDuration)
	defer cancelMax()

	var bufferedFrames []*pb.StreamResponse
	emittedAny := false
	modeNotified := false
	notifyMode := func() {
		if !modeNotified {
			modeNotified = true
			if resolved.OnMode != nil {
				resolved.OnMode(StreamModeUpstream)
			}
		}
	}

	emitFailedAndPersist := func(reason, cause string) {
		s.persistFailedTaskState(ctx, st.task, st.costDeltaMicros, cause)
		if emittedAny && emit != nil {
			ctxID := ""
			if req.Message != nil {
				ctxID = req.Message.ContextId
			}
			_ = emit(&pb.StreamResponse{
				Payload: &pb.StreamResponse_StatusUpdate{
					StatusUpdate: &pb.TaskStatusUpdateEvent{
						TaskId:    st.task.ID,
						ContextId: ctxID,
						Status: &pb.TaskStatus{
							State: pb.TaskState_TASK_STATE_FAILED,
							Message: &pb.Message{
								Role: pb.Role_ROLE_AGENT,
								Parts: []*pb.Part{
									{Content: &pb.Part_Text{Text: reason}},
								},
							},
						},
					},
				},
			})
		}
	}

	var streamGuard *a2aStreamGuardrailSession
	if s.pipeline != nil || s.guardrails != nil {
		var sgErr error
		streamGuard, sgErr = s.newA2AStreamGuardrailSession(streamCtx, st.prc, st.orgID)
		if sgErr != nil {
			emitFailedAndPersist(sgErr.Error(), "guardrail_session_init")
			return StreamModeUpstream, sgErr
		}
	}

	var lastKnownState pb.TaskState
	streamErr := s.invokeUpstreamAgentStream(streamCtx, st.agent, streamURL, req, resolved, func(frame *pb.StreamResponse) error {
		if frame == nil {
			return nil
		}
		fallbackCtxID := ""
		if req.Message != nil {
			fallbackCtxID = req.Message.ContextId
		}
		rewriteStreamFrameTaskID(frame, st.task.ID, fallbackCtxID)
		frameCost := extractStreamFrameCostMicros(frame)
		st.task.TotalCostMicros = domain.AddSafeMicroDollars(st.task.TotalCostMicros, frameCost)
		st.costDeltaMicros = domain.AddSafeMicroDollars(st.costDeltaMicros, frameCost)

		if resolved.OutboundGuardrails == streamGuardrailsBuffered {
			bufferedFrames = append(bufferedFrames, frame)
			return nil
		}

		// Incremental cross-frame and cross-part outbound guardrails before persistence and delivery.
		if streamGuard != nil {
			shouldEmit, gErr := streamGuard.SanitizeFrame(streamCtx, frame)
			if gErr != nil {
				return gErr
			}
			if !shouldEmit {
				return nil
			}
		}
		s.persistStreamFrameEvent(streamCtx, st.task, frame, &lastKnownState)
		notifyMode()
		if emit != nil {
			if err := emit(frame); err != nil {
				return err
			}
			emittedAny = true
		}
		return nil
	})
	if streamErr != nil {
		if ctx.Err() != nil {
			s.persistFailedTaskState(ctx, st.task, st.costDeltaMicros, "caller_canceled")
			return StreamModeUpstream, ctx.Err()
		}
		emitFailedAndPersist(streamErr.Error(), "upstream_stream_error")
		return StreamModeUpstream, streamErr
	}

	if resolved.OutboundGuardrails == streamGuardrailsBuffered {
		var readyFrames []*pb.StreamResponse
		for _, frame := range bufferedFrames {
			if streamGuard != nil {
				shouldEmit, gErr := streamGuard.SanitizeFrame(streamCtx, frame)
				if gErr != nil {
					s.persistFailedTaskState(ctx, st.task, st.costDeltaMicros, "buffered_guardrail_sanitize")
					return StreamModeUpstream, gErr
				}
				if !shouldEmit {
					continue
				}
			}
			readyFrames = append(readyFrames, frame)
		}
		if streamGuard != nil {
			tail, flushErr := streamGuard.Flush(streamCtx)
			if flushErr != nil {
				s.persistFailedTaskState(ctx, st.task, st.costDeltaMicros, "buffered_guardrail_flush")
				return StreamModeUpstream, flushErr
			}
			if tail != "" {
				readyFrames = append(readyFrames, buildA2AFlushTailFrame(st.task.ID, req, tail))
			}
		}
		notifyMode()
		for _, frame := range readyFrames {
			s.persistStreamFrameEvent(streamCtx, st.task, frame, &lastKnownState)
			if emit != nil {
				if err := emit(frame); err != nil {
					return StreamModeUpstream, err
				}
				emittedAny = true
			}
		}
	} else {
		if streamGuard != nil {
			tail, flushErr := streamGuard.Flush(streamCtx)
			if flushErr != nil {
				emitFailedAndPersist(flushErr.Error(), "guardrail_flush_error")
				return StreamModeUpstream, flushErr
			}
			if tail != "" {
				tailFrame := buildA2AFlushTailFrame(st.task.ID, req, tail)
				s.persistStreamFrameEvent(streamCtx, st.task, tailFrame, &lastKnownState)
				notifyMode()
				if emit != nil {
					if err := emit(tailFrame); err != nil {
						return StreamModeUpstream, err
					}
					emittedAny = true
				}
			}
		}
		notifyMode()
	}

	if lastKnownState != pb.TaskState_TASK_STATE_UNSPECIFIED {
		st.task.State = TaskStateToString(lastKnownState)
		if lastKnownState == pb.TaskState_TASK_STATE_COMPLETED {
			cTime := time.Now().UTC()
			st.task.CompletedAt = &cTime
		}
	} else if st.task.State == domain.A2ATaskStateWorking {
		st.task.State = domain.A2ATaskStateCompleted
		cTime := time.Now().UTC()
		st.task.CompletedAt = &cTime
	}

	s.finalizeTaskAndAudit(ctx, idCtx, agentSlug, st.task, st.costDeltaMicros)
	return StreamModeUpstream, nil
}

func (s *RouterService) invokeUpstreamAgentStream(
	ctx context.Context,
	agent *domain.A2AAgent,
	streamURL string,
	req *pb.SendMessageRequest,
	opts StreamOptions,
	onFrame func(*pb.StreamResponse) error,
) error {
	spanCtx, agentSpan := observability.StartGenAISpan(ctx, nil, observability.GenAISpanStart{
		Operation:     "invoke_agent_stream",
		AgentName:     agent.Slug,
		ServerAddress: streamURL,
		OrgID:         agent.OrgID,
	})
	finishAgent := func(err error, errType string) {
		observability.FinishGenAISpan(agentSpan, observability.GenAISpanEnd{Err: err, ErrorType: errType})
		if s.instruments != nil {
			status := "ok"
			if err != nil {
				status = "error"
			}
			s.instruments.RecordA2ARequest(spanCtx, "message/stream", status)
		}
	}

	reqJSON, err := ProtoJSONMarshaler.Marshal(req)
	if err != nil {
		mErr := fmt.Errorf("marshal upstream stream request: %w", err)
		finishAgent(mErr, "a2a_marshal_error")
		return mErr
	}

	reqCtx, cancelReq := context.WithCancel(spanCtx)
	defer cancelReq()

	var idleMu sync.Mutex
	idleTimedOut := false
	idleTimer := time.AfterFunc(opts.IdleTimeout, func() {
		idleMu.Lock()
		idleTimedOut = true
		idleMu.Unlock()
		cancelReq()
	})
	defer idleTimer.Stop()
	resetIdle := func() {
		idleTimer.Reset(opts.IdleTimeout)
	}
	isIdleTimeout := func() bool {
		idleMu.Lock()
		defer idleMu.Unlock()
		return idleTimedOut
	}

	if err := validateUpstreamTargetURL(agent.EndpointURL, streamURL); err != nil {
		finishAgent(err, "a2a_origin_error")
		return err
	}
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, streamURL, bytes.NewReader(reqJSON))
	if err != nil {
		rErr := fmt.Errorf("create upstream stream request: %w", err)
		finishAgent(rErr, "a2a_request_error")
		return rErr
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "text/event-stream, application/json")
	if authErr := s.applyUpstreamAgentAuth(agent, streamURL, httpReq); authErr != nil {
		finishAgent(authErr, "a2a_auth_error")
		return authErr
	}
	observability.InjectTraceHeaders(reqCtx, httpReq)

	client := s.streamClient
	if client == nil {
		client = s.httpClient
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		if isIdleTimeout() {
			tErr := fmt.Errorf("upstream agent stream idle timeout (%s)", opts.IdleTimeout)
			finishAgent(tErr, "a2a_stream_idle_timeout")
			return tErr
		}
		uErr := fmt.Errorf("upstream agent stream call failed: %w", err)
		finishAgent(uErr, "a2a_upstream_error")
		return uErr
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		hErr := fmt.Errorf("upstream agent stream returned HTTP %d: %s", resp.StatusCode, string(b))
		finishAgent(hErr, fmt.Sprintf("http_%d", resp.StatusCode))
		return hErr
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	// If upstream responded with single JSON body despite advertising streaming, decode gracefully.
	if strings.Contains(ct, "application/json") && !strings.Contains(ct, "text/event-stream") {
		raw, rErr := io.ReadAll(io.LimitReader(resp.Body, int64(opts.MaxTotalBytes)+1))
		if rErr != nil {
			finishAgent(rErr, "a2a_read_error")
			return rErr
		}
		if len(raw) > opts.MaxTotalBytes {
			oErr := fmt.Errorf("upstream agent response exceeds max stream payload (%d bytes)", opts.MaxTotalBytes)
			finishAgent(oErr, "a2a_stream_oversized")
			return oErr
		}
		var unaryResp pb.SendMessageResponse
		if uErr := StrictProtoJSONUnmarshaler.Unmarshal(raw, &unaryResp); uErr != nil {
			var singleFrame pb.StreamResponse
			if sfErr := StrictProtoJSONUnmarshaler.Unmarshal(raw, &singleFrame); sfErr != nil {
				finishAgent(uErr, "a2a_parse_error")
				return fmt.Errorf("parse upstream stream response: %w", uErr)
			}
			if err := onFrame(&singleFrame); err != nil {
				finishAgent(err, "a2a_emit_error")
				return err
			}
			finishAgent(nil, "")
			return nil
		}
		for _, f := range BuildStreamResponsesFromUnary(&unaryResp) {
			if err := onFrame(f); err != nil {
				finishAgent(err, "a2a_emit_error")
				return err
			}
		}
		finishAgent(nil, "")
		return nil
	}

	// Parse SSE stream incrementally with bounded line/frame/total/count limits.
	reader := bufio.NewReaderSize(resp.Body, 16*1024)
	var dataBuf bytes.Buffer
	totalBytes := 0
	frameCount := 0

	dispatchEvent := func() error {
		payload := bytes.TrimSpace(dataBuf.Bytes())
		dataBuf.Reset()
		if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
			return nil
		}
		if len(payload) > opts.MaxFrameBytes {
			return fmt.Errorf("upstream SSE frame exceeds max frame limit (%d bytes)", opts.MaxFrameBytes)
		}
		frameCount++
		if frameCount > opts.MaxFrames {
			return fmt.Errorf("upstream SSE stream exceeds max frame count (%d)", opts.MaxFrames)
		}
		frame, pErr := parseUpstreamStreamFrame(payload)
		if pErr != nil {
			return pErr
		}
		return onFrame(frame)
	}

	for {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			resetIdle()
			totalBytes += len(line)
			if totalBytes > opts.MaxTotalBytes {
				oErr := fmt.Errorf("upstream SSE stream exceeds max total bytes (%d)", opts.MaxTotalBytes)
				finishAgent(oErr, "a2a_stream_oversized")
				return oErr
			}
			trimmed := bytes.TrimRight(line, "\r\n")
			if len(trimmed) == 0 {
				if err := dispatchEvent(); err != nil {
					finishAgent(err, "a2a_stream_frame_error")
					return err
				}
			} else if bytes.HasPrefix(trimmed, []byte("data:")) {
				chunk := bytes.TrimSpace(trimmed[len("data:"):])
				if dataBuf.Len()+len(chunk)+1 > opts.MaxFrameBytes+16 {
					oErr := fmt.Errorf("upstream SSE frame exceeds max frame limit (%d bytes)", opts.MaxFrameBytes)
					finishAgent(oErr, "a2a_stream_oversized")
					return oErr
				}
				if dataBuf.Len() > 0 {
					dataBuf.WriteByte('\n')
				}
				dataBuf.Write(chunk)
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				if err := dispatchEvent(); err != nil {
					finishAgent(err, "a2a_stream_frame_error")
					return err
				}
				finishAgent(nil, "")
				return nil
			}
			if isIdleTimeout() {
				tErr := fmt.Errorf("upstream agent stream idle timeout (%s)", opts.IdleTimeout)
				finishAgent(tErr, "a2a_stream_idle_timeout")
				return tErr
			}
			finishAgent(readErr, "a2a_stream_read_error")
			return fmt.Errorf("read upstream agent stream: %w", readErr)
		}
	}
}

func parseUpstreamStreamFrame(payload []byte) (*pb.StreamResponse, error) {
	// Support both direct StreamResponse protojson and JSON-RPC 2.0 {"result": {...}} envelopes.
	raw := payload
	var env struct {
		JSONRPC string          `json:"jsonrpc"`
		Result  json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(payload, &env); err == nil && env.JSONRPC == "2.0" && len(env.Result) > 0 {
		raw = env.Result
	}
	var frame pb.StreamResponse
	if err := StrictProtoJSONUnmarshaler.Unmarshal(raw, &frame); err != nil {
		return nil, fmt.Errorf("parse upstream stream frame: %w", err)
	}
	return &frame, nil
}

func rewriteStreamFrameTaskID(frame *pb.StreamResponse, taskID, fallbackContextID string) {
	if frame == nil {
		return
	}
	if t := frame.GetTask(); t != nil {
		t.Id = taskID
		if t.ContextId == "" && fallbackContextID != "" {
			t.ContextId = fallbackContextID
		}
	}
	if su := frame.GetStatusUpdate(); su != nil {
		su.TaskId = taskID
		if su.ContextId == "" && fallbackContextID != "" {
			su.ContextId = fallbackContextID
		}
	}
	if au := frame.GetArtifactUpdate(); au != nil {
		au.TaskId = taskID
		if au.ContextId == "" && fallbackContextID != "" {
			au.ContextId = fallbackContextID
		}
	}
	if msg := frame.GetMessage(); msg != nil && msg.TaskId == "" {
		msg.TaskId = taskID
	}
}

func (s *RouterService) persistStreamFrameEvent(ctx context.Context, task *domain.A2ATask, frame *pb.StreamResponse, lastState *pb.TaskState) {
	if s.repo == nil || task == nil || frame == nil {
		return
	}
	switch p := frame.Payload.(type) {
	case *pb.StreamResponse_StatusUpdate:
		if p.StatusUpdate != nil {
			if p.StatusUpdate.Status != nil && p.StatusUpdate.Status.State != pb.TaskState_TASK_STATE_UNSPECIFIED {
				*lastState = p.StatusUpdate.Status.State
			}
			if raw, err := protojson.Marshal(p.StatusUpdate); err == nil {
				if ev, err := s.repo.AppendA2ATaskEvent(ctx, task.ID, "status", string(raw)); err == nil && ev != nil {
					task.LastEventSeq = ev.EventSeq
				}
			}
		}
	case *pb.StreamResponse_ArtifactUpdate:
		if p.ArtifactUpdate != nil {
			if raw, err := protojson.Marshal(p.ArtifactUpdate); err == nil {
				if ev, err := s.repo.AppendA2ATaskEvent(ctx, task.ID, "artifact", string(raw)); err == nil && ev != nil {
					task.LastEventSeq = ev.EventSeq
				}
			}
		}
	case *pb.StreamResponse_Message:
		if p.Message != nil {
			if raw, err := protojson.Marshal(p.Message); err == nil {
				task.OutputMessageJSON = string(raw)
				if ev, err := s.repo.AppendA2ATaskEvent(ctx, task.ID, "message", string(raw)); err == nil && ev != nil {
					task.LastEventSeq = ev.EventSeq
				}
			}
		}
	case *pb.StreamResponse_Task:
		if p.Task != nil && p.Task.Status != nil && p.Task.Status.State != pb.TaskState_TASK_STATE_UNSPECIFIED {
			*lastState = p.Task.Status.State
		}
	}
}

const (
	a2aStreamPipelineWindowBytes  = 256
	a2aStreamPipelineOverlapBytes = 128
	a2aStreamPipelineMaxBufBytes  = 4096
)

type a2aStreamGuardrailSession struct {
	redactor         *guardrails.StreamRedactor
	pipeline         *guardrails.Pipeline
	prc              guardrails.PipelineRequestContext
	postDrivers      []guardrails.ResolvedGuardrail
	enforcingDrivers bool
	pending          string
}

func (s *RouterService) newA2AStreamGuardrailSession(
	ctx context.Context,
	prc guardrails.PipelineRequestContext,
	orgID string,
) (*a2aStreamGuardrailSession, error) {
	var redactor *guardrails.StreamRedactor
	if s.guardrails != nil && orgID != "" {
		pol, err := s.guardrails.Policy(ctx, orgID)
		if err != nil {
			return nil, err
		}
		redactor = s.guardrails.NewStreamRedactor(pol)
	}
	var postDrivers []guardrails.ResolvedGuardrail
	if s.pipeline != nil {
		var err error
		postDrivers, err = s.pipeline.ResolveForHook(ctx, prc, domain.GuardrailHookPostCall)
		if err != nil {
			return nil, err
		}
	}
	if redactor == nil && len(postDrivers) == 0 {
		return nil, nil
	}
	return &a2aStreamGuardrailSession{
		redactor:         redactor,
		pipeline:         s.pipeline,
		prc:              prc,
		postDrivers:      postDrivers,
		enforcingDrivers: guardrails.HasEnforcingDriver(postDrivers, domain.GuardrailHookPostCall),
	}, nil
}

func (g *a2aStreamGuardrailSession) ProcessText(ctx context.Context, text string) (string, error) {
	if g == nil || text == "" {
		return text, nil
	}
	if g.redactor != nil {
		out, err := g.redactor.ProcessContext(ctx, text)
		if err != nil || g.redactor.Blocked() {
			if err != nil {
				return "", err
			}
			return "", g.redactor.Err()
		}
		text = out
	}
	if len(g.postDrivers) == 0 || g.pipeline == nil || text == "" {
		return text, nil
	}
	g.pending += text
	if !g.enforcingDrivers {
		if len(g.pending) >= a2aStreamPipelineWindowBytes {
			window := g.pending
			g.pending = a2aRetainTail(window, a2aStreamPipelineOverlapBytes)
			_, _, _ = g.pipeline.EvaluatePostCallDrivers(ctx, g.prc, g.postDrivers, []string{window})
		}
		return text, nil
	}
	if len(g.pending) < a2aStreamPipelineWindowBytes {
		return "", nil
	}
	texts, _, err := g.pipeline.EvaluatePostCallDrivers(ctx, g.prc, g.postDrivers, []string{g.pending})
	if err != nil {
		g.pending = ""
		return "", err
	}
	evaluated := g.pending
	if len(texts) > 0 {
		evaluated = texts[0]
	}
	emitEnd := a2aComputeEmitEnd(evaluated, a2aStreamPipelineOverlapBytes, a2aStreamPipelineMaxBufBytes)
	if emitEnd <= 0 {
		g.pending = evaluated
		return "", nil
	}
	emit := evaluated[:emitEnd]
	g.pending = evaluated[emitEnd:]
	return emit, nil
}

func (g *a2aStreamGuardrailSession) Flush(ctx context.Context) (string, error) {
	if g == nil {
		return "", nil
	}
	var layer0 string
	if g.redactor != nil {
		rem, err := g.redactor.FlushContext(ctx)
		if err != nil || g.redactor.Blocked() {
			g.pending = ""
			if err != nil {
				return "", err
			}
			return "", g.redactor.Err()
		}
		layer0 = rem
	}
	if len(g.postDrivers) == 0 || g.pipeline == nil {
		return layer0, nil
	}
	if layer0 != "" {
		g.pending += layer0
	}
	remaining := g.pending
	g.pending = ""
	if remaining == "" {
		return "", nil
	}
	texts, _, err := g.pipeline.EvaluatePostCallDrivers(ctx, g.prc, g.postDrivers, []string{remaining})
	if err != nil {
		return "", err
	}
	if !g.enforcingDrivers {
		return layer0, nil
	}
	if len(texts) > 0 {
		return texts[0], nil
	}
	return remaining, nil
}

func appendTextPartRefs(dst []*pb.Part_Text, parts []*pb.Part) []*pb.Part_Text {
	for _, p := range parts {
		if p == nil {
			continue
		}
		if tp, ok := p.Content.(*pb.Part_Text); ok {
			dst = append(dst, tp)
		}
	}
	return dst
}

func isTerminalTaskState(st pb.TaskState) bool {
	return st == pb.TaskState_TASK_STATE_COMPLETED ||
		st == pb.TaskState_TASK_STATE_FAILED ||
		st == pb.TaskState_TASK_STATE_CANCELED ||
		st == pb.TaskState_TASK_STATE_REJECTED
}

func collectFrameTextParts(frame *pb.StreamResponse) ([]*pb.Part_Text, bool, bool) {
	var refs []*pb.Part_Text
	switch p := frame.Payload.(type) {
	case *pb.StreamResponse_Task:
		if p.Task != nil {
			if p.Task.Status != nil && p.Task.Status.Message != nil {
				refs = appendTextPartRefs(refs, p.Task.Status.Message.Parts)
			}
			for _, art := range p.Task.Artifacts {
				if art != nil {
					refs = appendTextPartRefs(refs, art.Parts)
				}
			}
		}
		return refs, true, false
	case *pb.StreamResponse_Message:
		if p.Message != nil {
			refs = appendTextPartRefs(refs, p.Message.Parts)
		}
		return refs, true, false
	case *pb.StreamResponse_StatusUpdate:
		isTerminal := false
		if p.StatusUpdate != nil && p.StatusUpdate.Status != nil {
			isTerminal = isTerminalTaskState(p.StatusUpdate.Status.State)
			if p.StatusUpdate.Status.Message != nil {
				refs = appendTextPartRefs(refs, p.StatusUpdate.Status.Message.Parts)
			}
		}
		return refs, isTerminal, false
	case *pb.StreamResponse_ArtifactUpdate:
		if p.ArtifactUpdate != nil && p.ArtifactUpdate.Artifact != nil {
			refs = appendTextPartRefs(refs, p.ArtifactUpdate.Artifact.Parts)
		}
		return refs, false, true
	}
	return refs, false, false
}

func (g *a2aStreamGuardrailSession) SanitizeFrame(ctx context.Context, frame *pb.StreamResponse) (bool, error) {
	if g == nil || frame == nil {
		return true, nil
	}
	refs, isTerminal, isArtifactOnly := collectFrameTextParts(frame)
	hadText := false
	hasEmittedText := false
	for _, tp := range refs {
		if tp.Text == "" {
			continue
		}
		hadText = true
		out, err := g.ProcessText(ctx, tp.Text)
		if err != nil {
			return false, err
		}
		tp.Text = out
		if out != "" {
			hasEmittedText = true
		}
	}
	if isTerminal {
		tail, err := g.Flush(ctx)
		if err != nil {
			return false, err
		}
		if tail != "" {
			hasEmittedText = true
			appendFlushedTailToFrame(frame, refs, tail)
		}
	}
	if isArtifactOnly && hadText && !hasEmittedText {
		return false, nil
	}
	return true, nil
}

func appendFlushedTailToFrame(frame *pb.StreamResponse, refs []*pb.Part_Text, tail string) {
	if len(refs) > 0 {
		refs[len(refs)-1].Text += tail
		return
	}
	switch p := frame.Payload.(type) {
	case *pb.StreamResponse_StatusUpdate:
		if p.StatusUpdate != nil && p.StatusUpdate.Status != nil {
			if p.StatusUpdate.Status.Message == nil {
				p.StatusUpdate.Status.Message = &pb.Message{Role: pb.Role_ROLE_AGENT}
			}
			p.StatusUpdate.Status.Message.Parts = append(p.StatusUpdate.Status.Message.Parts, &pb.Part{
				Content: &pb.Part_Text{Text: tail},
			})
		}
	case *pb.StreamResponse_Message:
		if p.Message != nil {
			p.Message.Parts = append(p.Message.Parts, &pb.Part{
				Content: &pb.Part_Text{Text: tail},
			})
		}
	}
}

func buildA2AFlushTailFrame(taskID string, req *pb.SendMessageRequest, tail string) *pb.StreamResponse {
	ctxID := ""
	if req != nil && req.Message != nil {
		ctxID = req.Message.ContextId
	}
	return &pb.StreamResponse{
		Payload: &pb.StreamResponse_ArtifactUpdate{
			ArtifactUpdate: &pb.TaskArtifactUpdateEvent{
				TaskId:    taskID,
				ContextId: ctxID,
				Artifact: &pb.Artifact{
					Parts: []*pb.Part{{Content: &pb.Part_Text{Text: tail}}},
				},
			},
		},
	}
}

func a2aRetainTail(buf string, overlapBytes int) string {
	if overlapBytes <= 0 || len(buf) == 0 {
		return ""
	}
	if len(buf) <= overlapBytes {
		return buf
	}
	start := len(buf) - overlapBytes
	for start < len(buf) && !utf8.RuneStart(buf[start]) {
		start++
	}
	return buf[start:]
}

func a2aComputeEmitEnd(buf string, overlapBytes, maxBufBytes int) int {
	if len(buf) <= overlapBytes {
		return 0
	}
	emitEnd := len(buf) - overlapBytes
	for emitEnd > 0 && !utf8.RuneStart(buf[emitEnd]) {
		emitEnd--
	}
	if len(buf) < maxBufBytes {
		for emitEnd > 0 && isA2ATokenByte(buf[emitEnd-1]) && isA2ATokenByte(buf[emitEnd]) {
			emitEnd--
		}
	}
	return emitEnd
}

func isA2ATokenByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

// StreamFrameCostMicros exposes the sanitized incremental cost carried by a
// streamed A2A frame so transports can settle actual spend.
func StreamFrameCostMicros(frame *pb.StreamResponse) int64 {
	return extractStreamFrameCostMicros(frame)
}

func extractStreamFrameCostMicros(frame *pb.StreamResponse) int64 {
	if frame == nil {
		return 0
	}
	if t := frame.GetTask(); t != nil && t.GetMetadata() != nil {
		if cost, ok := sanitizeA2ACostValue(t.GetMetadata().AsMap()["cost_micros"]); ok {
			return cost
		}
	}
	if m := frame.GetMessage(); m != nil && m.GetMetadata() != nil {
		if cost, ok := sanitizeA2ACostValue(m.GetMetadata().AsMap()["cost_micros"]); ok {
			return cost
		}
	}
	if su := frame.GetStatusUpdate(); su != nil && su.Metadata != nil {
		if v, ok := su.Metadata.Fields["cost_micros"]; ok {
			if cost, valid := sanitizeA2ACostValue(v.GetNumberValue()); valid {
				return cost
			}
		}
	}
	if au := frame.GetArtifactUpdate(); au != nil && au.Metadata != nil {
		if v, ok := au.Metadata.Fields["cost_micros"]; ok {
			if cost, valid := sanitizeA2ACostValue(v.GetNumberValue()); valid {
				return cost
			}
		}
	}
	return 0
}
