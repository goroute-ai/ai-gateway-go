package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/a2a"
	"github.com/goroute-ai/ai-gateway-go/internal/a2a/pb"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/mcp"
)

// handleA2AWellKnownCard serves `GET /.well-known/agent-card.json`.
func (s *GatewayServer) handleA2AWellKnownCard(w http.ResponseWriter, r *http.Request) {
	baseURL, gwErr := s.resolveAgentCardBaseURL(r)
	if gwErr != nil {
		domain.WriteHTTPError(w, gwErr)
		return
	}
	a2a.ServeWellKnownAgentCard(w, r, s.repo, s.a2aSigner, baseURL, "")
}

// authorizeA2AEndpoint enforces identity presence, optional A2A agent RBAC, and post-auth CustomAuthorizer
// consistently across all A2A message, task, and streaming endpoints.
func (s *GatewayServer) authorizeA2AEndpoint(
	w http.ResponseWriter,
	r *http.Request,
	idCtx *domain.IdentityContext,
	agentSlug string,
	resourceID string,
	checkRBAC bool,
) bool {
	_, err := s.ProtocolAdmission().AuthorizeAndAcquireA2A(r.Context(), idCtx, a2a.AdmissionRequest{
		HTTPMethod:     r.Method,
		LogicalPath:    r.URL.Path,
		AgentSlug:      agentSlug,
		ResourceID:     resourceID,
		CheckAgentRBAC: checkRBAC,
		AcquireQuota:   false,
		Headers:        r.Header,
	})
	if err != nil {
		domain.WriteHTTPError(w, err)
		return false
	}
	return true
}

func (s *GatewayServer) acquireA2AQuota(
	w http.ResponseWriter,
	r *http.Request,
	idCtx *domain.IdentityContext,
	agentSlug, reqID string,
	estTokens int,
	endUser string,
	metadata map[string]string,
	ext *domain.GoRouteExtensions,
) (*http.Request, func(int64), bool) {
	if s == nil || s.limiter == nil || idCtx == nil {
		return r, func(int64) {}, true
	}
	model := "a2a/" + agentSlug
	qCtx, _, qErr := withRequestQuotaState(r.Context(), r, idCtx, endUser, metadata, ext)
	if qErr != nil {
		domain.WriteHTTPError(w, qErr)
		return r, nil, false
	}
	r = r.WithContext(qCtx)
	releaseQuota, rlMeta, throttled, qErr := s.ProtocolAdmission().acquireQuotaInternal(
		r.Context(),
		idCtx,
		a2a.AdmissionRequest{
			HTTPMethod:     r.Method,
			LogicalPath:    r.URL.Path,
			AgentSlug:      agentSlug,
			EstimatedChars: max(1, estTokens) * 4,
			RequestID:      reqID,
			Headers:        r.Header,
		},
		r,
		endUser,
		metadata,
		ext,
	)
	if qErr != nil {
		domain.WriteHTTPError(w, qErr)
		return r, nil, false
	}
	applyBudgetPolicyHeaders(w, model, budgetPolicyAcquisition{
		RateLimitMeta: rlMeta,
		Throttled:     throttled,
	})
	return r, releaseQuota, true
}

// handleA2AAgentMessage serves `POST /a2a/v1/agents/{agentSlug}`
// (supporting both JSON-RPC 2.0 and HTTP+JSON SendMessage).
func (s *GatewayServer) handleA2AAgentMessage(w http.ResponseWriter, r *http.Request) {
	reqID := gatewayRequestID(r)
	w.Header().Set("X-Gateway-Request-Id", reqID)

	agentSlug := chi.URLParam(r, "agentSlug")
	if agentSlug == "" {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_agent_slug",
			Message:    "agentSlug is required in URL path",
		})
		return
	}

	idCtx := auth.IdentityFromContext(r.Context())
	if !s.authorizeA2AEndpoint(w, r, idCtx, agentSlug, agentSlug, false) {
		return
	}

	bodyBytes, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 10*1024*1024))
	if err != nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusRequestEntityTooLarge,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "payload_too_large",
			Message:    err.Error(),
		})
		return
	}

	logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
		Provider: "a2a",
		Model:    agentSlug,
	})

	r, releaseQuota, ok := s.acquireA2AQuota(w, r, idCtx, agentSlug, reqID, max(1, len(bodyBytes)/4), "", nil, nil)
	if !ok {
		return
	}
	defer releaseQuota(0)

	// 1. JSON-RPC 2.0 Dispatch
	if a2a.IsJSONRPC(bodyBytes) {
		var rpcPeek struct {
			ID     any             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(bodyBytes, &rpcPeek); err == nil && (rpcPeek.Method == "message/stream" || rpcPeek.Method == "SendStreamingMessage") {
			s.handleA2AJSONRPCStream(w, r, idCtx, agentSlug, rpcPeek.ID, rpcPeek.Params, releaseQuota)
			return
		}

		resp, err := s.a2aRouter.DispatchJSONRPC(r.Context(), idCtx, agentSlug, bodyBytes)
		if err != nil {
			releaseQuota(0)
			writeJSONRPC(w, http.StatusOK, &mcp.JSONRPCResponse{
				JSONRPC: "2.0",
				Error: &mcp.JSONRPCError{
					Code:    -32603,
					Message: err.Error(),
				},
			}, nil)
			return
		}
		releaseQuota(a2aJSONRPCCost(resp))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp)
		return
	}

	// 2. HTTP+JSON REST SendMessage
	s.dispatchA2ASendMessageHTTP(w, r, idCtx, agentSlug, bodyBytes, releaseQuota)
}

// handleA2ASendMessageHTTP serves canonical A2A v1.0 HTTP+JSON `POST /a2a/v1/agents/{agentSlug}/message:send`.
func (s *GatewayServer) handleA2ASendMessageHTTP(w http.ResponseWriter, r *http.Request) {
	reqID := gatewayRequestID(r)
	w.Header().Set("X-Gateway-Request-Id", reqID)

	agentSlug := chi.URLParam(r, "agentSlug")
	if agentSlug == "" {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_agent_slug",
			Message:    "agentSlug is required in URL path",
		})
		return
	}

	idCtx := auth.IdentityFromContext(r.Context())
	if !s.authorizeA2AEndpoint(w, r, idCtx, agentSlug, agentSlug, false) {
		return
	}

	bodyBytes, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 10*1024*1024))
	if err != nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusRequestEntityTooLarge,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "payload_too_large",
			Message:    err.Error(),
		})
		return
	}

	logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
		Provider: "a2a",
		Model:    agentSlug,
	})

	r, releaseQuota, ok := s.acquireA2AQuota(w, r, idCtx, agentSlug, reqID, max(1, len(bodyBytes)/4), "", nil, nil)
	if !ok {
		return
	}
	defer releaseQuota(0)

	s.dispatchA2ASendMessageHTTP(w, r, idCtx, agentSlug, bodyBytes, releaseQuota)
}

func (s *GatewayServer) dispatchA2ASendMessageHTTP(w http.ResponseWriter, r *http.Request, idCtx *domain.IdentityContext, agentSlug string, bodyBytes []byte, settle func(int64)) {
	var sendReq pb.SendMessageRequest
	if err := a2a.StrictProtoJSONUnmarshaler.Unmarshal(bodyBytes, &sendReq); err != nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_protojson",
			Message:    fmt.Sprintf("Strict protobuf validation error: %v", err),
		})
		return
	}

	sendResp, err := s.a2aRouter.SendMessage(r.Context(), idCtx, agentSlug, &sendReq)
	if err != nil {
		settle(0)
		s.writeA2AError(w, err)
		return
	}
	settle(a2a.InvocationCostMicros(sendResp))

	respJSON, err := a2a.ProtoJSONMarshaler.Marshal(sendResp)
	if err != nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "marshal_error",
			Message:    err.Error(),
		})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respJSON)
}

// handleA2AStreamMessageHTTP serves canonical A2A v1.0 HTTP+JSON SSE `POST /a2a/v1/agents/{agentSlug}/message:stream`.
func (s *GatewayServer) handleA2AStreamMessageHTTP(w http.ResponseWriter, r *http.Request) {
	reqID := gatewayRequestID(r)
	w.Header().Set("X-Gateway-Request-Id", reqID)

	agentSlug := chi.URLParam(r, "agentSlug")
	if agentSlug == "" {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_agent_slug",
			Message:    "agentSlug is required in URL path",
		})
		return
	}

	idCtx := auth.IdentityFromContext(r.Context())
	if !s.authorizeA2AEndpoint(w, r, idCtx, agentSlug, agentSlug, false) {
		return
	}

	bodyBytes, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 10*1024*1024))
	if err != nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusRequestEntityTooLarge,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "payload_too_large",
			Message:    err.Error(),
		})
		return
	}

	logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
		Provider: "a2a",
		Model:    agentSlug,
	})

	r, releaseQuota, ok := s.acquireA2AQuota(w, r, idCtx, agentSlug, reqID, max(1, len(bodyBytes)/4), "", nil, nil)
	if !ok {
		return
	}
	defer releaseQuota(0)

	var sendReq pb.SendMessageRequest
	if err := a2a.StrictProtoJSONUnmarshaler.Unmarshal(bodyBytes, &sendReq); err != nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_protojson",
			Message:    fmt.Sprintf("Strict protobuf validation error: %v", err),
		})
		return
	}

	sse := newA2ASSEWriter(w, false, nil)
	defer sse.Stop()

	var streamCost int64
	_, err = s.a2aRouter.SendStreamingMessage(r.Context(), idCtx, agentSlug, &sendReq, a2a.StreamOptions{
		OnMode: func(mode string) {
			sse.Start(mode)
		},
	}, func(ev *pb.StreamResponse) error {
		streamCost = domain.AddSafeMicroDollars(streamCost, a2a.StreamFrameCostMicros(ev))
		return sse.WriteFrame(ev)
	})
	releaseQuota(streamCost)
	if err != nil && !sse.Started() {
		s.writeA2AError(w, err)
		return
	}
}

func (s *GatewayServer) handleA2AJSONRPCStream(
	w http.ResponseWriter,
	r *http.Request,
	idCtx *domain.IdentityContext,
	agentSlug string,
	rpcID any,
	params json.RawMessage,
	settle func(int64),
) {
	var sendReq pb.SendMessageRequest
	if err := a2a.StrictProtoJSONUnmarshaler.Unmarshal(params, &sendReq); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(&a2a.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      rpcID,
			Error: &a2a.JSONRPCError{
				Code:    -32600,
				Message: fmt.Sprintf("Strict protobuf validation error: %v", err),
			},
		})
		return
	}

	sse := newA2ASSEWriter(w, true, rpcID)
	defer sse.Stop()

	var streamCost int64
	_, err := s.a2aRouter.SendStreamingMessage(r.Context(), idCtx, agentSlug, &sendReq, a2a.StreamOptions{
		OnMode: func(mode string) {
			sse.Start(mode)
		},
	}, func(ev *pb.StreamResponse) error {
		streamCost = domain.AddSafeMicroDollars(streamCost, a2a.StreamFrameCostMicros(ev))
		return sse.WriteFrame(ev)
	})
	settle(streamCost)
	if err != nil && !sse.Started() {
		code := -32603
		msg := err.Error()
		var data map[string]any
		if a2aErr, ok := errors.AsType[*a2a.A2AError](err); ok {
			code = a2aErr.Code
			msg = a2aErr.Message
			data = a2aErr.Data
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(&a2a.JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      rpcID,
			Error: &a2a.JSONRPCError{
				Code:    code,
				Message: msg,
				Data:    data,
			},
		})
		return
	}
}

const a2aSSEKeepaliveInterval = 15 * time.Second

type a2aSSEWriter struct {
	mu          sync.Mutex
	w           http.ResponseWriter
	flusher     http.Flusher
	wrapJSONRPC bool
	rpcID       any
	started     bool
	stopped     bool
	stopCh      chan struct{}
}

func newA2ASSEWriter(w http.ResponseWriter, wrapJSONRPC bool, rpcID any) *a2aSSEWriter {
	flusher, _ := w.(http.Flusher)
	return &a2aSSEWriter{
		w:           w,
		flusher:     flusher,
		wrapJSONRPC: wrapJSONRPC,
		rpcID:       rpcID,
		stopCh:      make(chan struct{}),
	}
}

func (a *a2aSSEWriter) Started() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.started
}

func (a *a2aSSEWriter) Start(mode string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.started {
		return
	}
	a.w.Header().Set("Content-Type", "text/event-stream")
	a.w.Header().Set("Cache-Control", "no-cache")
	a.w.Header().Set("Connection", "keep-alive")
	a.w.Header().Set("X-Accel-Buffering", "no")
	if mode != "" {
		a.w.Header().Set("X-A2A-Stream-Mode", mode)
	}
	a.w.WriteHeader(http.StatusOK)
	if a.flusher != nil {
		a.flusher.Flush()
	}
	a.started = true

	go func() {
		ticker := time.NewTicker(a2aSSEKeepaliveInterval)
		defer ticker.Stop()
		for {
			select {
			case <-a.stopCh:
				return
			case <-ticker.C:
				a.mu.Lock()
				if !a.stopped && a.started {
					_, _ = fmt.Fprint(a.w, ": keepalive\n\n")
					if a.flusher != nil {
						a.flusher.Flush()
					}
				}
				a.mu.Unlock()
			}
		}
	}()
}

func (a *a2aSSEWriter) WriteFrame(ev *pb.StreamResponse) error {
	if ev == nil {
		return nil
	}
	raw, err := a2a.ProtoJSONMarshaler.Marshal(ev)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.started {
		a.w.Header().Set("Content-Type", "text/event-stream")
		a.w.Header().Set("Cache-Control", "no-cache")
		a.w.Header().Set("Connection", "keep-alive")
		a.w.Header().Set("X-Accel-Buffering", "no")
		a.w.WriteHeader(http.StatusOK)
		a.started = true
	}
	if a.wrapJSONRPC {
		var resultObj map[string]any
		if err := json.Unmarshal(raw, &resultObj); err == nil {
			envelope := &a2a.JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      a.rpcID,
				Result:  resultObj,
			}
			if envBytes, err := json.Marshal(envelope); err == nil {
				_, _ = fmt.Fprintf(a.w, "data: %s\n\n", envBytes)
			}
		}
	} else {
		_, _ = fmt.Fprintf(a.w, "data: %s\n\n", raw)
	}
	if a.flusher != nil {
		a.flusher.Flush()
	}
	return nil
}

func (a *a2aSSEWriter) Stop() {
	a.mu.Lock()
	if !a.stopped {
		a.stopped = true
		close(a.stopCh)
	}
	a.mu.Unlock()
}

// handleA2AGetTask serves `GET /a2a/v1/agents/{agentSlug}/tasks/{taskID}`.
func (s *GatewayServer) handleA2AGetTask(w http.ResponseWriter, r *http.Request) {
	agentSlug := chi.URLParam(r, "agentSlug")
	taskID := chi.URLParam(r, "taskID")
	idCtx := auth.IdentityFromContext(r.Context())
	if !s.authorizeA2AEndpoint(w, r, idCtx, agentSlug, agentSlug+"/"+taskID, false) {
		return
	}

	task, err := s.a2aRouter.GetTask(r.Context(), idCtx, agentSlug, taskID)
	if err != nil {
		s.writeA2AError(w, err)
		return
	}

	respJSON, _ := a2a.ProtoJSONMarshaler.Marshal(task)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respJSON)
}

// handleA2AListTasks serves `GET /a2a/v1/agents/{agentSlug}/tasks`.
func (s *GatewayServer) handleA2AListTasks(w http.ResponseWriter, r *http.Request) {
	agentSlug := chi.URLParam(r, "agentSlug")
	idCtx := auth.IdentityFromContext(r.Context())
	if !s.authorizeA2AEndpoint(w, r, idCtx, agentSlug, agentSlug, false) {
		return
	}

	listResp, err := s.a2aRouter.ListTasks(r.Context(), idCtx, agentSlug, &pb.ListTasksRequest{})
	if err != nil {
		s.writeA2AError(w, err)
		return
	}

	respJSON, _ := a2a.ProtoJSONMarshaler.Marshal(listResp)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respJSON)
}

// handleA2ACancelTask serves `POST /a2a/v1/agents/{agentSlug}/tasks/{taskID}:cancel`.
func (s *GatewayServer) handleA2ACancelTask(w http.ResponseWriter, r *http.Request) {
	agentSlug := chi.URLParam(r, "agentSlug")
	taskID := chi.URLParam(r, "taskID")
	idCtx := auth.IdentityFromContext(r.Context())
	if !s.authorizeA2AEndpoint(w, r, idCtx, agentSlug, agentSlug+"/"+taskID, false) {
		return
	}

	task, err := s.a2aRouter.CancelTask(r.Context(), idCtx, agentSlug, taskID)
	if err != nil {
		s.writeA2AError(w, err)
		return
	}

	respJSON, _ := a2a.ProtoJSONMarshaler.Marshal(task)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respJSON)
}

// handleA2ASubscribeTask serves canonical `GET /a2a/v1/agents/{agentSlug}/tasks/{taskID}:subscribe` (and optional POST compat).
func (s *GatewayServer) handleA2ASubscribeTask(w http.ResponseWriter, r *http.Request) {
	agentSlug := chi.URLParam(r, "agentSlug")
	taskID := chi.URLParam(r, "taskID")
	idCtx := auth.IdentityFromContext(r.Context())
	if !s.authorizeA2AEndpoint(w, r, idCtx, agentSlug, agentSlug+"/"+taskID, true) {
		return
	}

	agent, err := s.repo.GetA2AAgentBySlug(r.Context(), idCtx.OrgID, agentSlug)
	if err != nil || agent == nil {
		http.Error(w, fmt.Sprintf("Agent %q not found", agentSlug), http.StatusNotFound)
		return
	}

	if s.a2aStreamSub != nil {
		s.a2aStreamSub.SubscribeTaskStreamForAgent(w, r, idCtx, agent.ID, agentSlug, taskID, agent.TaskVisibilityMode)
		return
	}

	http.Error(w, "A2A Streaming unsupported", http.StatusServiceUnavailable)
}

// a2aJSONRPCCost best-effort extracts a sanitized cost_micros value from a JSON-RPC
// result tree so HTTP JSON-RPC A2A calls settle actual spend.
func a2aJSONRPCCost(resp *a2a.JSONRPCResponse) int64 {
	if resp == nil {
		return 0
	}
	cost, ok := findA2ACostValue(resp.Result)
	if !ok {
		return 0
	}
	sanitized, _ := domain.SanitizeCostMicros(cost)
	return sanitized
}

func findA2ACostValue(v any) (int64, bool) {
	switch node := v.(type) {
	case map[string]any:
		if raw, ok := node["cost_micros"]; ok {
			switch n := raw.(type) {
			case float64:
				if n >= 0 && n == float64(int64(n)) {
					return int64(n), true
				}
			case json.Number:
				if parsed, err := n.Int64(); err == nil && parsed >= 0 {
					return parsed, true
				}
			case int64:
				if n >= 0 {
					return n, true
				}
			}
		}
		for _, key := range []string{"task", "message", "status", "status_update", "artifact_update", "artifact"} {
			if child, ok := node[key]; ok {
				if cost, found := findA2ACostValue(child); found {
					return cost, true
				}
			}
		}
	case []any:
		for _, child := range node {
			if cost, found := findA2ACostValue(child); found {
				return cost, true
			}
		}
	}
	return 0, false
}

func (s *GatewayServer) writeA2AError(w http.ResponseWriter, err error) {
	var gwErr *domain.GatewayError
	if errors.As(err, &gwErr) {
		domain.WriteHTTPError(w, gwErr)
		return
	}

	var a2aErr *a2a.A2AError
	if errors.As(err, &a2aErr) {
		var statusCode int
		var errCode string
		switch a2aErr.Code {
		case a2a.CodeBudgetExceeded:
			statusCode = http.StatusBadRequest
			errCode = "budget_exceeded"
		case a2a.CodeTaskNotFound:
			statusCode = http.StatusNotFound
			errCode = "task_not_found"
		case a2a.CodeTaskAlreadyCompleted:
			statusCode = http.StatusConflict
			errCode = "task_already_completed"
		case a2a.CodeTaskStateTransitionInvalid:
			statusCode = http.StatusBadRequest
			errCode = "invalid_state_transition"
		case a2a.CodeAgentKilled:
			statusCode = http.StatusServiceUnavailable
			errCode = "agent_killed"
		default:
			statusCode = http.StatusBadRequest
			errCode = "a2a_error"
		}
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: statusCode,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       errCode,
			Message:    a2aErr.Message,
		})
		return
	}

	domain.WriteHTTPError(w, &domain.GatewayError{
		StatusCode: http.StatusInternalServerError,
		Type:       domain.ErrorTypeServer,
		Code:       "server_error",
		Message:    err.Error(),
	})
}

func (s *GatewayServer) resolveAgentCardBaseURL(r *http.Request) (string, *domain.GatewayError) {
	if s != nil && s.cfg != nil {
		if pub := strings.TrimSpace(s.cfg.Server.PublicBaseURL); pub != "" {
			return strings.TrimRight(pub, "/"), nil
		}
	}
	if r == nil {
		return "", &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       "agent_card_origin_unconfigured",
			Message:    "Agent card canonical origin is not configured",
		}
	}
	host := strings.TrimSpace(r.Host)
	parsedHost, err := parseStrictHostHeader(host)
	if err != nil {
		return "", &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_host",
			Message:    "Invalid Host header",
		}
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	} else if isFromTrustedProxy(r.Context()) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		scheme = "https"
	}
	if s != nil && s.cfg != nil && len(s.cfg.Server.AllowedHosts) > 0 {
		if !hostMatchesAllowlist(parsedHost, scheme, s.cfg.Server.AllowedHosts) {
			return "", &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "untrusted_host",
				Message:    "Host header is not permitted for agent card discovery",
			}
		}
	} else if s != nil && s.cfg != nil && s.cfg.IsNonDevEnvironment() {
		return "", &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       "agent_card_origin_unconfigured",
			Message:    "Configure server.public_base_url or server.allowed_hosts to enable signed agent card discovery",
		}
	}
	return scheme + "://" + strings.ToLower(host), nil
}

func parseStrictHostHeader(raw string) (*url.URL, error) {
	host := strings.TrimSpace(raw)
	if host == "" || strings.ContainsAny(host, " \t\r\n/@\\?#*") {
		return nil, errors.New("invalid host characters")
	}
	u, err := url.Parse("http://" + host)
	if err != nil || !strings.EqualFold(u.Host, host) || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid host syntax")
	}
	if strings.HasSuffix(host, ":") {
		return nil, errors.New("empty port")
	}
	if portStr := u.Port(); portStr != "" {
		port, convErr := strconv.Atoi(portStr)
		if convErr != nil || port < 1 || port > 65535 {
			return nil, errors.New("invalid port")
		}
	}
	return u, nil
}

func hostMatchesAllowlist(parsedHost *url.URL, scheme string, allowed []string) bool {
	reqHostname := strings.TrimSuffix(strings.ToLower(parsedHost.Hostname()), ".")
	reqPort := parsedHost.Port()
	defaultPort := "80"
	if scheme == "https" {
		defaultPort = "443"
	}
	for _, rawEntry := range allowed {
		entry, err := parseStrictHostHeader(rawEntry)
		if err != nil {
			continue
		}
		entryHostname := strings.TrimSuffix(strings.ToLower(entry.Hostname()), ".")
		if reqHostname != entryHostname {
			continue
		}
		entryPort := entry.Port()
		if entryPort != "" {
			if reqPort == entryPort {
				return true
			}
			continue
		}
		if reqPort == "" || reqPort == defaultPort {
			return true
		}
	}
	return false
}
