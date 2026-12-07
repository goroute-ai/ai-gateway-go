package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/cache"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
)

type anthropicMessagesPayload struct {
	Model             string                    `json:"model"`
	Messages          []anthropicMsg            `json:"messages"`
	System            any                       `json:"system,omitempty"`
	MaxTokens         int                       `json:"max_tokens"`
	Temperature       *float64                  `json:"temperature,omitempty"`
	TopP              *float64                  `json:"top_p,omitempty"`
	TopK              *int                      `json:"top_k,omitempty"`
	Stream            bool                      `json:"stream,omitempty"`
	StopSequences     []string                  `json:"stop_sequences,omitempty"`
	Tools             []anthropicToolDef        `json:"tools,omitempty"`
	ToolChoice        any                       `json:"tool_choice,omitempty"`
	Thinking          map[string]any            `json:"thinking,omitempty"`
	OutputConfig      map[string]any            `json:"output_config,omitempty"`
	User              string                    `json:"user,omitempty"`
	Metadata          map[string]string         `json:"metadata,omitempty"`
	GoRouteExtensions *domain.GoRouteExtensions `json:"goroute_extensions,omitempty"`
}

type anthropicMsg struct {
	Role    string `json:"role"`
	Content any    `json:"content"`
}

type anthropicToolDef struct {
	Name         string               `json:"name"`
	Description  string               `json:"description,omitempty"`
	InputSchema  map[string]any       `json:"input_schema"`
	CacheControl *domain.CacheControl `json:"cache_control,omitempty"`
}

// handleAnthropicMessages serves `POST /v1/messages` and `POST /anthropic/v1/messages`.
func (s *GatewayServer) handleAnthropicMessages(w http.ResponseWriter, r *http.Request) {
	reqID := gatewayRequestID(r)
	w.Header().Set("X-Gateway-Request-Id", reqID)
	traceID := observability.TraceFromContext(r.Context()).TraceID

	idCtx := auth.IdentityFromContext(r.Context())
	if idCtx == nil {
		httpx.WriteAnthropicHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "Missing virtual key identity context",
		})
		return
	}

	var payload anthropicMessagesPayload
	if gwErr := decodeBoundedJSON(w, r, maxChatCompletionBodyBytes, &payload, "Failed to parse Anthropic Messages request"); gwErr != nil {
		httpx.WriteAnthropicHTTPError(w, gwErr)
		return
	}

	payload.Model = strings.TrimSpace(payload.Model)
	if payload.Model == "" {
		httpx.WriteAnthropicHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_model",
			Message:    "model parameter is required",
		})
		return
	}

	if len(payload.Messages) == 0 {
		httpx.WriteAnthropicHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_messages",
			Message:    "messages array cannot be empty",
		})
		return
	}

	// 1. RBAC Model Allowlist + Custom Authorizer Check
	if err := s.authorizeInferenceModel(r.Context(), idCtx, payload.Model, r.Method, r.URL.Path); err != nil {
		s.collector.Record(observability.RequestObservation{StatusCode: http.StatusForbidden})
		httpx.WriteAnthropicHTTPError(w, err)
		return
	}

	// 2. Translate Anthropic Messages payload into CanonicalChatRequest
	chatReq := domain.CanonicalChatRequest{
		RequestID:         reqID,
		Model:             payload.Model,
		Stream:            payload.Stream,
		Temperature:       payload.Temperature,
		TopP:              payload.TopP,
		Stop:              payload.StopSequences,
		ToolChoice:        mapAnthropicToolChoice(payload.ToolChoice),
		ReasoningEffort:   resolveAnthropicMessagesReasoningEffort(payload.Thinking, payload.OutputConfig),
		GoRouteExtensions: payload.GoRouteExtensions,
	}
	if payload.MaxTokens > 0 {
		chatReq.MaxTokens = &payload.MaxTokens
	}
	if gwErr := s.applyChatRoutingHints(r, idCtx, &chatReq); gwErr != nil {
		s.collector.Record(admissionFailureObservation(gwErr))
		httpx.WriteAnthropicHTTPError(w, gwErr)
		return
	}

	// Translate System
	if payload.System != nil {
		sysText, sysCC := parseAnthropicSystemWithCache(payload.System)
		if sysText != "" {
			chatReq.Messages = append(chatReq.Messages, domain.CanonicalMessage{
				Role:         "system",
				Content:      sysText,
				CacheControl: sysCC,
			})
		}
	}

	// Translate Messages
	for _, m := range payload.Messages {
		convMsgs := parseAnthropicMessage(m)
		chatReq.Messages = append(chatReq.Messages, convMsgs...)
	}

	// Translate Tools
	for _, t := range payload.Tools {
		chatReq.Tools = append(chatReq.Tools, domain.CanonicalTool{
			Type:         "function",
			CacheControl: t.CacheControl,
			Function: domain.CanonicalFunction{
				Name:        t.Name,
				Description: t.Description,
				Parameters:  t.InputSchema,
			},
		})
	}
	prc, _, err := s.evaluateChatInputGuardrails(r.Context(), w, r, idCtx, &chatReq, "messages")
	if err != nil {
		httpx.WriteAnthropicHTTPError(w, err)
		return
	}

	// 3. Rate Limiting Quota
	msgUser := strings.TrimSpace(payload.User)
	if msgUser == "" && payload.Metadata != nil {
		msgUser = strings.TrimSpace(payload.Metadata["user_id"])
	}
	chatReq.User = msgUser
	chatReq.Metadata = payload.Metadata
	qCtx, _, qErr := withRequestQuotaState(r.Context(), r, idCtx, msgUser, payload.Metadata, chatReq.GoRouteExtensions)
	if qErr != nil {
		httpx.WriteAnthropicHTTPError(w, qErr)
		return
	}
	r = r.WithContext(qCtx)
	estTokens := ratelimit.EstimateRequestTokens(&chatReq)
	budgetInputTokens := estTokens
	if s.requestHasBudget(r.Context(), idCtx, chatReq.Model) {
		if encoded, encodeErr := json.Marshal(chatReq); encodeErr != nil {
			httpx.WriteAnthropicHTTPError(w, &domain.GatewayError{StatusCode: http.StatusServiceUnavailable, Type: domain.ErrorTypeBudgetExceeded, Code: errCodeBudgetEstimateUnavailable, Message: errMsgBudgetEstimateUnavailable})
			return
		} else if len(encoded) > budgetInputTokens {
			budgetInputTokens = len(encoded)
		}
	}
	origRequestedModel := chatReq.Model
	acq, err := s.acquireQuotaWithBudgetPolicy(r.Context(), idCtx, chatReq.Model, estTokens, budgetInputTokens, payload.MaxTokens, reqID)
	if err != nil {
		s.collector.Record(admissionFailureObservation(err))
		httpx.WriteAnthropicHTTPError(w, err)
		return
	}
	if acq.FallbackApplied && acq.EffectiveModel != "" {
		chatReq.Model = acq.EffectiveModel
	}
	applyBudgetPolicyHeaders(w, origRequestedModel, acq)
	releaseQuota := acq.ReleaseQuota
	releaseUsage := acq.ReleaseUsage
	cancelQuota := acq.CancelQuota

	// 4. Dispatch Execution
	if payload.Stream {
		s.streamAnthropicMessages(w, r, idCtx, prc, &chatReq, estTokens, releaseQuota, releaseUsage, cancelQuota, traceID, reqID)
		return
	}
	quotaSettlement := &postDispatchSettlement{
		IDCtx:          idCtx,
		ReqID:          reqID,
		TraceID:        traceID,
		Endpoint:       r.URL.Path,
		Modality:       domain.ModalityChat,
		RequestedModel: origRequestedModel,
		EstTokens:      estTokens,
		IsStream:       false,
		ReqCtx:         r.Context(),
		ReleaseQuota:   releaseQuota,
		ReleaseUsage:   releaseUsage,
		CancelQuota:    cancelQuota,
	}
	defer s.settleQuotaOnReturn(quotaSettlement)

	cacheSpanCtx, cacheSpan := observability.StartCacheLookupSpan(r.Context(), s.tracer, s.respCache.Type(), chatReq.Model)
	cacheLookup := s.respCache.LookupChatWithPrincipal(cacheSpanCtx, cachePrincipalScope(idCtx), s.chatCacheModelScope(idCtx, chatReq.Model), &chatReq, requestCacheOptions(r))
	observability.FinishCacheLookupSpan(cacheSpan, cacheLookup.Hit, cacheLookup.CacheType, cacheLookup.Similarity, nil)
	if cacheLookup.Eligible {
		if cacheLookup.Hit && cacheLookup.Response != nil {
			cachedResp := cacheLookup.Response
			_, sanitizeErr := s.evaluateChatOutputGuardrails(r.Context(), w, prc, cachedResp, "messages")
			if sanitizeErr != nil {
				quotaSettlement.ActualTokensReconciled = true
				releaseQuota(0, -2)
				httpx.WriteAnthropicHTTPError(w, sanitizeErr)
				return
			}
			quotaSettlement.ActualTokensReconciled = true
			releaseQuota(0, -2)
			s.collector.Record(observability.RequestObservation{
				Provider:   string(cachedResp.Provider),
				Model:      cachedResp.Model,
				StatusCode: http.StatusOK,
				CacheHit:   true,
			})
			logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
				Model:            cachedResp.Model,
				Provider:         string(cachedResp.Provider),
				PromptTokens:     cachedResp.Usage.PromptTokens,
				CompletionTokens: cachedResp.Usage.CompletionTokens,
				CostMicros:       0,
				CacheHit:         true,
			})
			w.Header().Set("X-Gateway-Provider", string(cachedResp.Provider))
			w.Header().Set("X-Gateway-Model", cachedResp.Model)
			w.Header().Set("X-Gateway-Cost-Micros", "0")
			setCacheHitHeaders(w, cacheLookup.CacheType, cacheLookup.Similarity)
			w.Header().Set("Content-Type", "application/json")
			if !s.recordCacheHitSpendAudit(w, r, idCtx, "/v1/messages", domain.ModalityChat, origRequestedModel, reqID, traceID, cachedResp.Provider, cachedResp.Model, cachedResp.Usage) {
				return
			}
			_ = json.NewEncoder(w).Encode(toAnthropicResponse(cachedResp, reqID))
			return
		}
		w.Header().Set("X-Gateway-Cache", "MISS")
	}

	upstreamCtx := quotaSettlement.TrackDispatch(r.Context())
	runUpstream := func() (*domain.CanonicalChatResponse, *router.ExecutionMeta, error) {
		return s.reliability.ExecuteChat(upstreamCtx, idCtx, &chatReq)
	}
	var resp *domain.CanonicalChatResponse
	var meta *router.ExecutionMeta
	coalesced := false
	if cacheLookup.Eligible && cacheLookup.CoalesceKey() != "" && len(chatReq.Tools) == 0 && chatReq.ToolChoice == nil {
		type messageMissResult struct {
			resp *domain.CanonicalChatResponse
			meta *router.ExecutionMeta
		}
		got, shared, coalesceErr := cache.Coalesce(s.respCache, cacheLookup.CoalesceKey(), func() (messageMissResult, error) {
			rr, mm, ee := runUpstream()
			return messageMissResult{resp: rr, meta: mm}, ee
		})
		resp, meta, err = got.resp, got.meta, coalesceErr
		coalesced = shared
	} else {
		resp, meta, err = runUpstream()
	}
	quotaSettlement.Meta = meta
	quotaSettlement.DispatchErr = err
	if err != nil {
		s.collector.Record(observability.RequestObservation{StatusCode: http.StatusBadGateway})
		s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
		httpx.WriteAnthropicHTTPError(w, err)
		return
	}

	if coalesced && resp != nil {
		_, sanitizeErr := s.evaluateChatOutputGuardrails(r.Context(), w, prc, resp, "messages")
		quotaSettlement.ActualTokensReconciled = true
		releaseQuota(0, -2)
		if sanitizeErr != nil {
			httpx.WriteAnthropicHTTPError(w, sanitizeErr)
			return
		}
		s.collector.Record(observability.RequestObservation{
			Provider:   string(resp.Provider),
			Model:      resp.Model,
			StatusCode: http.StatusOK,
			CacheHit:   true,
		})
		logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
			Model:            resp.Model,
			Provider:         string(resp.Provider),
			PromptTokens:     resp.Usage.PromptTokens,
			CompletionTokens: resp.Usage.CompletionTokens,
			CostMicros:       0,
			CacheHit:         true,
		})
		w.Header().Set("X-Gateway-Provider", string(resp.Provider))
		w.Header().Set("X-Gateway-Model", resp.Model)
		w.Header().Set("X-Gateway-Cost-Micros", "0")
		setCacheHitHeaders(w, cache.CacheHitTypeExact, 0)
		w.Header().Set("Content-Type", "application/json")
		if !s.recordCacheHitSpendAudit(w, r, idCtx, "/v1/messages", domain.ModalityChat, origRequestedModel, reqID, traceID, resp.Provider, resp.Model, resp.Usage) {
			return
		}
		_ = json.NewEncoder(w).Encode(toAnthropicResponse(resp, reqID))
		return
	}
	var gm *domain.GlobalModel
	var depID, depName string
	var pricingVer int
	if meta != nil && meta.WinningDeployment != nil {
		depID = meta.WinningDeployment.ID
		depName = meta.WinningDeployment.DeploymentName
		gm = meta.WinningDeployment.GlobalModel
		if gm != nil {
			pricingVer = gm.PricingVersion
		}
	}

	costMicros := finops.CalculateCostMicros(gm, resp.Usage)
	extraAttempts := aggregateAdditionalBillableAttempts(meta)
	totalCostMicros := costMicros + extraAttempts.CostMicros
	pricingStatus := domain.ResolvePricingStatus(gm)

	quotaSettlement.ActualTokensReconciled = true
	if releaseUsage != nil {
		releaseUsage(resp.Usage.PromptTokens+extraAttempts.PromptTokens, resp.Usage.CompletionTokens+extraAttempts.CompletionTokens, totalCostMicros)
	} else {
		releaseQuota(resp.Usage.TotalTokens+extraAttempts.TotalTokens, -2)
	}
	if _, sanitizeErr := s.evaluateChatOutputGuardrails(r.Context(), w, prc, resp, "messages"); sanitizeErr != nil {
		httpx.WriteAnthropicHTTPError(w, sanitizeErr)
		return
	}

	s.collector.Record(observability.RequestObservation{
		Provider:         string(resp.Provider),
		DeploymentID:     depID,
		DeploymentName:   depName,
		Model:            resp.Model,
		StatusCode:       http.StatusOK,
		LatencyMs:        meta.LatencyMs,
		RoutingMicros:    meta.RoutingMicros,
		PromptTokens:     resp.Usage.PromptTokens,
		CompletionTokens: resp.Usage.CompletionTokens,
		CostMicros:       costMicros,
	})
	logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
		Model:            resp.Model,
		Provider:         string(resp.Provider),
		PromptTokens:     resp.Usage.PromptTokens,
		CompletionTokens: resp.Usage.CompletionTokens,
		CostMicros:       costMicros,
		CacheHit:         false,
	})

	w.Header().Set("X-Gateway-Provider", string(resp.Provider))
	w.Header().Set("X-Gateway-Model", resp.Model)
	w.Header().Set("X-Gateway-Cost-Micros", strconv.FormatInt(totalCostMicros, 10))
	w.Header().Set("X-Gateway-Pricing-Status", string(pricingStatus))
	s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
	w.Header().Set("Content-Type", "application/json")

	// Convert CanonicalChatResponse to Anthropic JSON response
	anthropicResp := toAnthropicResponse(resp, reqID)

	var provenance string
	if gm != nil {
		provenance = gm.PricingProvenanceSource
	}

	if !s.persistSpendEvent(w, r, domain.SpendEvent{
		RequestID:               reqID,
		TraceID:                 traceID,
		OrgID:                   idCtx.OrgID,
		TeamID:                  idCtx.TeamID,
		UserID:                  idCtx.UserID,
		VirtualKeyID:            idCtx.VirtualKeyID,
		Endpoint:                r.URL.Path,
		RequestedModel:          payload.Model,
		ResolvedModel:           resp.Model,
		Provider:                resp.Provider,
		DeploymentID:            depID,
		PricingVersion:          pricingVer,
		PricingStatus:           pricingStatus,
		PricingProvenanceSource: provenance,
		Usage:                   resp.Usage,
		CostMicros:              costMicros,
		LatencyMs:               meta.LatencyMs,
		StatusCode:              http.StatusOK,
		Modality:                domain.ModalityChat,
		CreatedAt:               time.Now().UTC(),
	}) {
		return
	}
	if err := s.persistAdditionalBillableAttempts(r.Context(), idCtx, reqID, traceID, r.URL.Path, domain.ModalityChat, payload.Model, false, extraAttempts); err != nil {
		httpx.WriteAnthropicHTTPError(w, &domain.GatewayError{StatusCode: http.StatusServiceUnavailable, Type: domain.ErrorTypeServer, Code: errCodeSpendPersistenceUnavailable, Message: errMsgSpendPersistenceUnavailable})
		return
	}
	// Publish only after durable spend persistence so unbilled responses are never cached.
	if cacheLookup.Eligible {
		s.respCache.StoreChat(r.Context(), cacheLookup, idCtx.OrgID, resp)
	}
	_ = json.NewEncoder(w).Encode(anthropicResp)

	logger.InfoContext(r.Context(), "Anthropic Messages request completed",
		slog.String("component", "messages_bridge"),
		slog.String("request_id", reqID),
		slog.String("provider", string(resp.Provider)),
		slog.String("model", resp.Model),
		slog.Int("prompt_tokens", resp.Usage.PromptTokens),
		slog.Int("completion_tokens", resp.Usage.CompletionTokens),
		slog.Int64("cost_micros", costMicros),
		slog.Int64("latency_ms", meta.LatencyMs),
	)
}

func (s *GatewayServer) streamAnthropicMessages(
	w http.ResponseWriter,
	r *http.Request,
	idCtx *domain.IdentityContext,
	prc guardrails.PipelineRequestContext,
	chatReq *domain.CanonicalChatRequest,
	estTokens int,
	releaseQuota func(int, int64),
	releaseUsage func(int, int, int64),
	cancelQuota func(),
	traceID, reqID string,
) {
	quotaSettlement := &postDispatchSettlement{
		IDCtx:          idCtx,
		ReqID:          reqID,
		TraceID:        traceID,
		Endpoint:       r.URL.Path,
		Modality:       domain.ModalityChat,
		RequestedModel: chatReq.Model,
		EstTokens:      estTokens,
		IsStream:       true,
		ReqCtx:         r.Context(),
		ReleaseQuota:   releaseQuota,
		ReleaseUsage:   releaseUsage,
		CancelQuota:    cancelQuota,
	}
	defer s.settleQuotaOnReturn(quotaSettlement)

	streamSession, sessionErr := s.newStreamGuardrailSession(r.Context(), prc)
	if sessionErr != nil {
		httpx.WriteAnthropicHTTPError(w, sessionErr)
		return
	}
	defer streamSession.Close()

	w = newProgressDeadlineWriter(w, s.streamWriteTimeout())
	flusher, ok := w.(http.Flusher)
	if !ok {
		httpx.WriteAnthropicHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "streaming_not_supported",
			Message:    "ResponseWriter does not support SSE flushing",
		})
		return
	}
	accounting, accErr := s.requireStreamAccounting(r.Context(), idCtx, reqID, r.URL.Path, chatReq.Model, estTokens)
	if accErr != nil {
		httpx.WriteAnthropicHTTPError(w, accErr)
		return
	}
	quotaSettlement.StreamAccounting = accounting

	sseWriter := &anthropicSSEBlockWriter{
		w:             w,
		flusher:       flusher,
		streamSession: streamSession,
		reqID:         reqID,
		model:         chatReq.Model,
		estTokens:     estTokens,
	}

	var outputTokens int
	var winningDep *domain.Deployment

	emitDelta := func(txt string) error {
		if txt == "" {
			return nil
		}
		outputTokens++
		return sseWriter.emitText(txt)
	}
	emitThinkingDelta := func(txt string) error {
		if txt == "" {
			return nil
		}
		outputTokens++
		return sseWriter.emitThinking(txt)
	}

	onChunk := func(chunk *domain.CanonicalStreamChunk) error {
		if chunk == nil {
			return nil
		}
		quotaSettlement.RecordOutputChunk(chunk)
		c := cloneSingleStreamChunk(*chunk)
		for i := range c.Choices {
			ch := &c.Choices[i]
			if ch.Delta.ReasoningContent != "" {
				txt, procErr := streamSession.ProcessField(r.Context(), ch.Index, streamFieldReasoning, -1, ch.Delta.ReasoningContent)
				if procErr != nil {
					return procErr
				}
				if txt != "" {
					if emitErr := emitThinkingDelta(txt); emitErr != nil {
						return emitErr
					}
				}
			}
			if ch.Delta.Content != "" {
				txt, procErr := streamSession.ProcessField(r.Context(), ch.Index, streamFieldContent, -1, ch.Delta.Content)
				if procErr != nil {
					return procErr
				}
				ch.Delta.Content = txt
				if txt != "" {
					if emitErr := emitDelta(txt); emitErr != nil {
						return emitErr
					}
				}
			}
			for j, tc := range ch.Delta.ToolCalls {
				tcIdx := j
				if tc.Index != nil {
					tcIdx = *tc.Index
				}
				if tc.Function.Arguments != "" {
					if _, procErr := streamSession.ProcessField(r.Context(), ch.Index, streamFieldToolArgs, tcIdx, tc.Function.Arguments); procErr != nil {
						return procErr
					}
				}
			}
		}
		return nil
	}

	streamStarted := time.Now()
	upstreamCtx := attachStreamDroppedParamsObserver(r.Context(), w, streamSession.SSEStarted)
	upstreamCtx = quotaSettlement.TrackDispatch(upstreamCtx)
	usage, meta, err := s.reliability.ExecuteStream(upstreamCtx, idCtx, chatReq, onChunk, func(dep *domain.Deployment) {
		winningDep = dep
		quotaSettlement.SelectedDep = dep
		accounting.Select(dep)
		setPreStreamSelectedHeaders(w, dep, streamSession.SSEStarted())
	})
	flushDeltas, flushErr := streamSession.FlushAll(r.Context(), err)
	if err == nil && flushErr != nil {
		err = flushErr
	}
	quotaSettlement.Meta = meta
	quotaSettlement.DispatchErr = err
	var streamTTFT time.Duration
	if meta != nil && meta.TTFTMs > 0 {
		streamTTFT = time.Duration(meta.TTFTMs) * time.Millisecond
	}
	s.collector.RecordStream(time.Since(streamStarted), streamTTFT, err != nil)
	s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)

	if err != nil {
		isBlocked := streamSession.Blocked()
		errType := "api_error"
		errCode := "stream_error"
		statusCode := http.StatusBadGateway
		if gwErr, ok := errors.AsType[*domain.GatewayError](err); ok {
			if gwErr.Code != "" {
				errCode = gwErr.Code
			}
			if gwErr.StatusCode > 0 {
				statusCode = gwErr.StatusCode
			}
		}
		if isBlocked {
			errType = "guardrail_blocked"
			errCode = "guardrail_blocked"
		}
		s.collector.Record(observability.RequestObservation{
			Model:             chatReq.Model,
			StatusCode:        statusCode,
			GuardrailBlocked:  isBlocked,
			GuardrailRedacted: streamSession.Redacted(),
		})
		if !streamSession.SSEStarted() {
			httpx.WriteAnthropicHTTPError(w, err)
			return
		}
		errBytes, _ := json.Marshal(map[string]any{
			"type": "error",
			"error": map[string]string{
				"type":    errType,
				"code":    errCode,
				"message": err.Error(),
			},
		})
		_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n", string(errBytes))
		flusher.Flush()
		return
	}
	if err := sseWriter.startMessage(); err != nil {
		return
	}
	for _, fd := range flushDeltas {
		if fd.Field == streamFieldReasoning && fd.Text != "" {
			if emitErr := emitThinkingDelta(fd.Text); emitErr != nil {
				return
			}
		}
		if fd.Field == streamFieldContent && fd.Text != "" {
			if emitErr := emitDelta(fd.Text); emitErr != nil {
				return
			}
		}
	}

	finalUsage := resolveAnthropicStreamUsage(usage, estTokens, outputTokens)
	totalTokens := finalUsage.TotalTokens
	var gm *domain.GlobalModel
	var depID string
	var provider domain.ProviderType
	var pricingVer int
	resolvedModel := chatReq.Model
	if chatReq.ResolvedModel != "" {
		resolvedModel = chatReq.ResolvedModel
	}
	var latMs int64
	if winningDep == nil && meta != nil && meta.WinningDeployment != nil {
		winningDep = meta.WinningDeployment
	}
	if winningDep != nil {
		depID = winningDep.ID
		gm = winningDep.GlobalModel
		if gm != nil {
			provider = gm.Provider
			pricingVer = gm.PricingVersion
			if gm.ModelName != "" {
				resolvedModel = gm.ModelName
			}
		}
	}
	if meta != nil {
		latMs = meta.LatencyMs
	}
	costMicros := finops.CalculateCostMicros(gm, finalUsage)
	extraAttempts := aggregateAdditionalBillableAttempts(meta)
	totalCostMicros := costMicros + extraAttempts.CostMicros
	settlement, settleErr := accounting.Finish(&finalUsage, meta, http.StatusOK, nil)
	if settleErr != nil {
		_, _ = fmt.Fprintf(w, "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"server_error\",\"message\":\"unable to persist request accounting\"}}\n\n")
		flusher.Flush()
		return
	}
	quotaSettlement.ActualTokensReconciled = true
	if releaseUsage != nil {
		releaseUsage(finalUsage.PromptTokens+extraAttempts.PromptTokens, finalUsage.CompletionTokens+extraAttempts.CompletionTokens, totalCostMicros)
	} else {
		releaseQuota(totalTokens+extraAttempts.TotalTokens, -2)
	}
	logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
		Model:            resolvedModel,
		Provider:         string(provider),
		PromptTokens:     finalUsage.PromptTokens,
		CompletionTokens: finalUsage.CompletionTokens,
		CostMicros:       costMicros,
		CacheHit:         false,
	})

	var msgProvenance string
	if gm != nil {
		msgProvenance = gm.PricingProvenanceSource
	}
	if s.spendWorker != nil {
		settleEvent := s.enrichSpendEvent(r.Context(), domain.SpendEvent{
			RequestID:               reqID,
			TraceID:                 traceID,
			OrgID:                   idCtx.OrgID,
			TeamID:                  idCtx.TeamID,
			UserID:                  idCtx.UserID,
			VirtualKeyID:            idCtx.VirtualKeyID,
			Endpoint:                r.URL.Path,
			RequestedModel:          chatReq.Model,
			ResolvedModel:           resolvedModel,
			Provider:                provider,
			DeploymentID:            depID,
			PricingVersion:          pricingVer,
			PricingStatus:           domain.ResolvePricingStatus(gm),
			PricingProvenanceSource: msgProvenance,
			Usage:                   finalUsage,
			CostMicros:              costMicros,
			LatencyMs:               latMs,
			StatusCode:              http.StatusOK,
			CacheHit:                false,
			IsStream:                true,
			Modality:                domain.ModalityChat,
			CreatedAt:               time.Now().UTC(),
		})
		if err := s.recordStreamSettlement(r.Context(), settlement, settleEvent); err != nil {
			_, _ = fmt.Fprintf(w, "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"server_error\",\"message\":\"unable to persist request accounting\"}}\n\n")
			flusher.Flush()
			return
		}
	}
	_ = s.persistAdditionalBillableAttempts(r.Context(), idCtx, reqID, traceID, r.URL.Path, domain.ModalityChat, chatReq.Model, true, extraAttempts)
	sseWriter.finishStream(finalUsage)
}

func parseCacheControlBlock(block map[string]any) *domain.CacheControl {
	raw, ok := block["cache_control"].(map[string]any)
	if !ok {
		return nil
	}
	ccType, _ := raw["type"].(string)
	if ccType == "" {
		return nil
	}
	ttl, _ := raw["ttl"].(string)
	return &domain.CacheControl{Type: ccType, TTL: ttl}
}

func parseAnthropicSystem(sys any) string {
	txt, _ := parseAnthropicSystemWithCache(sys)
	return txt
}

func parseAnthropicSystemWithCache(sys any) (string, *domain.CacheControl) {
	switch v := sys.(type) {
	case string:
		return v, nil
	case []any:
		var sb strings.Builder
		var lastCC *domain.CacheControl
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				if t, ok := m["text"].(string); ok {
					if sb.Len() > 0 {
						sb.WriteString("\n\n")
					}
					sb.WriteString(t)
				}
				if cc := parseCacheControlBlock(m); cc != nil {
					lastCC = cc
				}
			}
		}
		return sb.String(), lastCC
	default:
		return "", nil
	}
}

func parseAnthropicMessage(m anthropicMsg) []domain.CanonicalMessage {
	switch v := m.Content.(type) {
	case string:
		return []domain.CanonicalMessage{{
			Role:    m.Role,
			Content: v,
		}}
	case []any:
		var textParts []string
		var parts []domain.ContentPart
		var toolCalls []domain.CanonicalToolCall
		var separateToolResults []domain.CanonicalMessage
		var msgCC *domain.CacheControl

		for _, item := range v {
			block, ok := item.(map[string]any)
			if !ok {
				continue
			}
			cc := parseCacheControlBlock(block)
			if cc != nil {
				msgCC = cc
			}
			blockType, _ := block["type"].(string)
			switch blockType {
			case "text":
				if txt, ok := block["text"].(string); ok {
					textParts = append(textParts, txt)
					parts = append(parts, domain.ContentPart{Type: "text", Text: txt, CacheControl: cc})
				}
			case "image":
				if src, ok := block["source"].(map[string]any); ok {
					srcType, _ := src["type"].(string)
					if srcType == "url" {
						if u, _ := src["url"].(string); u != "" {
							parts = append(parts, domain.ContentPart{
								Type:         "image_url",
								ImageURL:     &domain.ImageURL{URL: u},
								CacheControl: cc,
							})
						}
					} else {
						mediaType, _ := src["media_type"].(string)
						data, _ := src["data"].(string)
						url := fmt.Sprintf("data:%s;base64,%s", mediaType, data)
						parts = append(parts, domain.ContentPart{
							Type:         "image_url",
							ImageURL:     &domain.ImageURL{URL: url},
							CacheControl: cc,
						})
					}
				}
			case "document":
				if src, ok := block["source"].(map[string]any); ok {
					srcType, _ := src["type"].(string)
					mediaType, _ := src["media_type"].(string)
					if mediaType == "" {
						mediaType = "application/pdf"
					}
					doc := &domain.DocumentPart{MimeType: mediaType}
					if srcType == "url" {
						doc.URL, _ = src["url"].(string)
					} else {
						doc.Data, _ = src["data"].(string)
					}
					if doc.Data != "" || doc.URL != "" {
						parts = append(parts, domain.ContentPart{
							Type:         "document",
							Document:     doc,
							CacheControl: cc,
						})
					}
				}
			case "tool_use":
				callID, _ := block["id"].(string)
				name, _ := block["name"].(string)
				input := block["input"]
				argBytes, _ := json.Marshal(input)
				toolCalls = append(toolCalls, domain.CanonicalToolCall{
					ID:   callID,
					Type: "function",
					Function: domain.CanonicalFunctionCall{
						Name:      name,
						Arguments: string(argBytes),
					},
				})
			case "tool_result":
				toolUseID, _ := block["tool_use_id"].(string)
				content := block["content"]
				contentStr := ""
				switch cv := content.(type) {
				case string:
					contentStr = cv
				default:
					b, _ := json.Marshal(cv)
					contentStr = string(b)
				}
				separateToolResults = append(separateToolResults, domain.CanonicalMessage{
					Role:         "tool",
					ToolCallID:   toolUseID,
					Content:      contentStr,
					CacheControl: cc,
				})
			}
		}

		var out []domain.CanonicalMessage
		if len(separateToolResults) > 0 {
			out = append(out, separateToolResults...)
		}
		if len(textParts) > 0 || len(parts) > 0 || len(toolCalls) > 0 {
			out = append(out, domain.CanonicalMessage{
				Role:         m.Role,
				Content:      strings.Join(textParts, "\n\n"),
				Parts:        parts,
				ToolCalls:    toolCalls,
				CacheControl: msgCC,
			})
		}
		return out
	default:
		return nil
	}
}

const (
	anthropicBlockTypeThinking = "thinking"
	anthropicJSONFieldDelta    = "delta"
)

func toAnthropicResponse(resp *domain.CanonicalChatResponse, _ string) map[string]any {
	contentBlocks := make([]map[string]any, 0)
	stopReason := "end_turn"

	if len(resp.Choices) > 0 {
		choice := resp.Choices[0]
		if choice.Message.ReasoningContent != "" {
			contentBlocks = append(contentBlocks, map[string]any{
				"type":                     anthropicBlockTypeThinking,
				anthropicBlockTypeThinking: choice.Message.ReasoningContent,
			})
		}
		if choice.Message.Content != "" {
			contentBlocks = append(contentBlocks, map[string]any{
				"type": "text",
				"text": choice.Message.Content,
			})
		}
		for _, tc := range choice.Message.ToolCalls {
			var inputMap map[string]any
			_ = json.Unmarshal([]byte(tc.Function.Arguments), &inputMap)
			if inputMap == nil {
				inputMap = map[string]any{}
			}
			contentBlocks = append(contentBlocks, map[string]any{
				"type":  "tool_use",
				"id":    tc.ID,
				"name":  tc.Function.Name,
				"input": inputMap,
			})
			stopReason = "tool_use"
		}
		switch choice.FinishReason {
		case "length":
			stopReason = "max_tokens"
		case "tool_calls":
			stopReason = "tool_use"
		case "content_filter":
			stopReason = "stop_sequence"
		}
	}

	return map[string]any{
		"id":            "msg_" + strings.TrimPrefix(resp.ID, "chatcmpl-"),
		"type":          "message",
		"role":          "assistant",
		"model":         resp.Model,
		"content":       contentBlocks,
		"stop_reason":   stopReason,
		"stop_sequence": nil,
		"usage":         buildAnthropicUsageMap(resp.Usage),
	}
}

func buildAnthropicUsageMap(u domain.TokenUsage) map[string]int {
	nonCachedInput := max(u.PromptTokens-u.CachedPromptTokens, 0)
	out := map[string]int{
		"input_tokens":  nonCachedInput,
		"output_tokens": u.CompletionTokens,
	}
	if u.CacheCreationTokens > 0 {
		out["cache_creation_input_tokens"] = u.CacheCreationTokens
	}
	if u.CachedPromptTokens > 0 {
		out["cache_read_input_tokens"] = u.CachedPromptTokens
	}
	return out
}

func mapAnthropicToolChoice(tc any) any {
	m, ok := tc.(map[string]any)
	if !ok {
		return tc
	}
	// Preserve Anthropic-specific options (e.g., disable_parallel_tool_use) verbatim when present.
	if _, hasDisableParallel := m["disable_parallel_tool_use"]; hasDisableParallel {
		return m
	}
	tType, _ := m["type"].(string)
	switch strings.ToLower(strings.TrimSpace(tType)) {
	case "auto":
		return "auto"
	case "any":
		return "required"
	case "none":
		return "none"
	case "tool":
		if name, _ := m["name"].(string); strings.TrimSpace(name) != "" {
			return map[string]any{
				"type":     "function",
				"function": map[string]any{"name": name},
			}
		}
		return m
	default:
		return m
	}
}

func resolveAnthropicMessagesReasoningEffort(thinking, outputConfig map[string]any) string {
	effort := ""
	if outputConfig != nil {
		if raw, ok := outputConfig["effort"].(string); ok {
			effort = strings.ToLower(strings.TrimSpace(raw))
		}
	}
	if thinking == nil {
		return effort
	}
	tType, _ := thinking["type"].(string)
	switch strings.ToLower(strings.TrimSpace(tType)) {
	case "disabled":
		return "none"
	case "adaptive":
		if effort != "" {
			return effort
		}
		return "medium"
	case "enabled":
		if effort != "" {
			return effort
		}
		return mapThinkingBudgetToEffort(thinking["budget_tokens"])
	default:
		return effort
	}
}

func mapThinkingBudgetToEffort(raw any) string {
	var budget int
	switch v := raw.(type) {
	case float64:
		budget = int(v)
	case int:
		budget = v
	case int64:
		budget = int(v)
	case json.Number:
		if parsed, err := v.Int64(); err == nil {
			budget = int(parsed)
		}
	}
	switch {
	case budget <= 0:
		return "medium"
	case budget <= 1024:
		return "minimal"
	case budget <= 2048:
		return "low"
	case budget <= 4096:
		return "medium"
	case budget <= 8192:
		return "high"
	default:
		return "max"
	}
}

func resolveAnthropicStreamUsage(usage *domain.TokenUsage, estTokens, outputTokens int) domain.TokenUsage {
	if usage == nil || (usage.PromptTokens == 0 && usage.CompletionTokens == 0 && usage.CacheCreationTokens == 0 && usage.TotalTokens == 0) {
		return domain.TokenUsage{
			PromptTokens:     estTokens,
			CompletionTokens: outputTokens,
			TotalTokens:      estTokens + outputTokens,
		}
	}
	out := *usage
	if out.PromptTokens == 0 && out.CacheCreationTokens == 0 {
		out.PromptTokens = estTokens
	}
	if out.CompletionTokens == 0 {
		out.CompletionTokens = outputTokens
	}
	sanitized, _ := domain.SanitizeTokenUsage(&out)
	return sanitized
}

type anthropicSSEBlockWriter struct {
	w             http.ResponseWriter
	flusher       http.Flusher
	streamSession *streamGuardrailSession
	reqID         string
	model         string
	estTokens     int
	nextIndex     int
	activeType    string
	activeIndex   int
}

func (bw *anthropicSSEBlockWriter) startMessage() error {
	if bw.streamSession.SSEStarted() {
		return nil
	}
	bw.streamSession.MarkSSEStarted()
	bw.w.Header().Set("Content-Type", "text/event-stream")
	bw.w.Header().Set("Cache-Control", "no-cache")
	bw.w.Header().Set("Connection", "keep-alive")
	bw.w.WriteHeader(http.StatusOK)

	if _, writeErr := fmt.Fprintf(bw.w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":%q,\"type\":\"message\",\"role\":\"assistant\",\"model\":%q,\"content\":[],\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":%d,\"output_tokens\":0}}}\n\n",
		bw.reqID, bw.model, bw.estTokens); writeErr != nil {
		return writeErr
	}
	bw.flusher.Flush()
	return nil
}

func (bw *anthropicSSEBlockWriter) ensureBlock(blockType string) error {
	if err := bw.startMessage(); err != nil {
		return err
	}
	if bw.activeType == blockType {
		return nil
	}
	if bw.activeType != "" {
		if _, err := fmt.Fprintf(bw.w, "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":%d}\n\n", bw.activeIndex); err != nil {
			return err
		}
	}
	bw.activeIndex = bw.nextIndex
	bw.nextIndex++
	bw.activeType = blockType

	blockPayload := map[string]any{"type": "text", "text": ""}
	if blockType == anthropicBlockTypeThinking {
		blockPayload = map[string]any{"type": anthropicBlockTypeThinking, anthropicBlockTypeThinking: ""}
	}
	startBytes, _ := json.Marshal(map[string]any{
		"type":          "content_block_start",
		"index":         bw.activeIndex,
		"content_block": blockPayload,
	})
	if _, err := fmt.Fprintf(bw.w, "event: content_block_start\ndata: %s\n\n", string(startBytes)); err != nil {
		return err
	}
	bw.flusher.Flush()
	return nil
}

func (bw *anthropicSSEBlockWriter) emitThinking(txt string) error {
	return bw.emitBlockDelta(anthropicBlockTypeThinking, "thinking_delta", anthropicBlockTypeThinking, txt)
}

func (bw *anthropicSSEBlockWriter) emitText(txt string) error {
	return bw.emitBlockDelta("text", "text_delta", "text", txt)
}

func (bw *anthropicSSEBlockWriter) emitBlockDelta(blockType, deltaType, fieldKey, txt string) error {
	if txt == "" {
		return nil
	}
	if err := bw.ensureBlock(blockType); err != nil {
		return err
	}
	deltaBytes, _ := json.Marshal(map[string]any{
		"type":  "content_block_delta",
		"index": bw.activeIndex,
		anthropicJSONFieldDelta: map[string]string{
			"type":   deltaType,
			fieldKey: txt,
		},
	})
	if _, err := fmt.Fprintf(bw.w, "event: content_block_delta\ndata: %s\n\n", string(deltaBytes)); err != nil {
		return err
	}
	bw.flusher.Flush()
	return nil
}

func (bw *anthropicSSEBlockWriter) finishStream(finalUsage domain.TokenUsage) {
	if bw.activeType == "" && bw.nextIndex == 0 {
		_ = bw.ensureBlock("text")
	}
	if bw.activeType != "" {
		_, _ = fmt.Fprintf(bw.w, "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":%d}\n\n", bw.activeIndex)
		bw.activeType = ""
	}
	deltaUsage := map[string]int{"output_tokens": finalUsage.CompletionTokens}
	if finalUsage.CacheCreationTokens > 0 {
		deltaUsage["cache_creation_input_tokens"] = finalUsage.CacheCreationTokens
	}
	if finalUsage.CachedPromptTokens > 0 {
		deltaUsage["cache_read_input_tokens"] = finalUsage.CachedPromptTokens
	}
	msgDeltaBytes, _ := json.Marshal(map[string]any{
		"type": "message_delta",
		anthropicJSONFieldDelta: map[string]any{
			"stop_reason":   "end_turn",
			"stop_sequence": nil,
		},
		"usage": deltaUsage,
	})
	_, _ = fmt.Fprintf(bw.w, "event: message_delta\ndata: %s\n\n", string(msgDeltaBytes))
	_, _ = fmt.Fprintf(bw.w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	bw.flusher.Flush()
}
