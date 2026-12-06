package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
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

// handleResponses serves `POST /v1/responses`, `POST /responses`, and `POST /openai/v1/responses`.
// It implements OpenAI's Responses API specification over the unified chat pipeline.
func (s *GatewayServer) handleResponses(w http.ResponseWriter, r *http.Request) {
	idCtx, req, chatReq, respReqID, ok := s.decodeAndBuildResponsesChatRequest(w, r)
	if !ok {
		return
	}

	if gwErr := s.applyChatRoutingHints(r, idCtx, chatReq); gwErr != nil {
		s.collector.Record(admissionFailureObservation(gwErr))
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	prc, _, err := s.evaluateChatInputGuardrails(r.Context(), w, r, idCtx, chatReq, "responses")
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}

	estInputTokens := ratelimit.EstimateRequestTokens(chatReq)
	maxOut := 0
	if req.MaxOutputTokens != nil {
		maxOut = *req.MaxOutputTokens
	}
	qCtx, _, qErr := withRequestQuotaState(r.Context(), r, idCtx, req.User, chatReq.Metadata, chatReq.GoRouteExtensions)
	if qErr != nil {
		httpx.WriteHTTPError(w, qErr)
		return
	}
	r = r.WithContext(qCtx)
	origRequestedModel := chatReq.Model
	acq, quotaErr := s.acquireQuotaWithBudgetPolicy(r.Context(), idCtx, chatReq.Model, estInputTokens, estInputTokens, maxOut, respReqID)
	if quotaErr != nil {
		s.collector.Record(admissionFailureObservation(quotaErr))
		httpx.WriteHTTPError(w, quotaErr)
		return
	}
	if acq.FallbackApplied && acq.EffectiveModel != "" {
		chatReq.Model = acq.EffectiveModel
	}
	applyBudgetPolicyHeaders(w, origRequestedModel, acq)

	quotaSettlement := &postDispatchSettlement{
		idCtx:          idCtx,
		reqID:          respReqID,
		traceID:        observability.TraceFromContext(r.Context()).TraceID,
		endpoint:       "/v1/responses",
		modality:       domain.ModalityResponse,
		requestedModel: origRequestedModel,
		estTokens:      estInputTokens,
		isStream:       req.Stream,
		reqCtx:         r.Context(),
		releaseQuota:   acq.ReleaseQuota,
		releaseUsage:   acq.ReleaseUsage,
		cancelQuota:    acq.CancelQuota,
	}
	defer s.settleQuotaOnReturn(quotaSettlement)

	if !req.Stream {
		s.handleResponsesSync(w, r, idCtx, prc, req, chatReq, quotaSettlement)
		return
	}
	s.handleResponsesStream(w, r, idCtx, prc, req, chatReq, estInputTokens, quotaSettlement)
}

func (s *GatewayServer) decodeAndBuildResponsesChatRequest(w http.ResponseWriter, r *http.Request) (*domain.IdentityContext, domain.CanonicalResponseRequest, *domain.CanonicalChatRequest, string, bool) {
	idCtx := auth.IdentityFromContext(r.Context())
	if idCtx == nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "Missing virtual key identity context",
		})
		return nil, domain.CanonicalResponseRequest{}, nil, "", false
	}

	var wire struct {
		domain.CanonicalResponseRequest
		PreviousResponseID string                    `json:"previous_response_id,omitempty"`
		GoRouteExtensions  *domain.GoRouteExtensions `json:"goroute_extensions,omitempty"`
	}
	if err := decodeSingleJSONValue(http.MaxBytesReader(w, r.Body, 10<<20), &wire, false); err != nil {
		if isMaxBytesError(err) {
			httpx.WriteHTTPError(w, &domain.GatewayError{
				StatusCode: http.StatusRequestEntityTooLarge,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "request_body_too_large",
				Message:    "Response request body exceeds the 10 MiB limit",
			})
			return nil, domain.CanonicalResponseRequest{}, nil, "", false
		}
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_json",
			Message:    fmt.Sprintf("Failed to decode response request: %v", err),
		})
		return nil, domain.CanonicalResponseRequest{}, nil, "", false
	}
	req := wire.CanonicalResponseRequest
	if req.Model == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_required_field",
			Message:    "Field 'model' is required",
		})
		return nil, domain.CanonicalResponseRequest{}, nil, "", false
	}
	if err := s.authorizeInferenceModel(r.Context(), idCtx, req.Model, r.Method, r.URL.Path); err != nil {
		httpx.WriteHTTPError(w, err)
		return nil, domain.CanonicalResponseRequest{}, nil, "", false
	}
	if req.MaxOutputTokens != nil && *req.MaxOutputTokens < 1 {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_max_output_tokens", Message: "max_output_tokens must be greater than zero"})
		return nil, domain.CanonicalResponseRequest{}, nil, "", false
	}

	messages := parseResponsesInputMessages(req.Instructions, req.Input)
	if len(messages) == 0 {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_input",
			Message:    "At least one message or input item is required",
		})
		return nil, domain.CanonicalResponseRequest{}, nil, "", false
	}

	respReqID := gatewayRequestID(r)
	var respMetadata map[string]string
	if len(req.Metadata) > 0 {
		respMetadata = make(map[string]string, len(req.Metadata))
		for k, v := range req.Metadata {
			if sVal, ok := v.(string); ok {
				respMetadata[k] = sVal
			}
		}
	}
	chatReq := &domain.CanonicalChatRequest{
		RequestID:         respReqID,
		Model:             req.Model,
		Messages:          messages,
		Tools:             mapResponsesTools(req.Tools),
		ToolChoice:        mapResponsesToolChoice(req.ToolChoice),
		Stream:            req.Stream,
		Temperature:       req.Temperature,
		MaxTokens:         req.MaxOutputTokens,
		User:              req.User,
		Metadata:          respMetadata,
		GoRouteExtensions: wire.GoRouteExtensions,
	}
	if req.Reasoning != nil && req.Reasoning.Effort != "" {
		chatReq.ReasoningEffort = req.Reasoning.Effort
	}
	if req.Text != nil && req.Text.Format != nil {
		chatReq.ResponseFormat = req.Text.Format
	}
	prevRespID := strings.TrimSpace(wire.PreviousResponseID)
	if prevRespID == "" && req.Metadata != nil {
		if raw, ok := req.Metadata["previous_response_id"].(string); ok {
			prevRespID = strings.TrimSpace(raw)
		}
	}
	if prevRespID == "" {
		prevRespID = strings.TrimSpace(r.Header.Get("X-Gateway-Previous-Response-Id"))
	}
	if prevRespID != "" {
		if chatReq.ExtraParams == nil {
			chatReq.ExtraParams = make(map[string]any)
		}
		chatReq.ExtraParams["previous_response_id"] = prevRespID
	}
	return idCtx, req, chatReq, respReqID, true
}

func (s *GatewayServer) handleResponsesSync(
	w http.ResponseWriter,
	r *http.Request,
	idCtx *domain.IdentityContext,
	prc guardrails.PipelineRequestContext,
	req domain.CanonicalResponseRequest,
	chatReq *domain.CanonicalChatRequest,
	quotaSettlement *postDispatchSettlement,
) {
	cacheSpanCtx, cacheSpan := observability.StartCacheLookupSpan(r.Context(), s.tracer, s.respCache.Type(), chatReq.Model)
	cacheLookup := s.respCache.LookupChatWithPrincipal(cacheSpanCtx, cachePrincipalScope(idCtx), s.chatCacheModelScope(idCtx, chatReq.Model), chatReq, requestCacheOptions(r))
	observability.FinishCacheLookupSpan(cacheSpan, cacheLookup.Hit, cacheLookup.CacheType, cacheLookup.Similarity, nil)
	if cacheLookup.Eligible {
		if cacheLookup.Hit && cacheLookup.Response != nil {
			cachedResp := cacheLookup.Response
			_, sanitizeErr := s.evaluateChatOutputGuardrails(r.Context(), w, prc, cachedResp, "responses")
			if sanitizeErr != nil {
				quotaSettlement.actualTokensReconciled = true
				quotaSettlement.releaseQuota(0, -2)
				httpx.WriteHTTPError(w, sanitizeErr)
				return
			}
			quotaSettlement.actualTokensReconciled = true
			quotaSettlement.releaseQuota(0, -2)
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
			if !s.recordCacheHitSpendAudit(w, r, idCtx, "/v1/responses", domain.ModalityResponse, quotaSettlement.requestedModel, quotaSettlement.reqID, quotaSettlement.traceID, cachedResp.Provider, cachedResp.Model, cachedResp.Usage) {
				return
			}
			_ = json.NewEncoder(w).Encode(buildResponsesOutput(cachedResp))
			return
		}
		w.Header().Set("X-Gateway-Cache", "MISS")
	}

	upstreamCtx := quotaSettlement.trackDispatch(r.Context())
	runUpstream := func() (*domain.CanonicalChatResponse, *router.ExecutionMeta, error) {
		return s.reliability.ExecuteChat(upstreamCtx, idCtx, chatReq)
	}
	var resp *domain.CanonicalChatResponse
	var meta *router.ExecutionMeta
	var err error
	coalesced := false
	if cacheLookup.Eligible && cacheLookup.CoalesceKey() != "" && len(chatReq.Tools) == 0 && chatReq.ToolChoice == nil {
		type responseMissResult struct {
			resp *domain.CanonicalChatResponse
			meta *router.ExecutionMeta
		}
		got, shared, coalesceErr := cache.Coalesce(s.respCache, cacheLookup.CoalesceKey(), func() (responseMissResult, error) {
			rr, mm, ee := runUpstream()
			return responseMissResult{resp: rr, meta: mm}, ee
		})
		resp, meta, err = got.resp, got.meta, coalesceErr
		coalesced = shared
	} else {
		resp, meta, err = runUpstream()
	}
	quotaSettlement.meta = meta
	quotaSettlement.dispatchErr = err
	if err != nil {
		s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
		httpx.WriteHTTPError(w, err)
		return
	}

	if coalesced && resp != nil {
		// Followers settle as $0 cache hits after their own auth/RBAC/quota admission.
		_, sanitizeErr := s.evaluateChatOutputGuardrails(r.Context(), w, prc, resp, "responses")
		quotaSettlement.actualTokensReconciled = true
		quotaSettlement.releaseQuota(0, -2)
		if sanitizeErr != nil {
			httpx.WriteHTTPError(w, sanitizeErr)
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
		if !s.recordCacheHitSpendAudit(w, r, idCtx, "/v1/responses", domain.ModalityResponse, quotaSettlement.requestedModel, quotaSettlement.reqID, quotaSettlement.traceID, resp.Provider, resp.Model, resp.Usage) {
			return
		}
		_ = json.NewEncoder(w).Encode(buildResponsesOutput(resp))
		return
	}

	var gm *domain.GlobalModel
	var depID string
	var pricingVer int
	if meta != nil && meta.WinningDeployment != nil {
		depID = meta.WinningDeployment.ID
		gm = meta.WinningDeployment.GlobalModel
		if gm != nil {
			pricingVer = gm.PricingVersion
		}
	}
	costMicros := finops.CalculateCostMicros(gm, resp.Usage)
	extraAttempts := aggregateAdditionalBillableAttempts(meta)
	totalCostMicros := costMicros + extraAttempts.costMicros

	quotaSettlement.actualTokensReconciled = true
	if quotaSettlement.releaseUsage != nil {
		quotaSettlement.releaseUsage(resp.Usage.PromptTokens+extraAttempts.promptTokens, resp.Usage.CompletionTokens+extraAttempts.completionTokens, totalCostMicros)
	} else {
		quotaSettlement.releaseQuota(resp.Usage.TotalTokens+extraAttempts.totalTokens, -2)
	}
	if _, sanitizeErr := s.evaluateChatOutputGuardrails(r.Context(), w, prc, resp, "responses"); sanitizeErr != nil {
		httpx.WriteHTTPError(w, sanitizeErr)
		return
	}

	out := buildResponsesOutput(resp)
	respID := out.ID
	logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
		Model:            resp.Model,
		Provider:         string(resp.Provider),
		PromptTokens:     resp.Usage.PromptTokens,
		CompletionTokens: resp.Usage.CompletionTokens,
		CostMicros:       costMicros,
		CacheHit:         false,
	})
	if s.affinityStore != nil && respID != "" && depID != "" {
		s.affinityStore.PinAsync(idCtx.OrgID, router.ResponseAffinityKey(idCtx.OrgID, respID), depID, s.affinityStore.DefaultTTL())
	}
	var provenance string
	if gm != nil {
		provenance = gm.PricingProvenanceSource
	}
	pricingStatus := domain.ResolvePricingStatus(gm)
	if !s.persistSpendEvent(w, r, domain.SpendEvent{
		RequestID:               quotaSettlement.reqID,
		SessionID:               respID,
		OrgID:                   idCtx.OrgID,
		TeamID:                  idCtx.TeamID,
		UserID:                  idCtx.UserID,
		VirtualKeyID:            idCtx.VirtualKeyID,
		Endpoint:                "/v1/responses",
		Modality:                domain.ModalityResponse,
		RequestedModel:          req.Model,
		ResolvedModel:           resp.Model,
		Provider:                resp.Provider,
		DeploymentID:            depID,
		PricingVersion:          pricingVer,
		PricingStatus:           pricingStatus,
		PricingProvenanceSource: provenance,
		Usage:                   resp.Usage,
		CostMicros:              costMicros,
		StatusCode:              http.StatusOK,
		CreatedAt:               time.Now().UTC(),
	}) {
		return
	}
	if err := s.persistAdditionalBillableAttempts(r.Context(), idCtx, quotaSettlement.reqID, "", "/v1/responses", domain.ModalityResponse, req.Model, false, extraAttempts); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusServiceUnavailable, Type: domain.ErrorTypeServer, Code: errCodeSpendPersistenceUnavailable, Message: errMsgSpendPersistenceUnavailable})
		return
	}
	// Publish only after durable spend persistence so unbilled responses are never cached.
	if cacheLookup.Eligible {
		s.respCache.StoreChat(r.Context(), cacheLookup, idCtx.OrgID, resp)
	}

	if resp.Provider != "" {
		w.Header().Set("X-Gateway-Provider", string(resp.Provider))
	}
	w.Header().Set("X-Gateway-Pricing-Status", string(pricingStatus))
	if resp.Model != "" {
		w.Header().Set("X-Gateway-Model", resp.Model)
	}
	w.Header().Set("X-Gateway-Cost-Micros", strconv.FormatInt(costMicros, 10))
	w.Header().Set("X-Gateway-Pricing-Status", string(domain.ResolvePricingStatus(gm)))
	s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *GatewayServer) handleResponsesStream(
	w http.ResponseWriter,
	r *http.Request,
	idCtx *domain.IdentityContext,
	prc guardrails.PipelineRequestContext,
	req domain.CanonicalResponseRequest,
	chatReq *domain.CanonicalChatRequest,
	estInputTokens int,
	quotaSettlement *postDispatchSettlement,
) {
	w = newProgressDeadlineWriter(w, s.streamWriteTimeout())
	flusher, ok := w.(http.Flusher)
	if !ok {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "streaming_unsupported",
			Message:    "Streaming unsupported by HTTP connection",
		})
		return
	}
	streamSession, sessionErr := s.newStreamGuardrailSession(r.Context(), prc)
	if sessionErr != nil {
		httpx.WriteHTTPError(w, sessionErr)
		return
	}
	defer streamSession.Close()

	respID := "resp_" + uuid.NewString()
	accounting, accErr := s.requireStreamAccounting(r.Context(), idCtx, quotaSettlement.reqID, "/v1/responses", req.Model, estInputTokens)
	if accErr != nil {
		httpx.WriteHTTPError(w, accErr)
		return
	}
	quotaSettlement.streamAccounting = accounting
	msgID := "msg_" + uuid.NewString()
	now := time.Now().Unix()

	var b []byte
	maxStreamBytes := s.maxResponseStreamBytes()
	maxToolItems := s.maxResponseToolItems()
	accumulatedBytes := 0
	startSSE := func() error {
		if streamSession.SSEStarted() {
			return nil
		}
		streamSession.MarkSSEStarted()
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")

		initialResp := map[string]any{
			"response": map[string]any{
				"id":         respID,
				"object":     "response",
				"status":     "in_progress",
				"model":      req.Model,
				"created_at": now,
			},
		}
		b, _ = json.Marshal(initialResp)
		if _, writeErr := fmt.Fprintf(w, "event: response.created\ndata: %s\n\n", string(b)); writeErr != nil {
			return writeErr
		}
		flusher.Flush()
		return nil
	}

	fullText := strings.Builder{}
	type streamToolItem struct {
		outputIndex  int
		itemID       string
		callID       string
		name         string
		addedEmitted bool
		args         strings.Builder
	}
	toolItems := make(map[int]*streamToolItem)
	var toolOrder []int
	nextOutputIndex := 0
	msgStarted := false
	msgOutputIndex := 0

	ensureMessageStarted := func() error {
		if msgStarted {
			return nil
		}
		msgStarted = true
		msgOutputIndex = nextOutputIndex
		nextOutputIndex++

		itemAdded := map[string]any{
			"output_index": msgOutputIndex,
			"item": map[string]any{
				"id":      msgID,
				"type":    "message",
				"status":  "in_progress",
				"role":    "assistant",
				"content": []any{},
			},
		}
		ib, _ := json.Marshal(itemAdded)
		if _, writeErr := fmt.Fprintf(w, "event: response.output_item.added\ndata: %s\n\n", string(ib)); writeErr != nil {
			return writeErr
		}

		partAdded := map[string]any{
			"output_index":  msgOutputIndex,
			"content_index": 0,
			"part": map[string]any{
				"type": "output_text",
				"text": "",
			},
		}
		pb, _ := json.Marshal(partAdded)
		if _, writeErr := fmt.Fprintf(w, "event: response.content_part.added\ndata: %s\n\n", string(pb)); writeErr != nil {
			return writeErr
		}
		flusher.Flush()
		return nil
	}

	emitDelta := func(txt string) error {
		if txt == "" {
			return nil
		}
		if err := startSSE(); err != nil {
			return err
		}
		if err := ensureMessageStarted(); err != nil {
			return err
		}
		if accumulatedBytes+len(txt) > maxStreamBytes {
			return responseStreamSizeLimitError(maxStreamBytes)
		}
		accumulatedBytes += len(txt)
		fullText.WriteString(txt)
		deltaEv := map[string]any{
			"output_index":  msgOutputIndex,
			"content_index": 0,
			"delta":         txt,
		}
		db, _ := json.Marshal(deltaEv)
		if _, writeErr := fmt.Fprintf(w, "event: response.output_text.delta\ndata: %s\n\n", string(db)); writeErr != nil {
			return writeErr
		}
		flusher.Flush()
		return nil
	}

	emitToolItemAdded := func(item *streamToolItem) error {
		if item == nil || item.addedEmitted {
			return nil
		}
		item.addedEmitted = true
		if err := startSSE(); err != nil {
			return err
		}
		type fcAddedItem struct {
			ID        string `json:"id"`
			Type      string `json:"type"`
			Status    string `json:"status"`
			CallID    string `json:"call_id"`
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
		}
		fcAdded := struct {
			OutputIndex int         `json:"output_index"`
			Item        fcAddedItem `json:"item"`
		}{
			OutputIndex: item.outputIndex,
			Item: fcAddedItem{
				ID:        item.itemID,
				Type:      "function_call",
				Status:    "in_progress",
				CallID:    item.callID,
				Name:      item.name,
				Arguments: "",
			},
		}
		fb, _ := json.Marshal(fcAdded)
		if _, writeErr := fmt.Fprintf(w, "event: response.output_item.added\ndata: %s\n\n", string(fb)); writeErr != nil {
			return writeErr
		}
		flusher.Flush()
		return nil
	}

	emitToolArgsDelta := func(item *streamToolItem, args string) error {
		if item == nil || args == "" {
			return nil
		}
		if err := emitToolItemAdded(item); err != nil {
			return err
		}
		if accumulatedBytes+len(args) > maxStreamBytes {
			return responseStreamSizeLimitError(maxStreamBytes)
		}
		accumulatedBytes += len(args)
		item.args.WriteString(args)
		argDelta := map[string]any{
			"output_index": item.outputIndex,
			"item_id":      item.itemID,
			"delta":        args,
		}
		ab, _ := json.Marshal(argDelta)
		if _, writeErr := fmt.Fprintf(w, "event: response.function_call_arguments.delta\ndata: %s\n\n", string(ab)); writeErr != nil {
			return writeErr
		}
		flusher.Flush()
		return nil
	}

	onChunk := func(chunk *domain.CanonicalStreamChunk) error {
		if chunk == nil {
			return nil
		}
		quotaSettlement.recordOutputChunk(chunk)
		if len(chunk.Choices) == 0 {
			return nil
		}
		c := cloneSingleStreamChunk(*chunk)
		for i := range c.Choices {
			ch := &c.Choices[i]
			delta := &ch.Delta
			if delta.Content != "" {
				txt, procErr := streamSession.ProcessField(r.Context(), ch.Index, streamFieldContent, -1, delta.Content)
				if procErr != nil {
					return procErr
				}
				delta.Content = txt
				if ch.Index == 0 {
					if emitErr := emitDelta(txt); emitErr != nil {
						return emitErr
					}
				}
			}
			if delta.ReasoningContent != "" {
				if _, procErr := streamSession.ProcessField(r.Context(), ch.Index, streamFieldReasoning, -1, delta.ReasoningContent); procErr != nil {
					return procErr
				}
			}
			for j, tc := range delta.ToolCalls {
				idx := j
				if tc.Index != nil {
					idx = *tc.Index
				}
				processedArgs := tc.Function.Arguments
				if processedArgs != "" {
					var procErr error
					processedArgs, procErr = streamSession.ProcessField(r.Context(), ch.Index, streamFieldToolArgs, idx, processedArgs)
					if procErr != nil {
						return procErr
					}
				}
				if ch.Index != 0 {
					continue
				}
				item, exists := toolItems[idx]
				if !exists {
					if len(toolItems) >= maxToolItems {
						return responseStreamToolItemLimitError(maxToolItems)
					}
					callID := tc.ID
					if callID == "" {
						callID = fmt.Sprintf("call_%s_%d", respID, idx)
					}
					fcID := fmt.Sprintf("fc_%s_%d", respID, idx)
					item = &streamToolItem{
						outputIndex: nextOutputIndex,
						itemID:      fcID,
						callID:      callID,
						name:        tc.Function.Name,
					}
					nextOutputIndex++
					toolItems[idx] = item
					toolOrder = append(toolOrder, idx)
				} else if tc.Function.Name != "" && item.name == "" {
					item.name = tc.Function.Name
				}
				if processedArgs != "" {
					if emitErr := emitToolArgsDelta(item, processedArgs); emitErr != nil {
						return emitErr
					}
				}
			}
		}
		return nil
	}

	onSelected := func(dep *domain.Deployment) {
		quotaSettlement.selectedDep = dep
		accounting.Select(dep)
		setPreStreamSelectedHeaders(w, dep, streamSession.SSEStarted())
	}

	streamStarted := time.Now()
	upstreamCtx := attachStreamDroppedParamsObserver(r.Context(), w, streamSession.SSEStarted)
	upstreamCtx = quotaSettlement.trackDispatch(upstreamCtx)
	usage, meta, err := s.reliability.ExecuteStream(upstreamCtx, idCtx, chatReq, onChunk, onSelected)
	flushDeltas, flushErr := streamSession.FlushAll(r.Context(), err)
	if err == nil && flushErr != nil {
		err = flushErr
	}
	quotaSettlement.meta = meta
	quotaSettlement.dispatchErr = err
	var streamTTFT time.Duration
	if meta != nil && meta.TTFTMs > 0 {
		streamTTFT = time.Duration(meta.TTFTMs) * time.Millisecond
	}
	s.collector.RecordStream(time.Since(streamStarted), streamTTFT, err != nil)
	s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
	if err != nil {
		isBlocked := streamSession.Blocked()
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
			errCode = "guardrail_blocked"
		}
		s.collector.Record(observability.RequestObservation{
			Model:             req.Model,
			StatusCode:        statusCode,
			GuardrailBlocked:  isBlocked,
			GuardrailRedacted: streamSession.Redacted(),
		})
		if !streamSession.SSEStarted() {
			httpx.WriteHTTPError(w, err)
			return
		}
		errEv := map[string]any{
			"error": map[string]any{
				"message": err.Error(),
				"code":    errCode,
			},
		}
		eb, _ := json.Marshal(errEv)
		_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n", string(eb))
		flusher.Flush()
		return
	}
	if err := startSSE(); err != nil {
		return
	}
	for _, fd := range flushDeltas {
		if fd.ChoiceIdx != 0 || fd.Text == "" {
			continue
		}
		switch fd.Field {
		case streamFieldContent:
			if emitErr := emitDelta(fd.Text); emitErr != nil {
				return
			}
		case streamFieldToolArgs:
			if item, ok := toolItems[fd.ToolCallIdx]; ok {
				if emitErr := emitToolArgsDelta(item, fd.Text); emitErr != nil {
					return
				}
			}
		}
	}

	var streamUsage domain.TokenUsage
	if usage != nil {
		streamUsage = *usage
	}
	var gm *domain.GlobalModel
	var depID string
	var provider domain.ProviderType
	var pricingVer int
	resolved := req.Model
	if meta != nil && meta.WinningDeployment != nil {
		depID = meta.WinningDeployment.ID
		gm = meta.WinningDeployment.GlobalModel
		if gm != nil {
			provider = gm.Provider
			pricingVer = gm.PricingVersion
			if gm.ModelName != "" {
				resolved = gm.ModelName
			}
		}
	}
	costMicros := finops.CalculateCostMicros(gm, streamUsage)
	extraAttempts := aggregateAdditionalBillableAttempts(meta)
	totalCostMicros := costMicros + extraAttempts.costMicros
	settlement, settleErr := accounting.Finish(&streamUsage, meta, http.StatusOK, nil)
	if settleErr != nil {
		failure := map[string]any{"error": map[string]any{"code": errCodeSpendPersistenceUnavailable, "message": errMsgSpendPersistenceUnavailable}}
		failedBytes, _ := json.Marshal(failure)
		_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n", string(failedBytes))
		flusher.Flush()
		return
	}
	quotaSettlement.actualTokensReconciled = true
	if quotaSettlement.releaseUsage != nil {
		quotaSettlement.releaseUsage(streamUsage.PromptTokens+extraAttempts.promptTokens, streamUsage.CompletionTokens+extraAttempts.completionTokens, totalCostMicros)
	} else {
		quotaSettlement.releaseQuota(streamUsage.TotalTokens+extraAttempts.totalTokens, -2)
	}
	if s.affinityStore != nil && respID != "" && depID != "" {
		s.affinityStore.PinAsync(idCtx.OrgID, router.ResponseAffinityKey(idCtx.OrgID, respID), depID, s.affinityStore.DefaultTTL())
	}
	logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
		Model:            resolved,
		Provider:         string(provider),
		PromptTokens:     streamUsage.PromptTokens,
		CompletionTokens: streamUsage.CompletionTokens,
		CostMicros:       costMicros,
		CacheHit:         false,
	})
	var streamProvenance string
	if gm != nil {
		streamProvenance = gm.PricingProvenanceSource
	}
	if s.spendWorker != nil {
		settleEvent := s.enrichSpendEvent(r.Context(), domain.SpendEvent{
			RequestID:               quotaSettlement.reqID,
			SessionID:               respID,
			OrgID:                   idCtx.OrgID,
			TeamID:                  idCtx.TeamID,
			UserID:                  idCtx.UserID,
			VirtualKeyID:            idCtx.VirtualKeyID,
			Endpoint:                "/v1/responses",
			Modality:                domain.ModalityResponse,
			RequestedModel:          req.Model,
			ResolvedModel:           resolved,
			Provider:                provider,
			DeploymentID:            depID,
			PricingVersion:          pricingVer,
			PricingStatus:           domain.ResolvePricingStatus(gm),
			PricingProvenanceSource: streamProvenance,
			Usage:                   streamUsage,
			CostMicros:              costMicros,
			StatusCode:              http.StatusOK,
			CacheHit:                false,
			IsStream:                true,
			CreatedAt:               time.Now().UTC(),
		})
		if err := s.recordStreamSettlement(r.Context(), settlement, settleEvent); err != nil {
			failure := map[string]any{"error": map[string]any{"code": errCodeSpendPersistenceUnavailable, "message": errMsgSpendPersistenceUnavailable}}
			failedBytes, _ := json.Marshal(failure)
			_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n", string(failedBytes))
			flusher.Flush()
			return
		}
	}
	_ = s.persistAdditionalBillableAttempts(r.Context(), idCtx, quotaSettlement.reqID, "", "/v1/responses", domain.ModalityResponse, req.Model, true, extraAttempts)

	if !msgStarted && len(toolOrder) == 0 {
		if err := ensureMessageStarted(); err != nil {
			return
		}
	}

	var completedOutput []map[string]any
	setCompletedOutput := func(index int, item map[string]any) {
		for len(completedOutput) <= index {
			completedOutput = append(completedOutput, nil)
		}
		completedOutput[index] = item
	}
	fullTextStr := fullText.String()
	if msgStarted {
		textDone := map[string]any{
			"output_index":  msgOutputIndex,
			"content_index": 0,
			"text":          fullTextStr,
		}
		b, _ = json.Marshal(textDone)
		_, _ = fmt.Fprintf(w, "event: response.output_text.done\ndata: %s\n\n", string(b))
		flusher.Flush()

		msgItem := map[string]any{
			"id":     msgID,
			"type":   "message",
			"status": "completed",
			"role":   "assistant",
			"content": []map[string]any{
				{
					"type": "output_text",
					"text": fullTextStr,
				},
			},
		}
		itemDone := map[string]any{
			"output_index": msgOutputIndex,
			"item":         msgItem,
		}
		b, _ = json.Marshal(itemDone)
		_, _ = fmt.Fprintf(w, "event: response.output_item.done\ndata: %s\n\n", string(b))
		flusher.Flush()
		setCompletedOutput(msgOutputIndex, msgItem)
	}
	for _, idx := range toolOrder {
		item := toolItems[idx]
		if err := emitToolItemAdded(item); err != nil {
			return
		}
		argsStr := item.args.String()
		argDone := map[string]any{
			"output_index": item.outputIndex,
			"item_id":      item.itemID,
			"arguments":    argsStr,
		}
		ab, _ := json.Marshal(argDone)
		_, _ = fmt.Fprintf(w, "event: response.function_call_arguments.done\ndata: %s\n\n", string(ab))

		fcItem := map[string]any{
			"id":        item.itemID,
			"type":      "function_call",
			"status":    "completed",
			"call_id":   item.callID,
			"name":      item.name,
			"arguments": argsStr,
		}
		fcDone := map[string]any{
			"output_index": item.outputIndex,
			"item":         fcItem,
		}
		fb, _ := json.Marshal(fcDone)
		_, _ = fmt.Fprintf(w, "event: response.output_item.done\ndata: %s\n\n", string(fb))
		flusher.Flush()
		setCompletedOutput(item.outputIndex, fcItem)
	}

	compEv := map[string]any{
		"response": map[string]any{
			"id":         respID,
			"object":     "response",
			"status":     "completed",
			"model":      req.Model,
			"created_at": now,
			"output":     completedOutput,
		},
	}
	b, _ = json.Marshal(compEv)
	_, _ = fmt.Fprintf(w, "event: response.completed\ndata: %s\n\n", string(b))
	flusher.Flush()

	_, _ = fmt.Fprintf(w, "event: response.done\ndata: {}\n\n")
	flusher.Flush()
}

func mapResponsesTools(rawTools []any) []domain.CanonicalTool {
	if len(rawTools) == 0 {
		return nil
	}
	tools := make([]domain.CanonicalTool, 0, len(rawTools))
	for _, raw := range rawTools {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		toolType, _ := m["type"].(string)
		if toolType == "" {
			toolType = "function"
		}
		fnMap := m
		if nested, ok := m["function"].(map[string]any); ok {
			fnMap = nested
		}
		name, _ := fnMap["name"].(string)
		if name == "" {
			continue
		}
		desc, _ := fnMap["description"].(string)
		params, _ := fnMap["parameters"].(map[string]any)
		strict, _ := fnMap["strict"].(bool)
		tools = append(tools, domain.CanonicalTool{
			Type: toolType,
			Function: domain.CanonicalFunction{
				Name:        name,
				Description: desc,
				Parameters:  params,
				Strict:      strict,
			},
		})
	}
	return tools
}

func mapResponsesToolChoice(raw any) any {
	if raw == nil {
		return nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return raw
	}
	if _, hasFn := m["function"]; hasFn {
		return m
	}
	if toolType, _ := m["type"].(string); toolType == "function" {
		if name, _ := m["name"].(string); name != "" {
			return map[string]any{
				"type": "function",
				"function": map[string]any{
					"name": name,
				},
			}
		}
	}
	return raw
}

func parseResponsesInputMessages(instructions string, rawInput json.RawMessage) []domain.CanonicalMessage {
	messages := make([]domain.CanonicalMessage, 0)
	if strings.TrimSpace(instructions) != "" {
		messages = append(messages, domain.CanonicalMessage{
			Role:    "system",
			Content: instructions,
		})
	}
	if len(rawInput) == 0 {
		return messages
	}

	var strInput string
	if err := json.Unmarshal(rawInput, &strInput); err == nil {
		return append(messages, domain.CanonicalMessage{
			Role:    "user",
			Content: strInput,
		})
	}

	var rawArray []map[string]any
	if err := json.Unmarshal(rawInput, &rawArray); err == nil {
		for _, it := range rawArray {
			itemType, _ := it["type"].(string)
			switch itemType {
			case "function_call":
				callID, _ := it["call_id"].(string)
				name, _ := it["name"].(string)
				arguments, _ := it["arguments"].(string)
				messages = append(messages, domain.CanonicalMessage{
					Role: "assistant",
					ToolCalls: []domain.CanonicalToolCall{{
						ID:   callID,
						Type: "function",
						Function: domain.CanonicalFunctionCall{
							Name:      name,
							Arguments: arguments,
						},
					}},
				})
				continue
			case "function_call_output":
				callID, _ := it["call_id"].(string)
				output := responseToolOutputText(it["output"])
				messages = append(messages, domain.CanonicalMessage{
					Role:       "tool",
					ToolCallID: callID,
					Content:    output,
				})
				continue
			}
			role, _ := it["role"].(string)
			if role == "" {
				role = "user"
			}
			msg := domain.CanonicalMessage{Role: role}
			if rawToolCalls, ok := it["tool_calls"].([]any); ok {
				for _, rawToolCall := range rawToolCalls {
					call, ok := rawToolCall.(map[string]any)
					if !ok {
						continue
					}
					function, _ := call["function"].(map[string]any)
					name, _ := function["name"].(string)
					arguments, _ := function["arguments"].(string)
					id, _ := call["id"].(string)
					if name == "" {
						continue
					}
					msg.ToolCalls = append(msg.ToolCalls, domain.CanonicalToolCall{
						ID:   id,
						Type: "function",
						Function: domain.CanonicalFunctionCall{
							Name:      name,
							Arguments: arguments,
						},
					})
				}
			}
			switch cv := it["content"].(type) {
			case string:
				msg.Content = cv
			case []any:
				var textSB strings.Builder
				for _, p := range cv {
					pm, ok := p.(map[string]any)
					if !ok {
						continue
					}
					ptype, _ := pm["type"].(string)
					switch ptype {
					case "text", "input_text", "output_text":
						txt, _ := pm["text"].(string)
						textSB.WriteString(txt)
						msg.Parts = append(msg.Parts, domain.ContentPart{Type: "text", Text: txt})
					case "image_url", "input_image":
						var imgURL, detail string
						if iu, ok := pm["image_url"].(map[string]any); ok {
							imgURL, _ = iu["url"].(string)
							detail, _ = iu["detail"].(string)
						} else if u, ok := pm["image_url"].(string); ok {
							imgURL = u
						} else if u, ok := pm["url"].(string); ok {
							imgURL = u
						}
						if imgURL != "" {
							msg.Parts = append(msg.Parts, domain.ContentPart{
								Type:     "image_url",
								ImageURL: &domain.ImageURL{URL: imgURL, Detail: detail},
							})
						}
					case "document", "input_file":
						doc := &domain.DocumentPart{}
						if dm, ok := pm["document"].(map[string]any); ok {
							doc.MimeType, _ = dm["mime_type"].(string)
							doc.Data, _ = dm["data"].(string)
							doc.URL, _ = dm["url"].(string)
							doc.Filename, _ = dm["filename"].(string)
						} else {
							doc.MimeType, _ = pm["mime_type"].(string)
							doc.Data, _ = pm["file_data"].(string)
							doc.URL, _ = pm["file_url"].(string)
							doc.Filename, _ = pm["filename"].(string)
							if doc.MimeType == "" {
								doc.MimeType = "application/pdf"
							}
						}
						if doc.Data != "" || doc.URL != "" {
							msg.Parts = append(msg.Parts, domain.ContentPart{
								Type:     "document",
								Document: doc,
							})
						}
					}
				}
				msg.Content = textSB.String()
			}
			messages = append(messages, msg)
		}
		return messages
	}

	var msgArray []domain.CanonicalMessage
	if err := json.Unmarshal(rawInput, &msgArray); err == nil && len(msgArray) > 0 {
		messages = append(messages, msgArray...)
	}
	return messages
}

func responseToolOutputText(value any) string {
	if text, ok := value.(string); ok {
		return text
	}
	if parts, ok := value.([]any); ok {
		var sb strings.Builder
		for _, rawPart := range parts {
			part, ok := rawPart.(map[string]any)
			if !ok {
				continue
			}
			if text, ok := part["text"].(string); ok {
				sb.WriteString(text)
			}
		}
		if sb.Len() > 0 {
			return sb.String()
		}
	}
	encoded, err := json.Marshal(value)
	if err == nil {
		return string(encoded)
	}
	return ""
}

func buildResponsesOutput(resp *domain.CanonicalChatResponse) *domain.CanonicalResponseOutput {
	respID := "resp_" + uuid.NewString()
	created := resp.Created
	if created == 0 {
		created = time.Now().Unix()
	}

	out := &domain.CanonicalResponseOutput{
		ID:        respID,
		Object:    "response",
		CreatedAt: created,
		Model:     resp.Model,
		Status:    "completed",
		Usage:     &resp.Usage,
		Output:    make([]domain.CanonicalResponseOutputItem, 0),
	}

	for i, choice := range resp.Choices {
		if choice.Message.Content != "" || len(choice.Message.ToolCalls) == 0 {
			itemID := fmt.Sprintf("msg_%s_%d", resp.ID, i)
			out.Output = append(out.Output, domain.CanonicalResponseOutputItem{
				ID:     itemID,
				Type:   "message",
				Status: "completed",
				Role:   choice.Message.Role,
				Content: []domain.CanonicalResponseContentPart{
					{
						Type: "output_text",
						Text: choice.Message.Content,
					},
				},
			})
		}
		for j, tc := range choice.Message.ToolCalls {
			fcID := tc.ID
			if fcID == "" {
				fcID = fmt.Sprintf("fc_%s_%d_%d", resp.ID, i, j)
			}
			out.Output = append(out.Output, domain.CanonicalResponseOutputItem{
				ID:        fcID,
				Type:      "function_call",
				Status:    "completed",
				CallID:    tc.ID,
				Name:      tc.Function.Name,
				Arguments: tc.Function.Arguments,
			})
		}
	}
	return out
}

func (s *GatewayServer) maxResponseStreamBytes() int {
	const defaultMax = 4 * 1024 * 1024
	if s == nil || s.cfg == nil || s.cfg.Server.MaxResponseStreamBytes <= 0 {
		return defaultMax
	}
	if s.cfg.Server.MaxResponseStreamBytes > int64(^uint(0)>>1) {
		return int(^uint(0) >> 1)
	}
	return int(s.cfg.Server.MaxResponseStreamBytes)
}

func (s *GatewayServer) maxResponseToolItems() int {
	const defaultMax = 64
	if s == nil || s.cfg == nil || s.cfg.Server.MaxResponseToolItems <= 0 {
		return defaultMax
	}
	return s.cfg.Server.MaxResponseToolItems
}

func responseStreamSizeLimitError(limit int) *domain.GatewayError {
	return &domain.GatewayError{
		StatusCode: http.StatusRequestEntityTooLarge,
		Type:       domain.ErrorTypeInvalidRequest,
		Code:       "response_size_limit_exceeded",
		Message:    fmt.Sprintf("streamed response exceeds the %d-byte accumulation limit", limit),
	}
}

func responseStreamToolItemLimitError(limit int) *domain.GatewayError {
	return &domain.GatewayError{
		StatusCode: http.StatusRequestEntityTooLarge,
		Type:       domain.ErrorTypeInvalidRequest,
		Code:       "response_size_limit_exceeded",
		Message:    fmt.Sprintf("streamed response exceeds the %d tool-item limit", limit),
	}
}
