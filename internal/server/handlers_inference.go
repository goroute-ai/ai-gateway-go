package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter/sse"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/cache"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

func admissionFailureObservation(err error) observability.RequestObservation {
	statusCode := http.StatusTooManyRequests
	var gatewayErr *domain.GatewayError
	if errors.As(err, &gatewayErr) && gatewayErr.StatusCode >= http.StatusBadRequest {
		statusCode = gatewayErr.StatusCode
	}
	return observability.RequestObservation{
		StatusCode:  statusCode,
		RateLimited: statusCode == http.StatusTooManyRequests,
	}
}

var knownChatRequestFields = map[string]struct{}{
	"request_id":         {},
	"model":              {},
	"resolved_model":     {},
	"messages":           {},
	"tools":              {},
	"tool_choice":        {},
	"temperature":        {},
	"top_p":              {},
	"max_tokens":         {},
	"stop":               {},
	"stream":             {},
	"stream_options":     {},
	"response_format":    {},
	"reasoning_effort":   {},
	"user":               {},
	"metadata":           {},
	"extra_params":       {},
	"goroute_extensions": {},
	"extra_body":         {},
}

var protectedExtraParamFields = map[string]struct{}{
	"request_id":     {},
	"model":          {},
	"resolved_model": {},
	"messages":       {},
	"stream":         {},
	"stream_options": {},
}

const maxChatCompletionBodyBytes int64 = 10 << 20

// decodeChatCompletionRequest decodes a ChatCompletion JSON body into dst and unpacks
// extra_body and unknown top-level fields into dst.ExtraParams without clobbering core fields.
func decodeChatCompletionRequest(body io.Reader, dst *domain.CanonicalChatRequest) error {
	dec := json.NewDecoder(body)
	first, err := dec.Token()
	if err != nil {
		return err
	}
	fields := make(map[string]json.RawMessage)
	if first != nil {
		objectStart, ok := first.(json.Delim)
		if !ok || objectStart != '{' {
			return fmt.Errorf("ChatCompletion request must be a JSON object")
		}
		for dec.More() {
			token, err := dec.Token()
			if err != nil {
				return err
			}
			name, ok := token.(string)
			if !ok {
				return fmt.Errorf("ChatCompletion request object contains a non-string key")
			}
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return err
			}
			if name == "extra_body" {
				fields[name] = raw
				continue
			}
			known, err := decodeChatCanonicalField(name, raw, dst)
			if err != nil {
				return fmt.Errorf("decode %s: %w", name, err)
			}
			if !known {
				fields[name] = raw
			}
		}
		if _, err := dec.Token(); err != nil { // closing brace
			return err
		}
	} else {
		// encoding/json accepts null into a struct and leaves it unchanged.
		// Keep that compatibility while still rejecting scalar and array bodies.
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			if err == nil {
				return fmt.Errorf("request body must contain one JSON value")
			}
			return err
		}
		return nil
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("request body must contain one JSON value")
		}
		return err
	}

	// Unknown parameters are decoded only once into their generic
	// representation, avoiding a second full parse into map[string]any.
	mergeExtra := func(k string, v any) {
		if _, protected := protectedExtraParamFields[k]; protected {
			return
		}
		if dst.ExtraParams == nil {
			dst.ExtraParams = make(map[string]any)
		}
		if _, exists := dst.ExtraParams[k]; !exists {
			dst.ExtraParams[k] = v
		}
	}

	for k, raw := range fields {
		if k == "extra_body" {
			var extraBody map[string]json.RawMessage
			if err := json.Unmarshal(raw, &extraBody); err != nil {
				// Match the previous decoder's behavior: non-object extra_body values
				// are ignored, while malformed JSON is rejected by the top-level parse.
				extraBody = nil
			}
			for key, rawValue := range extraBody {
				v, err := decodeChatExtraValue(rawValue)
				if err != nil {
					return fmt.Errorf("decode extra_body.%s: %w", key, err)
				}
				mergeExtra(key, v)
			}
			continue
		}
		if _, known := knownChatRequestFields[k]; known {
			continue
		}
		v, err := decodeChatExtraValue(raw)
		if err != nil {
			return fmt.Errorf("decode extra parameter %s: %w", k, err)
		}
		mergeExtra(k, v)
	}
	return nil
}

func decodeChatCanonicalField(name string, raw json.RawMessage, dst *domain.CanonicalChatRequest) (bool, error) {
	var target any
	switch strings.ToLower(name) {
	case "request_id":
		target = &dst.RequestID
	case "model":
		target = &dst.Model
	case "resolved_model":
		target = &dst.ResolvedModel
	case "messages":
		target = &dst.Messages
	case "tools":
		target = &dst.Tools
	case "tool_choice":
		target = &dst.ToolChoice
	case "temperature":
		target = &dst.Temperature
	case "top_p":
		target = &dst.TopP
	case "max_tokens":
		target = &dst.MaxTokens
	case "stop":
		target = &dst.Stop
	case "stream":
		target = &dst.Stream
	case "stream_options":
		target = &dst.StreamOptions
	case "response_format":
		target = &dst.ResponseFormat
	case "reasoning_effort":
		target = &dst.ReasoningEffort
	case "user":
		target = &dst.User
	case "metadata":
		target = &dst.Metadata
	case "extra_params":
		target = &dst.ExtraParams
	case "goroute_extensions":
		target = &dst.GoRouteExtensions
	default:
		return false, nil
	}
	if err := json.Unmarshal(raw, target); err != nil {
		return true, err
	}
	return true, nil
}

func decodeChatExtraValue(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	return value, nil
}

// handleChatCompletions serves `POST /v1/chat/completions` (both synchronous JSON and SSE streaming).
// handleChatCompletions serves OpenAI-compatible `POST /v1/chat/completions` for
// both synchronous JSON responses and SSE streams, enforcing RBAC, validation,
// guardrails, quotas, exact-match caching, and spend settlement.
func (s *GatewayServer) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
	reqID := gatewayRequestID(r)
	w.Header().Set("X-Gateway-Request-Id", reqID)
	traceID := observability.TraceFromContext(r.Context()).TraceID

	idCtx, chatReq, estTokens, ok := s.decodeAndValidateChatRequest(w, r, reqID)
	if !ok {
		return
	}
	if _, err := s.resolveToolExecutionMode(r, chatReq); err != nil {
		domain.WriteHTTPError(w, err)
		return
	}

	// Security Guardrails Evaluation (Layer 0 Engine + Layer 1 pre_call Pipeline)
	prc, guardrailRedacted, err := s.evaluateChatInputGuardrails(r.Context(), w, r, idCtx, chatReq, "chat_completion")
	if err != nil {
		domain.WriteHTTPError(w, err)
		return
	}

	// A2A OpenAI Compatibility Bridge: route model "a2a/{slug}" directly to the
	// A2A bridge after RBAC, request validation, and input guardrails pass.
	if strings.HasPrefix(chatReq.Model, "a2a/") {
		s.dispatchA2ACompatChat(w, r, idCtx, chatReq, reqID, estTokens)
		return
	}

	origRequestedModel := chatReq.Model
	r, quotaSettlement, ok := s.acquireChatQuotaAndSettlement(w, r, idCtx, chatReq, reqID, traceID, estTokens)
	if !ok {
		return
	}
	defer s.settleQuotaOnReturn(quotaSettlement)

	if chatReq.Stream {
		s.handleChatCompletionsStream(w, r, idCtx, prc, chatReq, origRequestedModel, reqID, traceID, estTokens, quotaSettlement, guardrailRedacted)
		return
	}

	cacheSpanCtx, cacheSpan := observability.StartCacheLookupSpan(r.Context(), s.tracer, s.respCache.Type(), chatReq.Model)
	cacheLookup := s.respCache.LookupChatWithPrincipal(cacheSpanCtx, cachePrincipalScope(idCtx), s.chatCacheModelScope(idCtx, chatReq.Model), chatReq, requestCacheOptions(r))
	observability.FinishCacheLookupSpan(cacheSpan, cacheLookup.Hit, cacheLookup.CacheType, cacheLookup.Similarity, nil)
	if cacheLookup.Eligible {
		if cacheLookup.Hit && cacheLookup.Response != nil {
			if served := s.tryServeCachedChatCompletion(w, r, idCtx, prc, chatReq, origRequestedModel, reqID, traceID, cacheLookup, quotaSettlement, guardrailRedacted); served {
				return
			}
		}
		w.Header().Set("X-Gateway-Cache", "MISS")
	}

	s.handleChatCompletionsSync(w, r, idCtx, prc, chatReq, origRequestedModel, reqID, traceID, cacheLookup, quotaSettlement, guardrailRedacted)
}

func (s *GatewayServer) decodeAndValidateChatRequest(w http.ResponseWriter, r *http.Request, reqID string) (*domain.IdentityContext, *domain.CanonicalChatRequest, int, bool) {
	idCtx := auth.IdentityFromContext(r.Context())
	if idCtx == nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "Missing virtual key identity context",
		})
		return nil, nil, 0, false
	}

	var chatReq domain.CanonicalChatRequest
	r.Body = http.MaxBytesReader(w, r.Body, maxChatCompletionBodyBytes)
	if err := decodeChatCompletionRequest(r.Body, &chatReq); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			domain.WriteHTTPError(w, &domain.GatewayError{
				StatusCode: http.StatusRequestEntityTooLarge,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "request_body_too_large",
				Message:    fmt.Sprintf("ChatCompletion request body exceeds the %d byte limit", maxChatCompletionBodyBytes),
			})
			return nil, nil, 0, false
		}
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_json_body",
			Message:    "Failed to parse ChatCompletion request body: " + err.Error(),
		})
		return nil, nil, 0, false
	}

	chatReq.RequestID = reqID
	if strings.TrimSpace(chatReq.Model) == "" {
		chatReq.Model = "auto"
	}
	if len(chatReq.Messages) == 0 {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_messages",
			Message:    "messages array cannot be empty",
		})
		return nil, nil, 0, false
	}
	if gwErr := s.applyChatRoutingHints(r, idCtx, &chatReq); gwErr != nil {
		s.collector.Record(admissionFailureObservation(gwErr))
		domain.WriteHTTPError(w, gwErr)
		return nil, nil, 0, false
	}

	if err := s.authorizeInferenceModel(r.Context(), idCtx, chatReq.Model, r.Method, r.URL.Path); err != nil {
		s.collector.Record(observability.RequestObservation{StatusCode: http.StatusForbidden})
		domain.WriteHTTPError(w, err)
		return nil, nil, 0, false
	}

	estTokens := ratelimit.EstimateRequestTokens(&chatReq)
	w.Header().Set("X-Gateway-Token-Estimate", strconv.Itoa(estTokens))

	if err := s.validator.ValidateChatRequest(r.Context(), idCtx.OrgID, &chatReq, estTokens); err != nil {
		s.collector.Record(observability.RequestObservation{StatusCode: http.StatusBadRequest})
		domain.WriteHTTPError(w, err)
		return nil, nil, 0, false
	}
	return idCtx, &chatReq, estTokens, true
}

func (s *GatewayServer) dispatchA2ACompatChat(
	w http.ResponseWriter,
	r *http.Request,
	idCtx *domain.IdentityContext,
	chatReq *domain.CanonicalChatRequest,
	reqID string,
	estTokens int,
) {
	agentSlug := strings.TrimPrefix(chatReq.Model, "a2a/")
	if !s.authorizeA2AEndpoint(w, r, idCtx, agentSlug, agentSlug, true) {
		return
	}
	r, releaseQuota, ok := s.acquireA2AQuota(w, r, idCtx, agentSlug, reqID, estTokens, chatReq.User, chatReq.Metadata, chatReq.GoRouteExtensions)
	if !ok {
		return
	}
	defer releaseQuota(0)
	if s.a2aBridge != nil {
		s.a2aBridge.HandleChatCompletion(w, r, idCtx, agentSlug, chatReq)
		return
	}
	domain.WriteHTTPError(w, &domain.GatewayError{
		StatusCode: http.StatusServiceUnavailable,
		Type:       domain.ErrorTypeServer,
		Code:       "a2a_bridge_disabled",
		Message:    "A2A OpenAI compatibility bridge is disabled",
	})
}

func (s *GatewayServer) acquireChatQuotaAndSettlement(
	w http.ResponseWriter,
	r *http.Request,
	idCtx *domain.IdentityContext,
	chatReq *domain.CanonicalChatRequest,
	reqID, traceID string,
	estTokens int,
) (*http.Request, *postDispatchSettlement, bool) {
	qCtx, _, qErr := withRequestQuotaState(r.Context(), r, idCtx, chatReq.User, chatReq.Metadata, chatReq.GoRouteExtensions)
	if qErr != nil {
		domain.WriteHTTPError(w, qErr)
		return r, nil, false
	}
	r = r.WithContext(qCtx)
	maxOutput := 0
	if chatReq.MaxTokens != nil {
		maxOutput = *chatReq.MaxTokens
	}
	budgetInputTokens := estTokens
	if s.requestHasBudget(r.Context(), idCtx, chatReq.Model) {
		encoded, encodeErr := json.Marshal(chatReq)
		if encodeErr != nil {
			domain.WriteHTTPError(w, &domain.GatewayError{
				StatusCode: http.StatusServiceUnavailable,
				Type:       domain.ErrorTypeBudgetExceeded,
				Code:       "budget_estimate_unavailable",
				Message:    "A safe upper-bound cost could not be calculated before dispatch",
			})
			return r, nil, false
		}
		if len(encoded) > budgetInputTokens {
			budgetInputTokens = len(encoded)
		}
	}
	origRequestedModel := chatReq.Model
	acq, err := s.acquireQuotaWithBudgetPolicy(r.Context(), idCtx, chatReq.Model, estTokens, budgetInputTokens, maxOutput, reqID)
	if err != nil {
		s.collector.Record(admissionFailureObservation(err))
		domain.WriteHTTPError(w, err)
		return r, nil, false
	}
	if acq.FallbackApplied && acq.EffectiveModel != "" {
		chatReq.Model = acq.EffectiveModel
	}
	applyBudgetPolicyHeaders(w, origRequestedModel, acq)

	return r, &postDispatchSettlement{
		idCtx:          idCtx,
		reqID:          reqID,
		traceID:        traceID,
		endpoint:       "/v1/chat/completions",
		modality:       domain.ModalityChat,
		requestedModel: origRequestedModel,
		estTokens:      estTokens,
		isStream:       chatReq.Stream,
		reqCtx:         r.Context(),
		releaseQuota:   acq.ReleaseQuota,
		releaseUsage:   acq.ReleaseUsage,
		cancelQuota:    acq.CancelQuota,
	}, true
}

func (s *GatewayServer) tryServeCachedChatCompletion(
	w http.ResponseWriter,
	r *http.Request,
	idCtx *domain.IdentityContext,
	prc guardrails.PipelineRequestContext,
	chatReq *domain.CanonicalChatRequest,
	origRequestedModel, reqID, traceID string,
	cacheLookup cache.ChatLookupResult,
	quotaSettlement *postDispatchSettlement,
	guardrailRedacted bool,
) bool {
	cachedResp := cacheLookup.Response
	if cachedResp == nil {
		return false
	}
	redacted, sanitizeErr := s.evaluateChatOutputGuardrails(r.Context(), w, prc, cachedResp, "chat_completion")
	if sanitizeErr != nil {
		domain.WriteHTTPError(w, sanitizeErr)
		return true
	}
	if redacted {
		guardrailRedacted = true
	}
	quotaSettlement.actualTokensReconciled = true
	quotaSettlement.releaseQuota(0, -2)
	s.collector.Record(observability.RequestObservation{
		Provider:          string(cachedResp.Provider),
		Model:             cachedResp.Model,
		StatusCode:        http.StatusOK,
		CacheHit:          true,
		GuardrailRedacted: guardrailRedacted || redacted,
	})
	logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
		Model:            cachedResp.Model,
		Provider:         string(cachedResp.Provider),
		PromptTokens:     cachedResp.Usage.PromptTokens,
		CompletionTokens: cachedResp.Usage.CompletionTokens,
		CostMicros:       0,
		CacheHit:         true,
	})
	setCacheHitHeaders(w, cacheLookup.CacheType, cacheLookup.Similarity)
	w.Header().Set("X-Gateway-Provider", string(cachedResp.Provider))
	w.Header().Set("X-Gateway-Model", cachedResp.Model)
	w.Header().Set("X-Gateway-Cost-Micros", "0")
	w.Header().Set("Content-Type", "application/json")

	if !s.recordCacheHitSpendAudit(w, r, idCtx, "/v1/chat/completions", domain.ModalityChat, origRequestedModel, reqID, traceID, cachedResp.Provider, cachedResp.Model, cachedResp.Usage) {
		return true
	}
	_ = json.NewEncoder(w).Encode(cachedResp)
	logger.InfoContext(r.Context(), "Inference request served from cache",
		slog.String("component", "inference"),
		slog.String("request_id", reqID),
		slog.String("provider", string(cachedResp.Provider)),
		slog.String("model", cachedResp.Model),
		slog.Bool("cache_hit", true),
	)
	return true
}

// recordCacheHitSpendAudit resolves pricing metadata, sets X-Gateway-Pricing-Status, and
// persists a $0 CacheHit=true SpendEvent audit record uniformly across all cached endpoints.
func (s *GatewayServer) recordCacheHitSpendAudit(
	w http.ResponseWriter,
	r *http.Request,
	idCtx *domain.IdentityContext,
	endpoint string,
	modality domain.ModalityType,
	requestedModel, reqID, traceID string,
	provider domain.ProviderType,
	resolvedModel string,
	usage domain.TokenUsage,
) bool {
	cachedGM, _ := s.repo.GetGlobalModel(r.Context(), string(provider)+"/"+resolvedModel)
	if cachedGM == nil {
		cachedGM, _ = s.repo.GetGlobalModel(r.Context(), resolvedModel)
	}
	cachePricingStatus := domain.ResolvePricingStatus(cachedGM)
	var cacheProvenance string
	if cachedGM != nil {
		cacheProvenance = cachedGM.PricingProvenanceSource
	}
	w.Header().Set("X-Gateway-Pricing-Status", string(cachePricingStatus))

	return s.persistSpendEvent(w, r, domain.SpendEvent{
		RequestID:               reqID,
		TraceID:                 traceID,
		OrgID:                   idCtx.OrgID,
		TeamID:                  idCtx.TeamID,
		UserID:                  idCtx.UserID,
		VirtualKeyID:            idCtx.VirtualKeyID,
		Endpoint:                endpoint,
		Modality:                modality,
		RequestedModel:          requestedModel,
		ResolvedModel:           resolvedModel,
		Provider:                provider,
		PricingStatus:           cachePricingStatus,
		PricingProvenanceSource: cacheProvenance,
		Usage:                   usage,
		CostMicros:              0,
		StatusCode:              http.StatusOK,
		CacheHit:                true,
		CreatedAt:               time.Now().UTC(),
	})
}

func (s *GatewayServer) handleChatCompletionsStream(
	w http.ResponseWriter,
	r *http.Request,
	idCtx *domain.IdentityContext,
	prc guardrails.PipelineRequestContext,
	chatReq *domain.CanonicalChatRequest,
	origRequestedModel, reqID, traceID string,
	estTokens int,
	quotaSettlement *postDispatchSettlement,
	guardrailRedacted bool,
) {
	streamSession, sessionErr := s.newStreamGuardrailSession(r.Context(), prc)
	if sessionErr != nil {
		domain.WriteHTTPError(w, sessionErr)
		return
	}
	defer streamSession.Close()

	w = newProgressDeadlineWriter(w, s.streamWriteTimeout())
	sseWriter, err := sse.NewWriter(w)
	if err != nil {
		domain.WriteHTTPError(w, err)
		return
	}
	accounting, accErr := s.requireStreamAccounting(r.Context(), idCtx, reqID, "/v1/chat/completions", origRequestedModel, estTokens)
	if accErr != nil {
		domain.WriteHTTPError(w, accErr)
		return
	}
	quotaSettlement.streamAccounting = accounting

	writeChunk := func(chunk *domain.CanonicalStreamChunk) error {
		if chunk == nil {
			return nil
		}
		quotaSettlement.recordOutputChunk(chunk)
		c := cloneSingleStreamChunk(*chunk)
		if len(c.Choices) > 0 {
			hasSignal, procErr := streamSession.ProcessChunk(r.Context(), &c)
			if procErr != nil {
				return procErr
			}
			if !hasSignal {
				return nil
			}
			if err := flushStreamGuardrailBeforeFinish(r.Context(), streamSession, sseWriter, &c, "assistant"); err != nil {
				return err
			}
		}
		if err := sseWriter.WriteChunk(&c); err != nil {
			return err
		}
		streamSession.MarkSSEStarted()
		return nil
	}

	var usage *domain.TokenUsage
	var meta *router.ExecutionMeta
	streamStarted := time.Now()

	onSelected := func(dep *domain.Deployment) {
		quotaSettlement.selectedDep = dep
		accounting.Select(dep)
		setPreStreamSelectedHeaders(w, dep, sseWriter.Started())
	}

	upstreamCtx := attachStreamDroppedParamsObserver(r.Context(), w, sseWriter.Started)
	upstreamCtx = s.attachStreamRouteMetaObserver(upstreamCtx, w, r, sseWriter.Started)
	upstreamCtx = quotaSettlement.trackDispatch(upstreamCtx)
	toolExecMode, _ := s.resolveToolExecutionMode(r, chatReq)
	onToolsExecuted := func(tools []string, rounds int) {
		setPreStreamMCPHeaders(w, tools, rounds, sseWriter.Started())
	}
	if s.orchestrator != nil && len(chatReq.Tools) > 0 && toolExecMode == "server" {
		usage, meta, err = s.orchestrator.ExecuteStreamLoop(upstreamCtx, idCtx, chatReq, writeChunk, onSelected, onToolsExecuted)
	} else {
		usage, meta, err = s.reliability.ExecuteStream(upstreamCtx, idCtx, chatReq, writeChunk, onSelected)
	}
	streamFlushDeltas, flushErr := streamSession.FlushAll(r.Context(), err)
	if err == nil && flushErr != nil {
		err = flushErr
	}
	quotaSettlement.meta = meta
	quotaSettlement.dispatchErr = err
	if streamSession.Redacted() {
		guardrailRedacted = true
	}
	streamGuardrailBlocked := streamSession.Blocked()
	legacyStreamBlocked := streamSession.LegacyRedactorBlocked()
	var streamTTFT time.Duration
	if meta != nil && meta.TTFTMs > 0 {
		streamTTFT = time.Duration(meta.TTFTMs) * time.Millisecond
	}
	s.collector.RecordStream(time.Since(streamStarted), streamTTFT, err != nil)
	if meta != nil && len(meta.MCPToolsExecuted) > 0 {
		trace.SpanFromContext(r.Context()).SetAttributes(
			attribute.String("gateway.mcp.tools_executed", strings.Join(meta.MCPToolsExecuted, ",")),
			attribute.Int("gateway.mcp.rounds", meta.MCPRounds),
		)
	}
	s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
	if err != nil {
		s.handleChatStreamError(w, sseWriter, chatReq.Model, meta, err, streamGuardrailBlocked, guardrailRedacted, legacyStreamBlocked)
		return
	}
	if len(streamFlushDeltas) > 0 {
		if writeErr := writeStreamFlushDeltas(sseWriter, streamSession, "chatcmpl-"+reqID, "chat.completion.chunk", time.Now().Unix(), chatReq.Model, "assistant", streamFlushDeltas); writeErr != nil {
			quotaSettlement.dispatchErr = writeErr
			_ = sseWriter.WriteError(writeErr)
			return
		}
	}

	s.finalizeChatStreamSuccess(r, idCtx, prc, chatReq, origRequestedModel, reqID, traceID, estTokens, usage, meta, sseWriter, quotaSettlement, guardrailRedacted)
}

func (s *GatewayServer) handleChatStreamError(
	w http.ResponseWriter,
	sseWriter *sse.Writer,
	model string,
	meta *router.ExecutionMeta,
	err error,
	streamGuardrailBlocked, guardrailRedacted, legacyStreamBlocked bool,
) {
	statusCode := http.StatusBadGateway
	var gwErr *domain.GatewayError
	if errors.As(err, &gwErr) && gwErr.StatusCode > 0 {
		statusCode = gwErr.StatusCode
	}
	var depID, depName string
	var provider domain.ProviderType
	if meta != nil && meta.WinningDeployment != nil {
		depID = meta.WinningDeployment.ID
		depName = meta.WinningDeployment.DeploymentName
		if meta.WinningDeployment.GlobalModel != nil {
			provider = meta.WinningDeployment.GlobalModel.Provider
		}
	}
	var latMs, routeMicros int64
	var retries int
	var fb bool
	if meta != nil {
		latMs = meta.LatencyMs
		routeMicros = meta.RoutingMicros
		retries = meta.RetryCount
		fb = meta.FallbackAttempted
	}
	s.collector.Record(observability.RequestObservation{
		Provider:          string(provider),
		DeploymentID:      depID,
		DeploymentName:    depName,
		Model:             model,
		StatusCode:        statusCode,
		LatencyMs:         latMs,
		RoutingMicros:     routeMicros,
		FallbackAttempted: fb,
		RetryCount:        retries,
		GuardrailBlocked:  streamGuardrailBlocked,
		GuardrailRedacted: guardrailRedacted,
	})
	if !sseWriter.Started() && !legacyStreamBlocked {
		domain.WriteHTTPError(w, err)
		return
	}
	// Mid-stream failure or stream output guardrail block:
	// emit structured error SSE event before [DONE] instead of restarting stream.
	if errors.As(err, &gwErr) {
		_ = sseWriter.WriteError(gwErr)
		return
	}
	_ = sseWriter.WriteError(err)
}

func (s *GatewayServer) finalizeChatStreamSuccess(
	r *http.Request,
	idCtx *domain.IdentityContext,
	prc guardrails.PipelineRequestContext,
	chatReq *domain.CanonicalChatRequest,
	origRequestedModel, reqID, traceID string,
	estTokens int,
	usage *domain.TokenUsage,
	meta *router.ExecutionMeta,
	sseWriter *sse.Writer,
	quotaSettlement *postDispatchSettlement,
	guardrailRedacted bool,
) {
	totalTok := 0
	var usageVal domain.TokenUsage
	if usage != nil {
		usageVal = *usage
		totalTok = usage.TotalTokens
	}
	if totalTok == 0 {
		usageVal.PromptTokens = estTokens
		usageVal.TotalTokens = estTokens
		totalTok = estTokens
	}

	var gm *domain.GlobalModel
	var depID, depName string
	var provider domain.ProviderType
	var pricingVer int
	resolvedModel := chatReq.Model
	if meta != nil && meta.WinningDeployment != nil {
		depID = meta.WinningDeployment.ID
		depName = meta.WinningDeployment.DeploymentName
		gm = meta.WinningDeployment.GlobalModel
		if gm != nil {
			provider = gm.Provider
			resolvedModel = gm.ModelName
			pricingVer = gm.PricingVersion
		}
	}
	costMicros := finops.CalculateCostMicros(gm, usageVal)
	extraAttempts := aggregateAdditionalBillableAttempts(meta)
	totalCostMicros := costMicros + extraAttempts.costMicros
	settlement, settleErr := quotaSettlement.streamAccounting.Finish(&usageVal, meta, http.StatusOK, nil)
	if settleErr != nil {
		_ = sseWriter.WriteError(&domain.GatewayError{StatusCode: http.StatusServiceUnavailable, Type: domain.ErrorTypeServer, Code: errCodeSpendPersistenceUnavailable, Message: errMsgSpendPersistenceUnavailable})
		return
	}
	quotaSettlement.actualTokensReconciled = true
	if quotaSettlement.releaseUsage != nil {
		quotaSettlement.releaseUsage(usageVal.PromptTokens+extraAttempts.promptTokens, usageVal.CompletionTokens+extraAttempts.completionTokens, totalCostMicros)
	} else {
		quotaSettlement.releaseQuota(totalTok+extraAttempts.totalTokens, -2)
	}
	s.collector.Record(observability.RequestObservation{
		Provider:          string(provider),
		DeploymentID:      depID,
		DeploymentName:    depName,
		Model:             resolvedModel,
		StatusCode:        http.StatusOK,
		LatencyMs:         meta.LatencyMs,
		TTFTMs:            meta.TTFTMs,
		RoutingMicros:     meta.RoutingMicros,
		PromptTokens:      usageVal.PromptTokens,
		CompletionTokens:  usageVal.CompletionTokens,
		CostMicros:        costMicros,
		FallbackAttempted: meta.FallbackAttempted,
		RetryCount:        meta.RetryCount,
		GuardrailRedacted: guardrailRedacted,
	})
	logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
		Model:            resolvedModel,
		Provider:         string(provider),
		PromptTokens:     usageVal.PromptTokens,
		CompletionTokens: usageVal.CompletionTokens,
		CostMicros:       costMicros,
		CacheHit:         false,
	})
	var provenance string
	if gm != nil {
		provenance = gm.PricingProvenanceSource
	}
	if s.spendWorker != nil {
		settleEvent := s.enrichSpendEvent(r.Context(), domain.SpendEvent{
			RequestID:               reqID,
			TraceID:                 traceID,
			OrgID:                   idCtx.OrgID,
			TeamID:                  idCtx.TeamID,
			UserID:                  idCtx.UserID,
			VirtualKeyID:            idCtx.VirtualKeyID,
			Endpoint:                "/v1/chat/completions",
			RequestedModel:          origRequestedModel,
			ResolvedModel:           resolvedModel,
			Provider:                provider,
			DeploymentID:            depID,
			PricingVersion:          pricingVer,
			PricingStatus:           domain.ResolvePricingStatus(gm),
			PricingProvenanceSource: provenance,
			Usage:                   usageVal,
			CostMicros:              costMicros,
			LatencyMs:               meta.LatencyMs,
			TTFTMs:                  meta.TTFTMs,
			StatusCode:              http.StatusOK,
			IsStream:                true,
			FallbackAttempted:       meta.FallbackAttempted,
			RetryCount:              meta.RetryCount,
			CreatedAt:               time.Now().UTC(),
		})
		if err := s.recordStreamSettlement(r.Context(), settlement, settleEvent); err != nil {
			_ = sseWriter.WriteError(&domain.GatewayError{StatusCode: http.StatusServiceUnavailable, Type: domain.ErrorTypeServer, Code: errCodeSpendPersistenceUnavailable, Message: errMsgSpendPersistenceUnavailable})
			return
		}
	}
	_ = s.persistAdditionalBillableAttempts(r.Context(), idCtx, reqID, traceID, "/v1/chat/completions", domain.ModalityChat, origRequestedModel, true, extraAttempts)
	_ = sseWriter.WriteDone()
	logger.InfoContext(r.Context(), "Streaming inference completed",
		slog.String("component", "inference"),
		slog.String("request_id", reqID),
		slog.String("provider", string(provider)),
		slog.String("requested_model", chatReq.Model),
		slog.String("resolved_model", resolvedModel),
		slog.Int("prompt_tokens", usageVal.PromptTokens),
		slog.Int("completion_tokens", usageVal.CompletionTokens),
		slog.Int("total_tokens", totalTok),
		slog.Int64("cost_micros", costMicros),
		slog.Int64("latency_ms", meta.LatencyMs),
		slog.Int64("ttft_ms", meta.TTFTMs),
		slog.Bool("stream", true),
		slog.Bool("fallback_attempted", meta.FallbackAttempted),
		slog.Int("retry_count", meta.RetryCount),
		slog.Bool("guardrail_redacted", guardrailRedacted),
	)
}

func (s *GatewayServer) handleChatCompletionsSync(
	w http.ResponseWriter,
	r *http.Request,
	idCtx *domain.IdentityContext,
	prc guardrails.PipelineRequestContext,
	chatReq *domain.CanonicalChatRequest,
	origRequestedModel, reqID, traceID string,
	cacheLookup cache.ChatLookupResult,
	quotaSettlement *postDispatchSettlement,
	guardrailRedacted bool,
) {
	var resp *domain.CanonicalChatResponse
	var meta *router.ExecutionMeta
	var err error

	upstreamCtx := quotaSettlement.trackDispatch(r.Context())
	runUpstream := func() (*domain.CanonicalChatResponse, *router.ExecutionMeta, error) {
		toolExecMode, _ := s.resolveToolExecutionMode(r, chatReq)
		if s.orchestrator != nil && len(chatReq.Tools) > 0 && toolExecMode == "server" {
			return s.orchestrator.ExecuteLoop(upstreamCtx, idCtx, chatReq)
		}
		return s.reliability.ExecuteChat(upstreamCtx, idCtx, chatReq)
	}

	// Coalesce identical cold misses for the same tenant/principal onto one upstream call.
	// Tool-bearing requests are never coalesced because their execution can have side effects.
	if cacheLookup.Eligible && cacheLookup.CoalesceKey() != "" && len(chatReq.Tools) == 0 && chatReq.ToolChoice == nil {
		type chatMissResult struct {
			resp *domain.CanonicalChatResponse
			meta *router.ExecutionMeta
		}
		got, shared, coalesceErr := cache.Coalesce(s.respCache, cacheLookup.CoalesceKey(), func() (chatMissResult, error) {
			rr, mm, ee := runUpstream()
			return chatMissResult{resp: rr, meta: mm}, ee
		})
		resp, meta, err = got.resp, got.meta, coalesceErr
		if shared && err == nil && resp != nil {
			hitLookup := cacheLookup
			hitLookup.Hit = true
			hitLookup.CacheType = cache.CacheHitTypeExact
			hitLookup.Response = resp
			if s.tryServeCachedChatCompletion(w, r, idCtx, prc, chatReq, origRequestedModel, reqID, traceID, hitLookup, quotaSettlement, guardrailRedacted) {
				return
			}
		}
	} else {
		resp, meta, err = runUpstream()
	}
	quotaSettlement.meta = meta
	quotaSettlement.dispatchErr = err
	if err != nil {
		statusCode := http.StatusBadGateway
		var gwErr *domain.GatewayError
		if errors.As(err, &gwErr) && gwErr.StatusCode > 0 {
			statusCode = gwErr.StatusCode
		}
		var latMs, routeMicros int64
		var retries int
		var fb bool
		if meta != nil {
			latMs = meta.LatencyMs
			routeMicros = meta.RoutingMicros
			retries = meta.RetryCount
			fb = meta.FallbackAttempted
		}
		s.collector.Record(observability.RequestObservation{
			Model:             chatReq.Model,
			StatusCode:        statusCode,
			LatencyMs:         latMs,
			RoutingMicros:     routeMicros,
			FallbackAttempted: fb,
			RetryCount:        retries,
			GuardrailRedacted: guardrailRedacted,
		})
		s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
		domain.WriteHTTPError(w, err)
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
	if pricingVer <= 0 {
		pricingVer = 1
	}
	costMicros := finops.CalculateCostMicros(gm, resp.Usage)
	extraAttempts := aggregateAdditionalBillableAttempts(meta)
	totalCostMicros := costMicros + extraAttempts.costMicros

	quotaSettlement.actualTokensReconciled = true
	if quotaSettlement.releaseUsage != nil {
		releaseUsage := quotaSettlement.releaseUsage
		releaseUsage(resp.Usage.PromptTokens+extraAttempts.promptTokens, resp.Usage.CompletionTokens+extraAttempts.completionTokens, totalCostMicros)
	} else {
		quotaSettlement.releaseQuota(resp.Usage.TotalTokens+extraAttempts.totalTokens, -2)
	}

	// Output Guardrail Evaluation (Layer 0 Engine + Layer 1 post_call Pipeline)
	redacted, guardrailOutputErr := s.evaluateChatOutputGuardrails(r.Context(), w, prc, resp, "chat_completion")
	if redacted {
		guardrailRedacted = true
	}

	responseStatus := http.StatusOK
	if guardrailOutputErr != nil {
		responseStatus = http.StatusServiceUnavailable
		if gwErr, ok := guardrailOutputErr.(*domain.GatewayError); ok && gwErr.StatusCode > 0 {
			responseStatus = gwErr.StatusCode
		}
	}

	s.collector.Record(observability.RequestObservation{
		Provider:          string(resp.Provider),
		DeploymentID:      depID,
		DeploymentName:    depName,
		Model:             resp.Model,
		StatusCode:        responseStatus,
		LatencyMs:         meta.LatencyMs,
		TTFTMs:            meta.TTFTMs,
		RoutingMicros:     meta.RoutingMicros,
		PromptTokens:      resp.Usage.PromptTokens,
		CompletionTokens:  resp.Usage.CompletionTokens,
		CostMicros:        costMicros,
		FallbackAttempted: meta.FallbackAttempted,
		RetryCount:        meta.RetryCount,
		GuardrailRedacted: guardrailRedacted,
	})
	logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
		Model:            resp.Model,
		Provider:         string(resp.Provider),
		PromptTokens:     resp.Usage.PromptTokens,
		CompletionTokens: resp.Usage.CompletionTokens,
		CostMicros:       costMicros,
		CacheHit:         false,
	})

	pricingStatus := domain.ResolvePricingStatus(gm)

	w.Header().Set("X-Gateway-Provider", string(resp.Provider))
	w.Header().Set("X-Gateway-Model", resp.Model)
	w.Header().Set("X-Gateway-Cost-Micros", strconv.FormatInt(totalCostMicros, 10))
	w.Header().Set("X-Gateway-Pricing-Version", strconv.Itoa(pricingVer))
	w.Header().Set("X-Gateway-Pricing-Status", string(pricingStatus))
	if meta != nil && len(meta.MCPToolsExecuted) > 0 {
		toolsCSV := strings.Join(meta.MCPToolsExecuted, ",")
		w.Header().Set("X-Gateway-MCP-Tools-Executed", toolsCSV)
		w.Header().Set("X-Gateway-MCP-Rounds", strconv.Itoa(meta.MCPRounds))
		trace.SpanFromContext(r.Context()).SetAttributes(
			attribute.String("gateway.mcp.tools_executed", toolsCSV),
			attribute.Int("gateway.mcp.rounds", meta.MCPRounds),
		)
	}
	s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
	w.Header().Set("Content-Type", "application/json")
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
		Endpoint:                "/v1/chat/completions",
		RequestedModel:          origRequestedModel,
		ResolvedModel:           resp.Model,
		Provider:                resp.Provider,
		DeploymentID:            depID,
		PricingVersion:          pricingVer,
		PricingStatus:           pricingStatus,
		PricingProvenanceSource: provenance,
		Usage:                   resp.Usage,
		CostMicros:              costMicros,
		LatencyMs:               meta.LatencyMs,
		TTFTMs:                  meta.TTFTMs,
		StatusCode:              responseStatus,
		IsStream:                false,
		FallbackAttempted:       meta.FallbackAttempted,
		RetryCount:              meta.RetryCount,
		CreatedAt:               time.Now().UTC(),
	}) {
		return
	}
	if err := s.persistAdditionalBillableAttempts(r.Context(), idCtx, reqID, traceID, "/v1/chat/completions", domain.ModalityChat, origRequestedModel, false, extraAttempts); err != nil {
		domain.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusServiceUnavailable, Type: domain.ErrorTypeServer, Code: errCodeSpendPersistenceUnavailable, Message: errMsgSpendPersistenceUnavailable})
		return
	}
	// Publish to the response cache only after durable spend persistence succeeds so an
	// unbilled 503 response can never be served from cache.
	if cacheLookup.Eligible && guardrailOutputErr == nil {
		s.respCache.StoreChat(r.Context(), cacheLookup, idCtx.OrgID, resp)
	}
	if guardrailOutputErr != nil {
		domain.WriteHTTPError(w, guardrailOutputErr)
		return
	}
	_ = json.NewEncoder(w).Encode(resp)
	logger.InfoContext(r.Context(), "Inference completed",
		slog.String("component", "inference"),
		slog.String("request_id", reqID),
		slog.String("provider", string(resp.Provider)),
		slog.String("requested_model", chatReq.Model),
		slog.String("resolved_model", resp.Model),
		slog.Int("prompt_tokens", resp.Usage.PromptTokens),
		slog.Int("completion_tokens", resp.Usage.CompletionTokens),
		slog.Int("total_tokens", resp.Usage.TotalTokens),
		slog.Int64("cost_micros", costMicros),
		slog.Int64("latency_ms", meta.LatencyMs),
		slog.Bool("stream", false),
		slog.Bool("fallback_attempted", meta.FallbackAttempted),
		slog.Int("retry_count", meta.RetryCount),
		slog.Bool("guardrail_redacted", guardrailRedacted),
	)
}

const (
	maxEmbeddingBodyBytes      = 10 << 20 // 10 MiB
	maxEmbeddingBatchItems     = 2048
	maxDataPlaneSmallBodyBytes = 2 << 20 // 2 MiB
)

func decodeBoundedJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any, parseErrPrefix string) *domain.GatewayError {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	if err := decodeSingleJSONValue(r.Body, dst, false); err != nil {
		if isMaxBytesError(err) {
			return &domain.GatewayError{
				StatusCode: http.StatusRequestEntityTooLarge,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "request_body_too_large",
				Message:    fmt.Sprintf("Request body exceeds the %d byte limit", maxBytes),
			}
		}
		msg := err.Error()
		if errors.Is(err, ErrTrailingJSONData) {
			msg = ErrTrailingJSONData.Error()
		}
		if parseErrPrefix != "" {
			msg = parseErrPrefix + ": " + msg
		}
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_json_body",
			Message:    msg,
		}
	}
	return nil
}

// handleEmbeddings serves `POST /v1/embeddings`.
func (s *GatewayServer) handleEmbeddings(w http.ResponseWriter, r *http.Request) {
	reqID := gatewayRequestID(r)
	w.Header().Set("X-Gateway-Request-Id", reqID)
	traceID := observability.TraceFromContext(r.Context()).TraceID

	idCtx := auth.IdentityFromContext(r.Context())

	var raw struct {
		Model             string                    `json:"model"`
		Input             any                       `json:"input"`
		EncodingFormat    string                    `json:"encoding_format,omitempty"`
		Dimensions        *int                      `json:"dimensions,omitempty"`
		InputType         string                    `json:"input_type,omitempty"`
		User              string                    `json:"user,omitempty"`
		Metadata          map[string]string         `json:"metadata,omitempty"`
		GoRouteExtensions *domain.GoRouteExtensions `json:"goroute_extensions,omitempty"`
	}
	if gwErr := decodeBoundedJSON(w, r, maxEmbeddingBodyBytes, &raw, ""); gwErr != nil {
		domain.WriteHTTPError(w, gwErr)
		return
	}

	var inputs []string
	switch v := raw.Input.(type) {
	case string:
		inputs = []string{v}
	case []any:
		if len(v) > maxEmbeddingBatchItems {
			domain.WriteHTTPError(w, &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_embedding_batch_size",
				Message:    fmt.Sprintf("input batch exceeds maximum of %d items", maxEmbeddingBatchItems),
			})
			return
		}
		for _, item := range v {
			str, ok := item.(string)
			if !ok {
				domain.WriteHTTPError(w, &domain.GatewayError{
					StatusCode: http.StatusBadRequest,
					Type:       domain.ErrorTypeInvalidRequest,
					Code:       "invalid_embedding_request",
					Message:    "input array elements must be strings",
				})
				return
			}
			inputs = append(inputs, str)
		}
	}
	if len(inputs) == 0 || raw.Model == "" {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_embedding_request",
			Message:    "model and input are required",
		})
		return
	}
	if err := s.authorizeInferenceModel(r.Context(), idCtx, raw.Model, r.Method, r.URL.Path); err != nil {
		domain.WriteHTTPError(w, err)
		return
	}
	if gwErr := s.applyRoutingHints(r, idCtx, &raw.GoRouteExtensions); gwErr != nil {
		s.collector.Record(admissionFailureObservation(gwErr))
		domain.WriteHTTPError(w, gwErr)
		return
	}
	guardedInputs, guardrailErr := s.evaluateNonChatTextGuardrails(r.Context(), w, r, idCtx, &raw.Model, raw.GoRouteExtensions, "embeddings", inputs...)
	if guardrailErr != nil {
		domain.WriteHTTPError(w, guardrailErr)
		return
	}
	inputs = guardedInputs

	estTokens := ratelimit.EstimateTextInputsTokens(raw.Model, inputs, 4)
	inputByteBound := 0
	for _, input := range inputs {
		inputByteBound += len(input)
	}
	origRequestedModel := raw.Model
	qCtx, _, qErr := withRequestQuotaState(r.Context(), r, idCtx, raw.User, raw.Metadata, raw.GoRouteExtensions)
	if qErr != nil {
		domain.WriteHTTPError(w, qErr)
		return
	}
	r = r.WithContext(qCtx)
	acq, err := s.acquireQuotaWithBudgetPolicy(r.Context(), idCtx, raw.Model, estTokens, inputByteBound, -1, reqID)
	if err != nil {
		s.collector.Record(admissionFailureObservation(err))
		domain.WriteHTTPError(w, err)
		return
	}
	if acq.FallbackApplied && acq.EffectiveModel != "" {
		raw.Model = acq.EffectiveModel
	}
	applyBudgetPolicyHeaders(w, origRequestedModel, acq)
	releaseQuota := acq.ReleaseQuota
	releaseUsage := acq.ReleaseUsage
	quotaSettlement := &postDispatchSettlement{
		idCtx:          idCtx,
		reqID:          reqID,
		traceID:        traceID,
		endpoint:       "/v1/embeddings",
		modality:       domain.ModalityEmbedding,
		requestedModel: origRequestedModel,
		estTokens:      estTokens,
		reqCtx:         r.Context(),
		releaseQuota:   releaseQuota,
		releaseUsage:   releaseUsage,
	}
	defer s.settleQuotaOnReturn(quotaSettlement)

	embReq := &domain.CanonicalEmbeddingRequest{
		RequestID:         reqID,
		Model:             raw.Model,
		Input:             inputs,
		EncodingFormat:    raw.EncodingFormat,
		Dimensions:        raw.Dimensions,
		InputType:         raw.InputType,
		User:              raw.User,
		GoRouteExtensions: raw.GoRouteExtensions,
	}

	cacheOpts := requestCacheOptions(r)
	var cacheKey string
	if s.respCache != nil && s.respCache.IsEmbeddingCacheable(embReq, cacheOpts) {
		cacheKey = s.respCache.ComputeEmbeddingKeyWithScope(idCtx.OrgID, idCtx.TeamID, cacheAllowedModelScope(idCtx), embReq)
		if cacheKey != "" {
			cacheSpanCtx, cacheSpan := observability.StartCacheLookupSpan(r.Context(), s.tracer, s.respCache.Type(), embReq.Model)
			cachedResp, hit := s.respCache.GetEmbedding(cacheSpanCtx, idCtx.OrgID, cacheKey)
			hitType := ""
			if hit {
				hitType = cache.CacheHitTypeExact
			}
			observability.FinishCacheLookupSpan(cacheSpan, hit, hitType, 0, nil)
			if hit {
				quotaSettlement.actualTokensReconciled = true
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
				setCacheHitHeaders(w, cache.CacheHitTypeExact, 0)
				w.Header().Set("X-Gateway-Provider", string(cachedResp.Provider))
				w.Header().Set("X-Gateway-Model", cachedResp.Model)
				w.Header().Set("X-Gateway-Cost-Micros", "0")
				w.Header().Set("Content-Type", "application/json")
				if !s.recordCacheHitSpendAudit(w, r, idCtx, "/v1/embeddings", domain.ModalityEmbedding, origRequestedModel, reqID, traceID, cachedResp.Provider, cachedResp.Model, cachedResp.Usage) {
					return
				}
				_ = json.NewEncoder(w).Encode(cachedResp)
				return
			}
		}
		w.Header().Set("X-Gateway-Cache", "MISS")
	}

	upstreamCtx := quotaSettlement.trackDispatch(r.Context())
	runUpstream := func() (*domain.CanonicalEmbeddingResponse, *router.ExecutionMeta, error) {
		return s.reliability.ExecuteEmbeddings(upstreamCtx, idCtx, embReq)
	}
	var resp *domain.CanonicalEmbeddingResponse
	var meta *router.ExecutionMeta
	coalesced := false
	if cacheKey != "" {
		type embeddingMissResult struct {
			resp *domain.CanonicalEmbeddingResponse
			meta *router.ExecutionMeta
		}
		got, shared, coalesceErr := cache.Coalesce(s.respCache, "emb:"+cacheKey, func() (embeddingMissResult, error) {
			rr, mm, ee := runUpstream()
			return embeddingMissResult{resp: rr, meta: mm}, ee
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
		domain.WriteHTTPError(w, err)
		return
	}
	if coalesced && resp != nil {
		quotaSettlement.actualTokensReconciled = true
		releaseQuota(0, -2)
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
		setCacheHitHeaders(w, cache.CacheHitTypeExact, 0)
		w.Header().Set("X-Gateway-Provider", string(resp.Provider))
		w.Header().Set("X-Gateway-Model", resp.Model)
		w.Header().Set("X-Gateway-Cost-Micros", "0")
		w.Header().Set("Content-Type", "application/json")
		if !s.recordCacheHitSpendAudit(w, r, idCtx, "/v1/embeddings", domain.ModalityEmbedding, origRequestedModel, reqID, traceID, resp.Provider, resp.Model, resp.Usage) {
			return
		}
		_ = json.NewEncoder(w).Encode(resp)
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
	if resp.Usage.PromptTokens <= 0 && estTokens > 0 {
		resp.Usage.PromptTokens = estTokens
		if resp.Usage.TotalTokens < estTokens {
			resp.Usage.TotalTokens = estTokens
		}
	}
	costMicros := finops.CalculateCostMicros(gm, resp.Usage)

	quotaSettlement.actualTokensReconciled = true
	if releaseUsage != nil {
		releaseUsage(resp.Usage.PromptTokens, resp.Usage.CompletionTokens, costMicros)
	} else {
		releaseQuota(resp.Usage.TotalTokens, -2)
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

	pricingStatus := domain.ResolvePricingStatus(gm)

	w.Header().Set("X-Gateway-Provider", string(resp.Provider))
	w.Header().Set("X-Gateway-Cost-Micros", strconv.FormatInt(costMicros, 10))
	w.Header().Set("X-Gateway-Pricing-Status", string(pricingStatus))
	s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
	w.Header().Set("Content-Type", "application/json")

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
		Endpoint:                "/v1/embeddings",
		RequestedModel:          origRequestedModel,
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
		CreatedAt:               time.Now().UTC(),
	}) {
		return
	}
	// Publish only after durable spend persistence so unbilled embeddings are never cached.
	if cacheKey != "" {
		s.respCache.SetEmbeddingWithMeta(r.Context(), cacheKey, idCtx.OrgID, resp, origRequestedModel)
	}
	_ = json.NewEncoder(w).Encode(resp)
	logger.InfoContext(r.Context(), "Embeddings request completed",
		slog.String("component", "inference"),
		slog.String("request_id", reqID),
		slog.String("provider", string(resp.Provider)),
		slog.String("model", resp.Model),
		slog.Int("prompt_tokens", resp.Usage.PromptTokens),
		slog.Int64("cost_micros", costMicros),
		slog.Int64("latency_ms", meta.LatencyMs),
	)
}

// handleListModels serves `GET /v1/models`, filtered by the caller's Organization Subscriptions, Policies, and Key Scopes.
func (s *GatewayServer) handleListModels(w http.ResponseWriter, r *http.Request) {
	idCtx := auth.IdentityFromContext(r.Context())
	list, err := s.modelMgmt.ListVisibleModelsForIdentity(r.Context(), idCtx)
	if err != nil {
		domain.WriteHTTPError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(list)
}

// chatCacheModelScope returns the caller's allowed-model scope when requestedModel
// resolves through a virtual router alias (built-in "auto"/"router/*" or any custom
// alias registered on the PreRouterRegistry), ensuring keys with distinct allowlists
// never share cached entries on dynamically routed aliases.
// cachePrincipalScope captures the full caller identity used to isolate both exact
// and semantic response cache entries.
func cachePrincipalScope(idCtx *domain.IdentityContext) cache.PrincipalScope {
	if idCtx == nil {
		return cache.PrincipalScope{}
	}
	return cache.PrincipalScope{
		OrgID:        idCtx.OrgID,
		TeamID:       idCtx.TeamID,
		ProjectID:    idCtx.ProjectID,
		UserID:       idCtx.UserID,
		VirtualKeyID: idCtx.VirtualKeyID,
	}
}

func (s *GatewayServer) chatCacheModelScope(idCtx *domain.IdentityContext, requestedModel string) string {
	if s != nil && s.intelligentRouter != nil && s.intelligentRouter.PreRouters().IsVirtualAlias(requestedModel) {
		return cacheAllowedModelScope(idCtx)
	}
	if cache.IsVirtualModelAlias(requestedModel) {
		return cacheAllowedModelScope(idCtx)
	}
	return ""
}

// cacheAllowedModelScope returns a deterministic scope string representing the
// identity's effective allowed-model constraint for cache key isolation.
func cacheAllowedModelScope(idCtx *domain.IdentityContext) string {
	if idCtx == nil {
		return ""
	}
	var parts []string
	switch {
	case idCtx.KeyAllowedModels != nil:
		sorted := make([]string, len(idCtx.KeyAllowedModels))
		copy(sorted, idCtx.KeyAllowedModels)
		sort.Strings(sorted)
		parts = append(parts, "key:"+strings.Join(sorted, ","))
	case idCtx.TeamAllowedModels != nil:
		sorted := make([]string, len(idCtx.TeamAllowedModels))
		copy(sorted, idCtx.TeamAllowedModels)
		sort.Strings(sorted)
		parts = append(parts, "team:"+strings.Join(sorted, ","))
	}
	if len(idCtx.ProjectAllowedModels) > 0 {
		sorted := make([]string, len(idCtx.ProjectAllowedModels))
		copy(sorted, idCtx.ProjectAllowedModels)
		sort.Strings(sorted)
		parts = append(parts, "proj:"+strings.Join(sorted, ","))
	}
	if len(idCtx.TeamMemberAllowedModels) > 0 {
		sorted := make([]string, len(idCtx.TeamMemberAllowedModels))
		copy(sorted, idCtx.TeamMemberAllowedModels)
		sort.Strings(sorted)
		parts = append(parts, "tm:"+strings.Join(sorted, ","))
	}
	if len(idCtx.DynamicAllowedModels) > 0 {
		sorted := make([]string, len(idCtx.DynamicAllowedModels))
		copy(sorted, idCtx.DynamicAllowedModels)
		sort.Strings(sorted)
		parts = append(parts, "dyn:"+strings.Join(sorted, ","))
	}
	return strings.Join(parts, "|")
}

func requestCacheOptions(r *http.Request) cache.RequestCacheOptions {
	if r == nil {
		return cache.RequestCacheOptions{}
	}
	return cache.ParseCacheControl(
		r.Header.Get("Cache-Control"),
		r.Header.Get("X-Gateway-Cache-Control"),
		r.Header.Get("X-Gateway-Cache-Similarity"),
	)
}

func setCacheHitHeaders(w http.ResponseWriter, cacheType string, similarity float64) {
	w.Header().Set("X-Gateway-Cache", "HIT")
	if cacheType == "" {
		cacheType = cache.CacheHitTypeExact
	}
	w.Header().Set("X-Gateway-Cache-Type", cacheType)
	if cacheType == cache.CacheHitTypeSemantic && similarity > 0 {
		w.Header().Set("X-Gateway-Cache-Similarity", fmt.Sprintf("%.4f", similarity))
	}
}

func cloneSingleStreamChunk(ch domain.CanonicalStreamChunk) domain.CanonicalStreamChunk {
	out := ch
	if ch.Usage != nil {
		u := *ch.Usage
		out.Usage = &u
	}
	if ch.Choices != nil {
		choices := make([]domain.CanonicalStreamChoice, len(ch.Choices))
		for i, c := range ch.Choices {
			choices[i] = c
			if c.FinishReason != nil {
				fr := *c.FinishReason
				choices[i].FinishReason = &fr
			}
			if c.Delta.ToolCalls != nil {
				tcs := make([]domain.CanonicalToolCall, len(c.Delta.ToolCalls))
				for j, tc := range c.Delta.ToolCalls {
					tcs[j] = tc
					if tc.Index != nil {
						idx := *tc.Index
						tcs[j].Index = &idx
					}
				}
				choices[i].Delta.ToolCalls = tcs
			}
		}
		out.Choices = choices
	}
	return out
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

const (
	maxRoutingTags     = 64
	maxRoutingTagBytes = 128
)

func appendUniqueRoutingTag(tags []string, tag string) []string {
	tag = strings.TrimSpace(tag)
	if tag == "" || len(tag) > maxRoutingTagBytes {
		return tags
	}
	for _, existing := range tags {
		if strings.EqualFold(strings.TrimSpace(existing), tag) {
			return tags
		}
	}
	return append(tags, tag)
}

// normalizeAndDeduplicateTags validates tag count/byte bounds and deduplicates
// case-insensitively in O(n) so caller-supplied tags cannot trigger O(n^2) scans.
func normalizeAndDeduplicateTags(tags []string) ([]string, *domain.GatewayError) {
	out := make([]string, 0, min(len(tags), maxRoutingTags))
	seen := make(map[string]struct{}, len(tags))
	for _, raw := range tags {
		tag := strings.TrimSpace(raw)
		if tag == "" {
			continue
		}
		if len(tag) > maxRoutingTagBytes {
			return nil, &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "routing_tag_too_long",
				Message:    fmt.Sprintf("routing tag exceeds %d bytes", maxRoutingTagBytes),
			}
		}
		key := strings.ToLower(tag)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, tag)
	}
	if len(out) > maxRoutingTags {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "too_many_routing_tags",
			Message:    fmt.Sprintf("at most %d routing tags are allowed", maxRoutingTags),
		}
	}
	return out, nil
}

type routingTagCollector struct {
	tags []string
	seen map[string]struct{}
}

func newRoutingTagCollector(initial []string) *routingTagCollector {
	c := &routingTagCollector{seen: make(map[string]struct{}, min(len(initial)+1, maxRoutingTags+1))}
	for _, tag := range initial {
		_ = c.add(tag)
	}
	return c
}

func (c *routingTagCollector) add(raw string) *domain.GatewayError {
	tag := strings.TrimSpace(raw)
	if tag == "" {
		return nil
	}
	if len(tag) > maxRoutingTagBytes {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "routing_tag_too_long",
			Message:    fmt.Sprintf("routing tag exceeds %d bytes", maxRoutingTagBytes),
		}
	}
	key := strings.ToLower(tag)
	if _, dup := c.seen[key]; dup {
		return nil
	}
	if len(c.tags) >= maxRoutingTags {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "too_many_routing_tags",
			Message:    fmt.Sprintf("at most %d routing tags are allowed", maxRoutingTags),
		}
	}
	c.seen[key] = struct{}{}
	c.tags = append(c.tags, tag)
	return nil
}

func (s *GatewayServer) applyChatRoutingHints(r *http.Request, idCtx *domain.IdentityContext, chatReq *domain.CanonicalChatRequest) *domain.GatewayError {
	if chatReq == nil {
		return nil
	}
	return s.applyRoutingHints(r, idCtx, &chatReq.GoRouteExtensions)
}

func (s *GatewayServer) applyRoutingHints(r *http.Request, idCtx *domain.IdentityContext, extPtr **domain.GoRouteExtensions) *domain.GatewayError {
	if extPtr != nil && *extPtr != nil && len((*extPtr).Tags) > 0 {
		normalized, gwErr := normalizeAndDeduplicateTags((*extPtr).Tags)
		if gwErr != nil {
			return gwErr
		}
		(*extPtr).Tags = normalized
	}
	defaultPriority := 0
	allowStrategyOverride := false
	allowClientHedge := false
	if s != nil && s.cfg != nil {
		if s.cfg.Router.Scheduler.Enabled {
			defaultPriority = s.cfg.Router.Scheduler.DefaultPriority
		}
		allowStrategyOverride = s.cfg.Router.AllowStrategyOverride
		allowClientHedge = s.cfg.Router.AllowClientHedgeOverride
	}
	if gwErr := applyRoutingHintHeadersToExtensions(r, idCtx, extPtr, defaultPriority, allowClientHedge); gwErr != nil {
		return gwErr
	}
	if !allowClientHedge && extPtr != nil && *extPtr != nil {
		(*extPtr).HedgeAfterMs = 0
	}
	return enforceRoutingHintPoliciesOnExtensions(idCtx, extPtr, allowStrategyOverride)
}

func applyRoutingHintHeadersToExtensions(r *http.Request, idCtx *domain.IdentityContext, extPtr **domain.GoRouteExtensions, defaultPriority int, allowClientHedge bool) *domain.GatewayError {
	if r == nil || extPtr == nil {
		return nil
	}
	ensureExt := func() *domain.GoRouteExtensions {
		if *extPtr == nil {
			*extPtr = &domain.GoRouteExtensions{}
		}
		return *extPtr
	}

	if v := strings.TrimSpace(r.Header.Get("X-Gateway-Allowed-Region")); v != "" {
		ext := ensureExt()
		if strings.TrimSpace(ext.AllowedRegion) == "" {
			ext.AllowedRegion = v
		}
	}
	if v := strings.TrimSpace(r.Header.Get("X-Gateway-Session-Id")); v != "" {
		ext := ensureExt()
		if strings.TrimSpace(ext.SessionID) == "" {
			ext.SessionID = v
		}
	}
	if v := strings.TrimSpace(r.Header.Get("X-Gateway-Preferred-Deployment-Id")); v != "" {
		ext := ensureExt()
		if strings.TrimSpace(ext.PreferredDeploymentID) == "" {
			ext.PreferredDeploymentID = v
		}
	}
	if v := strings.TrimSpace(r.Header.Get("X-Gateway-Priority")); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			if p > 0 {
				ext := ensureExt()
				if ext.Priority == 0 {
					ext.Priority = p
				}
			} else {
				// Explicit non-positive priority would otherwise rank a caller above
				// every other request (lower value wins). Prefer the configured
				// default, honor an explicit key/team floor, or reject the bypass.
				floor := effectiveMinPriorityRank(idCtx)
				if floor <= 0 {
					if defaultPriority > 0 {
						ext := ensureExt()
						ext.Priority = defaultPriority
					} else {
						return &domain.GatewayError{
							StatusCode: http.StatusBadRequest,
							Type:       domain.ErrorTypeInvalidRequest,
							Code:       "invalid_priority",
							Message:    "X-Gateway-Priority must be a positive integer",
						}
					}
				}
			}
		}
	} else if defaultPriority > 0 && (*extPtr == nil || (*extPtr).Priority == 0) {
		ext := ensureExt()
		ext.Priority = defaultPriority
	}
	if v := strings.TrimSpace(r.Header.Get("X-Gateway-Hedge-After-Ms")); v != "" && allowClientHedge {
		if ms, err := strconv.Atoi(v); err == nil && ms > 0 {
			ext := ensureExt()
			if ext.HedgeAfterMs == 0 {
				ext.HedgeAfterMs = ms
			}
		}
	}
	if v := strings.TrimSpace(r.Header.Get("X-Gateway-Drop-Params")); v != "" {
		if drop, err := strconv.ParseBool(v); err == nil {
			ext := ensureExt()
			if ext.DropUnsupportedParams == nil {
				ext.DropUnsupportedParams = &drop
			}
		}
	}
	if v := strings.TrimSpace(r.Header.Get("X-Gateway-Routing-Strategy")); v != "" {
		ext := ensureExt()
		if strings.TrimSpace(ext.RoutingStrategy) == "" {
			ext.RoutingStrategy = v
		}
	}

	var initialTags []string
	if *extPtr != nil {
		initialTags = (*extPtr).Tags
	}
	tags := newRoutingTagCollector(initialTags)

	for _, raw := range r.Header.Values("X-Gateway-Tags") {
		for _, part := range strings.Split(raw, ",") {
			if err := tags.add(part); err != nil {
				return err
			}
		}
	}

	var tagHeaderKeys []string
	for k := range r.Header {
		if len(k) > len("X-Gateway-Tag-") && strings.EqualFold(k[:len("X-Gateway-Tag-")], "X-Gateway-Tag-") {
			tagHeaderKeys = append(tagHeaderKeys, k)
		}
	}
	sort.Strings(tagHeaderKeys)
	for _, k := range tagHeaderKeys {
		suffix := strings.ToLower(strings.TrimSpace(k[len("X-Gateway-Tag-"):]))
		for _, raw := range r.Header.Values(k) {
			for _, part := range strings.Split(raw, ",") {
				item := strings.TrimSpace(part)
				if item == "" {
					continue
				}
				if strings.HasPrefix(item, "&") || strings.HasPrefix(item, "!") || strings.Contains(item, ":") || suffix == "" || isAllASCIIDigits(suffix) {
					if err := tags.add(item); err != nil {
						return err
					}
					continue
				}
				if !strings.EqualFold(suffix, item) {
					if err := tags.add(suffix + ":" + item); err != nil {
						return err
					}
				}
				if err := tags.add(item); err != nil {
					return err
				}
			}
		}
	}
	if len(tags.tags) > 0 || (*extPtr != nil && len((*extPtr).Tags) > 0) {
		ext := ensureExt()
		ext.Tags = tags.tags
	}
	return nil
}

func enforceRoutingHintPoliciesOnExtensions(idCtx *domain.IdentityContext, extPtr **domain.GoRouteExtensions, allowStrategyOverride bool) *domain.GatewayError {
	if extPtr == nil {
		return nil
	}
	ext := *extPtr
	minRank := effectiveMinPriorityRank(idCtx)
	if ext != nil && ext.Priority < 0 {
		ext.Priority = 0
	}
	if minRank > 0 {
		if ext == nil {
			ext = &domain.GoRouteExtensions{}
			*extPtr = ext
		}
		if ext.Priority < minRank {
			ext.Priority = minRank
		}
	}

	if idCtx != nil && ext != nil && len(ext.Tags) > 0 {
		for _, raw := range ext.Tags {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			base := trimmed
			if strings.HasPrefix(base, "&") || strings.HasPrefix(base, "!") {
				base = strings.TrimSpace(base[1:])
			}
			if base == "" {
				continue
			}
			if len(idCtx.KeyAllowedRoutingTags) > 0 && !routingTagMatchesAllowlist(base, idCtx.KeyAllowedRoutingTags) {
				return &domain.GatewayError{
					StatusCode: http.StatusForbidden,
					Type:       domain.ErrorTypePermission,
					Code:       "routing_tag_not_allowed",
					Message:    fmt.Sprintf("Routing tag %q is not permitted by virtual key allowed_routing_tags policy", trimmed),
				}
			}
			if len(idCtx.ProjectAllowedRoutingTags) > 0 && !routingTagMatchesAllowlist(base, idCtx.ProjectAllowedRoutingTags) {
				return &domain.GatewayError{
					StatusCode: http.StatusForbidden,
					Type:       domain.ErrorTypePermission,
					Code:       "routing_tag_not_allowed",
					Message:    fmt.Sprintf("Routing tag %q is not permitted by project allowed_routing_tags policy", trimmed),
				}
			}
			if len(idCtx.TeamAllowedRoutingTags) > 0 && !routingTagMatchesAllowlist(base, idCtx.TeamAllowedRoutingTags) {
				return &domain.GatewayError{
					StatusCode: http.StatusForbidden,
					Type:       domain.ErrorTypePermission,
					Code:       "routing_tag_not_allowed",
					Message:    fmt.Sprintf("Routing tag %q is not permitted by team allowed_routing_tags policy", trimmed),
				}
			}
		}
	}

	if ext != nil && strings.TrimSpace(ext.RoutingStrategy) != "" {
		if !allowStrategyOverride {
			ext.RoutingStrategy = ""
		} else {
			rawStrat := strings.TrimSpace(ext.RoutingStrategy)
			normalized := domain.NormalizeRoutingStrategy(domain.RoutingStrategy(rawStrat))
			if !domain.IsValidRoutingStrategy(normalized) {
				return &domain.GatewayError{
					StatusCode: http.StatusBadRequest,
					Type:       domain.ErrorTypeInvalidRequest,
					Code:       "invalid_routing_strategy",
					Message:    fmt.Sprintf("Unsupported routing_strategy override %q", ext.RoutingStrategy),
				}
			}
			ext.RoutingStrategy = string(normalized)
		}
	}
	return nil
}

func effectiveMinPriorityRank(idCtx *domain.IdentityContext) int {
	if idCtx == nil {
		return 0
	}
	floor := idCtx.KeyMinPriorityRank
	if idCtx.TeamMinPriorityRank > floor {
		floor = idCtx.TeamMinPriorityRank
	}
	if floor < 0 {
		return 0
	}
	return floor
}

func routingTagMatchesAllowlist(base string, allowlist []string) bool {
	for _, pat := range allowlist {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		if pat == "*" {
			return true
		}
		if strings.HasSuffix(pat, "*") {
			prefix := pat[:len(pat)-1]
			if len(base) >= len(prefix) && strings.EqualFold(base[:len(prefix)], prefix) {
				return true
			}
			continue
		}
		if !strings.Contains(base, "*") && strings.EqualFold(base, pat) {
			return true
		}
	}
	return false
}

func setRoutingTelemetryHeaders(w http.ResponseWriter, meta *router.ExecutionMeta) {
	if w == nil || meta == nil {
		return
	}
	w.Header().Set("X-Gateway-Latency-Ms", strconv.FormatInt(meta.LatencyMs, 10))
	w.Header().Set("X-Gateway-Routing-Micros", strconv.FormatInt(meta.RoutingMicros, 10))
	w.Header().Set("X-Gateway-Retry-Count", strconv.Itoa(meta.RetryCount))
	w.Header().Set("X-Gateway-Fallback-Attempted", strconv.FormatBool(meta.FallbackAttempted))
	w.Header().Set("X-Gateway-Tier-Stepdowns", strconv.Itoa(meta.TierStepdowns))
	if meta.WinningDeployment != nil && meta.WinningDeployment.ID != "" {
		w.Header().Set("X-Gateway-Deployment-Id", meta.WinningDeployment.ID)
	}
	if len(meta.DroppedParams) > 0 {
		w.Header().Set("X-Gateway-Dropped-Params", strings.Join(meta.DroppedParams, ","))
	}
	routeReason := strings.TrimSpace(meta.FallbackReason)
	if routeReason == "" && meta.RouteDecision != nil {
		routeReason = strings.TrimSpace(meta.RouteDecision.Reason)
	}
	if routeReason != "" {
		w.Header().Set("X-Gateway-Route-Reason", routeReason)
	}
	if meta.StreamContinued {
		w.Header().Set("X-Gateway-Stream-Continued", "true")
	}
}

func (s *GatewayServer) setDebugRoutingHeaders(w http.ResponseWriter, r *http.Request, meta *router.ExecutionMeta) {
	if s == nil || s.cfg == nil || !s.cfg.Router.DebugRoutingHeaders || w == nil || r == nil || meta == nil {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Gateway-Debug-Routing")), "true") {
		return
	}
	if len(meta.FallbackErrors) > 0 {
		w.Header().Set("X-Gateway-Fallback-Errors", strings.Join(meta.FallbackErrors, "; "))
	}
}

func (s *GatewayServer) emitRoutingTelemetryAndDebugHeaders(w http.ResponseWriter, r *http.Request, meta *router.ExecutionMeta) {
	setRoutingTelemetryHeaders(w, meta)
	s.setDebugRoutingHeaders(w, r, meta)
}

func setPreStreamSelectedHeaders(w http.ResponseWriter, dep *domain.Deployment, sseStarted bool) {
	if w == nil || sseStarted || dep == nil {
		return
	}
	if dep.ID != "" {
		w.Header().Set("X-Gateway-Deployment-Id", dep.ID)
	}
	if dep.GlobalModel != nil {
		if dep.GlobalModel.Provider != "" {
			w.Header().Set("X-Gateway-Provider", string(dep.GlobalModel.Provider))
		}
		if dep.GlobalModel.ModelName != "" {
			w.Header().Set("X-Gateway-Model", dep.GlobalModel.ModelName)
		}
		status := domain.ResolvePricingStatus(dep.GlobalModel)
		w.Header().Set("X-Gateway-Pricing-Status", string(status))
	}
}

func setPreStreamMCPHeaders(w http.ResponseWriter, tools []string, rounds int, sseStarted bool) {
	if w == nil || sseStarted || len(tools) == 0 {
		return
	}
	w.Header().Set("X-Gateway-MCP-Tools-Executed", strings.Join(tools, ","))
	if rounds > 0 {
		w.Header().Set("X-Gateway-MCP-Rounds", strconv.Itoa(rounds))
	}
}

func attachStreamDroppedParamsObserver(ctx context.Context, w http.ResponseWriter, sseStarted func() bool) context.Context {
	if w == nil {
		return ctx
	}
	return router.WithDroppedParamsObserver(ctx, func(params []string) {
		if sseStarted != nil && sseStarted() {
			return
		}
		if len(params) > 0 {
			w.Header().Set("X-Gateway-Dropped-Params", strings.Join(params, ","))
		} else {
			w.Header().Del("X-Gateway-Dropped-Params")
		}
	})
}

func (s *GatewayServer) attachStreamRouteMetaObserver(ctx context.Context, w http.ResponseWriter, r *http.Request, sseStarted func() bool) context.Context {
	if w == nil {
		return ctx
	}
	return router.WithRouteMetaObserver(ctx, func(meta *router.ExecutionMeta) {
		if sseStarted != nil && sseStarted() {
			return
		}
		s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
	})
}

// resolveToolExecutionMode determines whether MCP tool calls in chat completions
// should be auto-executed server-side ("server") or returned verbatim to the
// caller ("client"). Precedence:
//  1. X-Gateway-Tool-Execution header ("server" | "client")
//  2. X-Gateway-MCP-Auto-Execute header ("true"/"1" -> "server", "false"/"0" -> "client")
//  3. goroute_extensions.tool_execution ("server" | "client")
//  4. cfg.MCP.ToolExecutionDefault (defaults to "server")
func (s *GatewayServer) resolveToolExecutionMode(r *http.Request, chatReq *domain.CanonicalChatRequest) (string, error) {
	normalizeMode := func(raw, source string) (string, error) {
		v := strings.ToLower(strings.TrimSpace(raw))
		switch v {
		case "server", "client":
			return v, nil
		default:
			return "", &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_tool_execution_mode",
				Message:    fmt.Sprintf("Invalid %s value %q: expected \"server\" or \"client\"", source, raw),
			}
		}
	}

	if r != nil {
		if hdr := strings.TrimSpace(r.Header.Get("X-Gateway-Tool-Execution")); hdr != "" {
			return normalizeMode(hdr, "X-Gateway-Tool-Execution")
		}
		if autoExec := strings.TrimSpace(r.Header.Get("X-Gateway-MCP-Auto-Execute")); autoExec != "" {
			switch strings.ToLower(autoExec) {
			case "true", "1":
				return "server", nil
			case "false", "0":
				return "client", nil
			default:
				return "", &domain.GatewayError{
					StatusCode: http.StatusBadRequest,
					Type:       domain.ErrorTypeInvalidRequest,
					Code:       "invalid_tool_execution_mode",
					Message:    fmt.Sprintf("Invalid X-Gateway-MCP-Auto-Execute value %q: expected \"true\" or \"false\"", autoExec),
				}
			}
		}
	}

	if chatReq != nil && chatReq.GoRouteExtensions != nil {
		if ext := strings.TrimSpace(chatReq.GoRouteExtensions.ToolExecution); ext != "" {
			return normalizeMode(ext, "goroute_extensions.tool_execution")
		}
	}

	if s != nil && s.cfg != nil {
		if def := strings.TrimSpace(s.cfg.MCP.ToolExecutionDefault); def != "" {
			mode, err := normalizeMode(def, "mcp.tool_execution_default")
			if err == nil {
				return mode, nil
			}
		}
	}
	return "server", nil
}
