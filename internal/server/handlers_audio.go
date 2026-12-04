package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
)

const maxAudioUploadBytes = 25 * 1024 * 1024 // 25 MB

// handleAudioTranscriptions serves `POST /v1/audio/transcriptions` and `POST /audio/transcriptions`.
func (s *GatewayServer) handleAudioTranscriptions(w http.ResponseWriter, r *http.Request) {
	s.processAudioSTT(w, r, false)
}

// handleAudioTranslations serves `POST /v1/audio/translations` and `POST /audio/translations`.
func (s *GatewayServer) handleAudioTranslations(w http.ResponseWriter, r *http.Request) {
	s.processAudioSTT(w, r, true)
}

func (s *GatewayServer) processAudioSTT(w http.ResponseWriter, r *http.Request, isTranslation bool) {
	reqID := gatewayRequestID(r)
	w.Header().Set("X-Gateway-Request-Id", reqID)
	traceID := observability.TraceFromContext(r.Context()).TraceID

	idCtx := auth.IdentityFromContext(r.Context())
	if idCtx == nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "Missing virtual key identity context",
		})
		return
	}

	if r.ContentLength > maxAudioUploadBytes {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusRequestEntityTooLarge,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "file_too_large",
			Message:    fmt.Sprintf("Audio upload exceeds maximum allowed limit of %d bytes", maxAudioUploadBytes),
		})
		return
	}

	// Limit reader to prevent memory exhaustion
	r.Body = http.MaxBytesReader(w, r.Body, maxAudioUploadBytes)
	if err := r.ParseMultipartForm(maxAudioUploadBytes); err != nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_multipart_body",
			Message:    "Failed to parse multipart form: " + err.Error(),
		})
		return
	}

	file, header, err := r.FormFile("file")
	if err != nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_file",
			Message:    "audio file is required in 'file' form field",
		})
		return
	}
	defer file.Close()

	model := strings.TrimSpace(r.FormValue("model"))
	if model == "" {
		model = "whisper-1"
	}

	// 1. RBAC Model Allowlist + Custom Authorizer Check
	if err := s.authorizeInferenceModel(r.Context(), idCtx, model, r.Method, r.URL.Path); err != nil {
		s.collector.Record(observability.RequestObservation{StatusCode: http.StatusForbidden})
		domain.WriteHTTPError(w, err)
		return
	}

	// 2. Retryable Disk Spooling
	tmpFile, err := os.CreateTemp("", "gw-audio-*.tmp")
	if err != nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "spool_creation_failed",
			Message:    "Failed to create temporary audio spool: " + err.Error(),
		})
		return
	}
	spoolPath := tmpFile.Name()
	defer os.Remove(spoolPath)

	if _, err := io.Copy(tmpFile, file); err != nil {
		_ = tmpFile.Close()
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "spool_write_failed",
			Message:    "Failed to write audio spool: " + err.Error(),
		})
		return
	}
	_ = tmpFile.Close() // Close so readers can open concurrently

	// Audio tokenization varies by provider. Use the upload size and optional
	// prompt for a conservative preflight estimate rather than a fixed allowance.
	var sttExt *domain.GoRouteExtensions
	if gwErr := s.applyRoutingHints(r, idCtx, &sttExt); gwErr != nil {
		s.collector.Record(admissionFailureObservation(gwErr))
		domain.WriteHTTPError(w, gwErr)
		return
	}
	sttPrompt := r.FormValue("prompt")
	guardedPrompt, guardrailErr := s.evaluateNonChatTextGuardrails(r.Context(), w, r, idCtx, &model, sttExt, "audio_transcription", sttPrompt)
	if guardrailErr != nil {
		domain.WriteHTTPError(w, guardrailErr)
		return
	}
	sttPrompt = guardedPrompt[0]

	estTokens := ratelimit.EstimateAudioUploadTokens(model, header.Size, sttPrompt)
	quotaCtx, _, qErr := withRequestQuotaState(r.Context(), r, idCtx, "", nil, sttExt)
	if qErr != nil {
		domain.WriteHTTPError(w, qErr)
		return
	}
	r = r.WithContext(quotaCtx)
	releaseQuota, err := s.acquireModalityBudgetWithHeaders(w, r.Context(), idCtx, model, estTokens, reqID, func(gm *domain.GlobalModel) (int64, bool) {
		return finops.EstimateAudioSTTCostUpperBound(gm, header.Size)
	})
	if err != nil {
		s.collector.Record(admissionFailureObservation(err))
		domain.WriteHTTPError(w, err)
		return
	}

	sttReq := domain.CanonicalAudioTranscriptionRequest{
		RequestID:         reqID,
		Model:             model,
		FileName:          header.Filename,
		SpoolFilePath:     spoolPath,
		Language:          r.FormValue("language"),
		Prompt:            sttPrompt,
		ResponseFormat:    r.FormValue("response_format"),
		GoRouteExtensions: sttExt,
	}
	sttReq.IsTranslation = isTranslation

	resp, meta, err := s.reliability.ExecuteAudioTranscription(r.Context(), idCtx, &sttReq)
	if err != nil {
		releaseQuota(-1, -1)
		s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
		s.collector.Record(observability.RequestObservation{StatusCode: http.StatusBadGateway})
		domain.WriteHTTPError(w, err)
		return
	}

	// Derive the winning deployment and authoritative STT cost immediately after
	// upstream success so post-upstream output-guardrail rejections still settle the
	// real observed spend instead of releasing the reservation for $0.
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
	costMicros := finops.CalculateAudioSTTCostMicros(gm, resp.DurationMs)
	pricingStatus := domain.ResolvePricingStatus(gm)

	var provenance string
	resolvedModel := strings.TrimSpace(sttReq.ResolvedModel)
	if gm != nil {
		provenance = gm.PricingProvenanceSource
		if resolvedModel == "" && strings.TrimSpace(gm.ModelName) != "" {
			resolvedModel = gm.ModelName
		}
	}
	if resolvedModel == "" {
		resolvedModel = model
	}
	provider := domain.ProviderType("")
	if gm != nil {
		provider = gm.Provider
	}

	settled := false
	settleSTT := func(statusCode int) bool {
		if settled {
			return true
		}
		settled = true
		releaseQuota(estTokens, costMicros)
		return s.persistSpendEvent(w, r, domain.SpendEvent{
			RequestID:               reqID,
			TraceID:                 traceID,
			OrgID:                   idCtx.OrgID,
			TeamID:                  idCtx.TeamID,
			UserID:                  idCtx.UserID,
			VirtualKeyID:            idCtx.VirtualKeyID,
			Endpoint:                r.URL.Path,
			RequestedModel:          model,
			ResolvedModel:           resolvedModel,
			Provider:                provider,
			DeploymentID:            depID,
			PricingVersion:          pricingVer,
			PricingStatus:           pricingStatus,
			PricingProvenanceSource: provenance,
			CostMicros:              costMicros,
			LatencyMs:               meta.LatencyMs,
			StatusCode:              statusCode,
			Modality:                domain.ModalityAudioSTT,
			ModalityUnits:           map[string]any{"duration_ms": resp.DurationMs},
			CreatedAt:               time.Now().UTC(),
		})
	}

	resp.Text, err = s.sanitizeGuardrailText(r.Context(), idCtx.OrgID, resp.Text)
	if err != nil {
		settleSTT(modalityResponseStatus(err))
		domain.WriteHTTPError(w, err)
		return
	}
	if resp.Raw != nil {
		updated, _, sanitizeErr := s.sanitizeGuardrailValue(r.Context(), idCtx.OrgID, resp.Raw)
		if sanitizeErr != nil {
			settleSTT(modalityResponseStatus(sanitizeErr))
			domain.WriteHTTPError(w, sanitizeErr)
			return
		}
		resp.Raw = updated.(map[string]any)
	}
	if len(resp.Segments) > 0 {
		updated, _, sanitizeErr := s.sanitizeGuardrailValue(r.Context(), idCtx.OrgID, resp.Segments)
		if sanitizeErr != nil {
			settleSTT(modalityResponseStatus(sanitizeErr))
			domain.WriteHTTPError(w, sanitizeErr)
			return
		}
		resp.Segments = updated.([]any)
	}
	if len(resp.Words) > 0 {
		updated, _, sanitizeErr := s.sanitizeGuardrailValue(r.Context(), idCtx.OrgID, resp.Words)
		if sanitizeErr != nil {
			settleSTT(modalityResponseStatus(sanitizeErr))
			domain.WriteHTTPError(w, sanitizeErr)
			return
		}
		resp.Words = updated.([]any)
	}

	var latencyMs int64
	if meta != nil {
		latencyMs = meta.LatencyMs
	}
	s.collector.Record(observability.RequestObservation{
		Provider:       string(provider),
		DeploymentID:   depID,
		DeploymentName: depName,
		Model:          model,
		StatusCode:     http.StatusOK,
		LatencyMs:      latencyMs,
		CostMicros:     costMicros,
	})
	logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
		Model:      model,
		Provider:   string(provider),
		CostMicros: costMicros,
	})

	w.Header().Set("X-Gateway-Provider", string(provider))
	w.Header().Set("X-Gateway-Cost-Micros", strconv.FormatInt(costMicros, 10))
	w.Header().Set("X-Gateway-Pricing-Status", string(pricingStatus))
	s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)

	if !settleSTT(http.StatusOK) {
		return
	}
	if sttReq.ResponseFormat == "text" {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(resp.Text))
	} else {
		w.Header().Set("Content-Type", "application/json")
		if resp.Raw != nil {
			_ = json.NewEncoder(w).Encode(resp.Raw)
		} else {
			_ = json.NewEncoder(w).Encode(map[string]any{"text": resp.Text, "duration_ms": resp.DurationMs})
		}
	}

	logger.InfoContext(r.Context(), "Audio transcription completed",
		slog.String("component", "audio"),
		slog.String("request_id", reqID),
		slog.String("model", model),
		slog.Int64("duration_ms", resp.DurationMs),
		slog.Int64("cost_micros", costMicros),
		slog.Int64("latency_ms", meta.LatencyMs),
	)
}

// handleAudioSpeech serves `POST /v1/audio/speech` and `POST /audio/speech`.
func (s *GatewayServer) handleAudioSpeech(w http.ResponseWriter, r *http.Request) {
	reqID := gatewayRequestID(r)
	w.Header().Set("X-Gateway-Request-Id", reqID)
	traceID := observability.TraceFromContext(r.Context()).TraceID

	idCtx := auth.IdentityFromContext(r.Context())
	if idCtx == nil {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "Missing virtual key identity context",
		})
		return
	}

	var raw domain.CanonicalAudioSpeechRequest
	if gwErr := decodeBoundedJSON(w, r, maxDataPlaneSmallBodyBytes, &raw, "Failed to parse speech request"); gwErr != nil {
		domain.WriteHTTPError(w, gwErr)
		return
	}
	raw.RequestID = reqID
	raw.IdempotencyKey = strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	raw.Model = strings.TrimSpace(raw.Model)
	if raw.Model == "" {
		raw.Model = "tts-1"
	}
	if strings.TrimSpace(raw.Input) == "" {
		domain.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_input",
			Message:    "input text cannot be empty",
		})
		return
	}
	if raw.Voice == "" {
		raw.Voice = "alloy"
	}

	// 1. RBAC Model Allowlist + Custom Authorizer Check
	if err := s.authorizeInferenceModel(r.Context(), idCtx, raw.Model, r.Method, r.URL.Path); err != nil {
		s.collector.Record(observability.RequestObservation{StatusCode: http.StatusForbidden})
		domain.WriteHTTPError(w, err)
		return
	}
	if gwErr := s.applyRoutingHints(r, idCtx, &raw.GoRouteExtensions); gwErr != nil {
		s.collector.Record(admissionFailureObservation(gwErr))
		domain.WriteHTTPError(w, gwErr)
		return
	}

	guardedInput, guardrailErr := s.evaluateNonChatTextGuardrails(r.Context(), w, r, idCtx, &raw.Model, raw.GoRouteExtensions, "audio_speech", raw.Input)
	if guardrailErr != nil {
		domain.WriteHTTPError(w, guardrailErr)
		return
	}
	raw.Input = guardedInput[0]

	quotaCtx, _, qErr := withRequestQuotaState(r.Context(), r, idCtx, "", nil, raw.GoRouteExtensions)
	if qErr != nil {
		domain.WriteHTTPError(w, qErr)
		return
	}
	r = r.WithContext(quotaCtx)
	// TTS quota follows the target model's text token profile.
	estTokens := ratelimit.EstimateTextTokens(raw.Input, ratelimit.ResolveTokenizerProfile(raw.Model))
	releaseQuota, err := s.acquireModalityBudgetWithHeaders(w, r.Context(), idCtx, raw.Model, estTokens, reqID, func(gm *domain.GlobalModel) (int64, bool) {
		return finops.EstimateAudioTTSCostUpperBound(gm, len([]rune(raw.Input)))
	})
	if err != nil {
		s.collector.Record(admissionFailureObservation(err))
		domain.WriteHTTPError(w, err)
		return
	}

	stream, contentType, meta, err := s.reliability.ExecuteAudioSpeech(r.Context(), idCtx, &raw)
	if err != nil {
		releaseQuota(-1, -1)
		s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
		s.collector.Record(observability.RequestObservation{StatusCode: http.StatusBadGateway})
		domain.WriteHTTPError(w, err)
		return
	}
	defer stream.Close()

	var gm *domain.GlobalModel
	var depID, depName string
	var provider domain.ProviderType
	var pricingVer int
	var provenance string
	if meta != nil && meta.WinningDeployment != nil {
		depID = meta.WinningDeployment.ID
		depName = meta.WinningDeployment.DeploymentName
		gm = meta.WinningDeployment.GlobalModel
		if gm != nil {
			provider = gm.Provider
			pricingVer = gm.PricingVersion
			provenance = gm.PricingProvenanceSource
		}
	}

	costMicros := finops.CalculateAudioTTSCostMicros(gm, len([]rune(raw.Input)))
	releaseQuota(estTokens, costMicros)
	pricingStatus := domain.ResolvePricingStatus(gm)

	var latencyMs, routingMicros int64
	if meta != nil {
		latencyMs = meta.LatencyMs
		routingMicros = meta.RoutingMicros
	}

	s.collector.Record(observability.RequestObservation{
		Provider:       string(provider),
		DeploymentID:   depID,
		DeploymentName: depName,
		Model:          raw.Model,
		StatusCode:     http.StatusOK,
		LatencyMs:      latencyMs,
		RoutingMicros:  routingMicros,
		CostMicros:     costMicros,
	})
	logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
		Model:      raw.Model,
		Provider:   string(provider),
		CostMicros: costMicros,
	})

	safeContentType := "audio/mpeg"
	if mt, params, err := mime.ParseMediaType(contentType); err == nil &&
		(strings.HasPrefix(mt, "audio/") || mt == "application/octet-stream") {
		if formatted := mime.FormatMediaType(mt, params); formatted != "" {
			safeContentType = formatted
		} else {
			safeContentType = mt
		}
	}
	w = newProgressDeadlineWriter(w, s.streamWriteTimeout())
	w.Header().Set("Content-Type", safeContentType)
	w.Header().Set("X-Gateway-Provider", string(provider))
	w.Header().Set("X-Gateway-Cost-Micros", strconv.FormatInt(costMicros, 10))
	w.Header().Set("X-Gateway-Pricing-Status", string(pricingStatus))
	s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}

	bytesWritten, copyErr := io.Copy(&flushingResponseWriter{w: w, flusher: flusher}, stream)
	statusCode := http.StatusOK
	if copyErr != nil {
		statusCode = streamAccountingStatusCode(r.Context(), copyErr)
		logger.WarnContext(r.Context(), "Audio speech stream interrupted",
			slog.String("component", "audio"),
			slog.String("request_id", reqID),
			slog.String("error", copyErr.Error()),
			slog.Int64("bytes_written", bytesWritten),
		)
	}

	if s.spendWorker != nil {
		resolvedModel := strings.TrimSpace(raw.ResolvedModel)
		if resolvedModel == "" && gm != nil && strings.TrimSpace(gm.ModelName) != "" {
			resolvedModel = gm.ModelName
		}
		if resolvedModel == "" {
			resolvedModel = raw.Model
		}
		spendCtx, spendCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Second)
		defer spendCancel()
		if spendErr := s.spendWorker.Record(spendCtx, enrichSpendEventFromContext(r.Context(), domain.SpendEvent{
			RequestID:               reqID,
			TraceID:                 traceID,
			OrgID:                   idCtx.OrgID,
			TeamID:                  idCtx.TeamID,
			UserID:                  idCtx.UserID,
			VirtualKeyID:            idCtx.VirtualKeyID,
			Endpoint:                r.URL.Path,
			RequestedModel:          raw.Model,
			ResolvedModel:           resolvedModel,
			Provider:                provider,
			DeploymentID:            depID,
			PricingVersion:          pricingVer,
			PricingStatus:           pricingStatus,
			PricingProvenanceSource: provenance,
			CostMicros:              costMicros,
			LatencyMs:               latencyMs,
			StatusCode:              statusCode,
			IsStream:                true,
			Modality:                domain.ModalityAudioTTS,
			ModalityUnits:           map[string]any{"character_count": len(raw.Input)},
			CreatedAt:               time.Now().UTC(),
		})); spendErr != nil {
			logger.WarnContext(r.Context(), "Failed to persist TTS spend event",
				slog.String("component", "audio"),
				slog.String("request_id", reqID),
				slog.String("error", spendErr.Error()),
			)
		}
	}

	logger.InfoContext(r.Context(), "Audio speech synthesis completed",
		slog.String("component", "audio"),
		slog.String("request_id", reqID),
		slog.String("model", raw.Model),
		slog.Int("character_count", len(raw.Input)),
		slog.Int64("bytes_streamed", bytesWritten),
		slog.Int64("cost_micros", costMicros),
		slog.Int64("latency_ms", latencyMs),
	)
}

type flushingResponseWriter struct {
	w       io.Writer
	flusher http.Flusher
}

func (fw *flushingResponseWriter) Write(p []byte) (int, error) {
	n, err := fw.w.Write(p)
	if n > 0 && fw.flusher != nil {
		fw.flusher.Flush()
	}
	return n, err
}
