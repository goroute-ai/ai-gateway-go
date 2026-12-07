package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
)

const maxImageUploadBytes = 20 << 20
const maxImagesPerRequest = 10

func readImageMultipart(w http.ResponseWriter, r *http.Request, requirePrompt bool) (imageData []byte, imageName string, maskData []byte, maskName string, err error) {
	r.Body = http.MaxBytesReader(w, r.Body, 2*maxImageUploadBytes+(1<<20))
	if err = r.ParseMultipartForm(1 << 20); err != nil {
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	image, imageHeader, openErr := r.FormFile("image")
	if openErr != nil {
		err = fmt.Errorf("image is required in 'image' form field")
		return
	}
	defer func() { _ = image.Close() }()
	imageData, err = io.ReadAll(io.LimitReader(image, maxImageUploadBytes+1))
	if err != nil {
		return
	}
	if len(imageData) > maxImageUploadBytes {
		err = fmt.Errorf("image exceeds maximum size of %d bytes", maxImageUploadBytes)
		return
	}
	if !bytes.HasPrefix(imageData, []byte("\x89PNG\r\n\x1a\n")) {
		err = fmt.Errorf("image must be a PNG file")
		return
	}
	imageName = filepath.Base(imageHeader.Filename)
	if requirePrompt && strings.TrimSpace(r.FormValue("prompt")) == "" {
		err = fmt.Errorf("prompt is required for image edits")
		return
	}
	if mask, maskHeader, maskErr := r.FormFile("mask"); maskErr == nil {
		defer func() { _ = mask.Close() }()
		maskData, err = io.ReadAll(io.LimitReader(mask, maxImageUploadBytes+1))
		if err != nil {
			return
		}
		if len(maskData) > maxImageUploadBytes {
			err = fmt.Errorf("mask exceeds maximum size of %d bytes", maxImageUploadBytes)
			return
		}
		if !bytes.HasPrefix(maskData, []byte("\x89PNG\r\n\x1a\n")) {
			err = fmt.Errorf("mask must be a PNG file")
			return
		}
		maskName = filepath.Base(maskHeader.Filename)
	}
	return
}

// handleImageGenerations serves `POST /v1/images/generations` and `POST /images/generations`.
func (s *GatewayServer) handleImageGenerations(w http.ResponseWriter, r *http.Request) {
	reqID := gatewayRequestID(r)
	w.Header().Set("X-Gateway-Request-Id", reqID)
	traceID := observability.TraceFromContext(r.Context()).TraceID

	idCtx := auth.IdentityFromContext(r.Context())
	if idCtx == nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "Missing virtual key identity context",
		})
		return
	}

	var req domain.CanonicalImageRequest
	if gwErr := decodeBoundedJSON(w, r, maxDataPlaneSmallBodyBytes, &req, "Failed to parse Image Generation request body"); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}

	req.RequestID = reqID
	req.IdempotencyKey = strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	req.Model = strings.TrimSpace(req.Model)
	if req.Model == "" {
		req.Model = "dall-e-3"
	}
	if strings.TrimSpace(req.Prompt) == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_prompt",
			Message:    "prompt parameter cannot be empty",
		})
		return
	}
	if req.N <= 0 {
		req.N = 1
	}
	if req.N > maxImagesPerRequest {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_image_count", Message: fmt.Sprintf("n must be between 1 and %d", maxImagesPerRequest)})
		return
	}

	// 1. RBAC Model Allowlist + Custom Authorizer Check
	if err := s.authorizeInferenceModel(r.Context(), idCtx, req.Model, r.Method, r.URL.Path); err != nil {
		s.collector.Record(observability.RequestObservation{StatusCode: http.StatusForbidden})
		httpx.WriteHTTPError(w, err)
		return
	}
	if gwErr := s.applyRoutingHints(r, idCtx, &req.GoRouteExtensions); gwErr != nil {
		s.collector.Record(admissionFailureObservation(gwErr))
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	guardedPrompt, guardrailErr := s.evaluateNonChatTextGuardrails(r.Context(), w, r, idCtx, &req.Model, req.GoRouteExtensions, "image_generation", req.Prompt)
	if guardrailErr != nil {
		httpx.WriteHTTPError(w, guardrailErr)
		return
	}
	req.Prompt = guardedPrompt[0]

	// Include the prompt size as well as each generated image's work allowance.
	estTokens := ratelimit.EstimateImageGenerationTokens(req.Model, req.Prompt, req.N)
	quotaCtx, _, qErr := withRequestQuotaState(r.Context(), r, idCtx, req.User, nil, req.GoRouteExtensions)
	if qErr != nil {
		httpx.WriteHTTPError(w, qErr)
		return
	}
	r = r.WithContext(quotaCtx)
	releaseQuota, err := s.acquireModalityBudgetWithHeaders(r.Context(), w, idCtx, req.Model, estTokens, reqID, func(gm *domain.GlobalModel) (int64, bool) {
		return finops.EstimateImageCostUpperBound(gm, req.Quality, req.Size, req.N)
	})
	if err != nil {
		s.collector.Record(admissionFailureObservation(err))
		httpx.WriteHTTPError(w, err)
		return
	}

	resp, meta, err := s.reliability.ExecuteImage(r.Context(), idCtx, &req)
	if err != nil {
		releaseQuota(-1, -1)
		s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
		s.collector.Record(observability.RequestObservation{
			StatusCode: http.StatusBadGateway,
		})
		httpx.WriteHTTPError(w, err)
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

	numImages := len(resp.Data)
	if numImages <= 0 {
		numImages = req.N
	}
	costMicros := finops.CalculateImageCostMicros(gm, req.Quality, req.Size, numImages)
	releaseQuota(estTokens, costMicros)
	outputErr := s.sanitizeImagePrompts(r.Context(), idCtx.OrgID, resp.Data)
	status := modalityResponseStatus(outputErr)
	pricingStatus := domain.ResolvePricingStatus(gm)

	s.collector.Record(observability.RequestObservation{
		Provider:       string(resp.Provider),
		DeploymentID:   depID,
		DeploymentName: depName,
		Model:          resp.Model,
		StatusCode:     status,
		LatencyMs:      meta.LatencyMs,
		RoutingMicros:  meta.RoutingMicros,
		CostMicros:     costMicros,
	})
	logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
		Model:      resp.Model,
		Provider:   string(resp.Provider),
		CostMicros: costMicros,
	})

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
		Endpoint:                r.URL.Path,
		RequestedModel:          req.Model,
		ResolvedModel:           resp.Model,
		Provider:                resp.Provider,
		DeploymentID:            depID,
		PricingVersion:          pricingVer,
		PricingStatus:           pricingStatus,
		PricingProvenanceSource: provenance,
		CostMicros:              costMicros,
		LatencyMs:               meta.LatencyMs,
		StatusCode:              status,
		Modality:                domain.ModalityImage,
		ModalityUnits: map[string]any{
			"images_count": numImages,
			"quality":      req.Quality,
			"size":         req.Size,
		},
		CreatedAt: time.Now().UTC(),
	}) {
		return
	}
	if outputErr != nil {
		httpx.WriteHTTPError(w, outputErr)
		return
	}
	_ = json.NewEncoder(w).Encode(resp)

	logger.InfoContext(r.Context(), "Image generation completed",
		slog.String("component", "images"),
		slog.String("request_id", reqID),
		slog.String("model", resp.Model),
		slog.Int("count", numImages),
		slog.Int64("cost_micros", costMicros),
		slog.Int64("latency_ms", meta.LatencyMs),
	)
}

// handleImageEdits serves `POST /v1/images/edits` and `POST /images/edits`.
func (s *GatewayServer) handleImageEdits(w http.ResponseWriter, r *http.Request) {
	reqID := gatewayRequestID(r)
	w.Header().Set("X-Gateway-Request-Id", reqID)

	idCtx := auth.IdentityFromContext(r.Context())
	if idCtx == nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "Missing virtual key identity context",
		})
		return
	}

	imageData, imageName, maskData, maskName, err := readImageMultipart(w, r, true)
	if err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_multipart",
			Message:    "Invalid image edit upload: " + err.Error(),
		})
		return
	}

	prompt := strings.TrimSpace(r.FormValue("prompt"))
	if prompt == "" {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_prompt",
			Message:    "Field 'prompt' is required for image edits",
		})
		return
	}

	model := strings.TrimSpace(r.FormValue("model"))
	if model == "" {
		model = "dall-e-2"
	}

	if err := s.authorizeInferenceModel(r.Context(), idCtx, model, r.Method, r.URL.Path); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	var editExt *domain.GoRouteExtensions
	if gwErr := s.applyRoutingHints(r, idCtx, &editExt); gwErr != nil {
		s.collector.Record(admissionFailureObservation(gwErr))
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	guardedPrompt, guardrailErr := s.evaluateNonChatTextGuardrails(r.Context(), w, r, idCtx, &model, editExt, "image_edit", prompt)
	if guardrailErr != nil {
		httpx.WriteHTTPError(w, guardrailErr)
		return
	}
	prompt = guardedPrompt[0]

	n := 1
	if nStr := r.FormValue("n"); nStr != "" {
		parsed, parseErr := strconv.Atoi(nStr)
		if parseErr != nil || parsed < 1 || parsed > maxImagesPerRequest {
			httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_image_count", Message: fmt.Sprintf("n must be between 1 and %d", maxImagesPerRequest)})
			return
		}
		n = parsed
	}

	size := r.FormValue("size")
	if size == "" {
		size = "1024x1024"
	}

	req := domain.CanonicalImageRequest{
		RequestID:         reqID,
		IdempotencyKey:    strings.TrimSpace(r.Header.Get("Idempotency-Key")),
		Model:             model,
		Prompt:            prompt,
		N:                 n,
		Size:              size,
		GoRouteExtensions: editExt,
		Operation:         "edit",
		ImageData:         imageData,
		ImageFilename:     imageName,
		MaskData:          maskData,
		MaskFilename:      maskName,
	}
	estTokens := ratelimit.EstimateImageGenerationTokens(req.Model, req.Prompt, req.N)
	quotaCtx, _, qErr := withRequestQuotaState(r.Context(), r, idCtx, "", nil, req.GoRouteExtensions)
	if qErr != nil {
		httpx.WriteHTTPError(w, qErr)
		return
	}
	r = r.WithContext(quotaCtx)
	releaseQuota, err := s.acquireModalityBudgetWithHeaders(r.Context(), w, idCtx, req.Model, estTokens, reqID, func(gm *domain.GlobalModel) (int64, bool) {
		return finops.EstimateImageCostUpperBound(gm, "standard", req.Size, req.N)
	})
	if err != nil {
		s.collector.Record(admissionFailureObservation(err))
		httpx.WriteHTTPError(w, err)
		return
	}

	resp, meta, err := s.reliability.ExecuteImage(r.Context(), idCtx, &req)
	if err != nil {
		releaseQuota(-1, -1)
		s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
		httpx.WriteHTTPError(w, err)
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

	numImages := len(resp.Data)
	if numImages <= 0 {
		numImages = n
	}
	costMicros := finops.CalculateImageCostMicros(gm, "standard", size, numImages)
	releaseQuota(estTokens, costMicros)
	outputErr := s.sanitizeImagePrompts(r.Context(), idCtx.OrgID, resp.Data)
	status := modalityResponseStatus(outputErr)
	pricingStatus := domain.ResolvePricingStatus(gm)
	var provenance string
	if gm != nil {
		provenance = gm.PricingProvenanceSource
	}
	if !s.persistSpendEvent(w, r, domain.SpendEvent{
		ID:                      "sp_" + uuid.NewString(),
		RequestID:               reqID,
		OrgID:                   idCtx.OrgID,
		TeamID:                  idCtx.TeamID,
		UserID:                  idCtx.UserID,
		VirtualKeyID:            idCtx.VirtualKeyID,
		Endpoint:                "/v1/images/edits",
		Provider:                resp.Provider,
		RequestedModel:          model,
		ResolvedModel:           resp.Model,
		DeploymentID:            depID,
		PricingVersion:          pricingVer,
		PricingStatus:           pricingStatus,
		PricingProvenanceSource: provenance,
		CostMicros:              costMicros,
		StatusCode:              status,
		Modality:                domain.ModalityImage,
		ModalityUnits:           map[string]any{"images_count": numImages, "quality": "standard", "size": size},
		CreatedAt:               time.Now().UTC(),
	}) {
		return
	}

	s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
	w.Header().Set("Content-Type", "application/json")
	if outputErr != nil {
		httpx.WriteHTTPError(w, outputErr)
		return
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// handleImageVariations serves `POST /v1/images/variations` and `POST /images/variations`.
func (s *GatewayServer) handleImageVariations(w http.ResponseWriter, r *http.Request) {
	reqID := gatewayRequestID(r)
	w.Header().Set("X-Gateway-Request-Id", reqID)

	idCtx := auth.IdentityFromContext(r.Context())
	if idCtx == nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "Missing virtual key identity context",
		})
		return
	}

	imageData, imageName, _, _, err := readImageMultipart(w, r, false)
	if err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_multipart",
			Message:    "Invalid image variation upload: " + err.Error(),
		})
		return
	}

	model := strings.TrimSpace(r.FormValue("model"))
	if model == "" {
		model = "dall-e-2"
	}

	if err := s.authorizeInferenceModel(r.Context(), idCtx, model, r.Method, r.URL.Path); err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	var varExt *domain.GoRouteExtensions
	if gwErr := s.applyRoutingHints(r, idCtx, &varExt); gwErr != nil {
		s.collector.Record(admissionFailureObservation(gwErr))
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	if _, guardrailErr := s.evaluateNonChatTextGuardrails(r.Context(), w, r, idCtx, &model, varExt, "image_variation"); guardrailErr != nil {
		httpx.WriteHTTPError(w, guardrailErr)
		return
	}
	n := 1
	if nStr := r.FormValue("n"); nStr != "" {
		parsed, parseErr := strconv.Atoi(nStr)
		if parseErr != nil || parsed < 1 || parsed > maxImagesPerRequest {
			httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_image_count", Message: fmt.Sprintf("n must be between 1 and %d", maxImagesPerRequest)})
			return
		}
		n = parsed
	}

	size := r.FormValue("size")
	if size == "" {
		size = "1024x1024"
	}

	req := domain.CanonicalImageRequest{
		RequestID:         reqID,
		IdempotencyKey:    strings.TrimSpace(r.Header.Get("Idempotency-Key")),
		Model:             model,
		Prompt:            "Image variation",
		N:                 n,
		Size:              size,
		GoRouteExtensions: varExt,
		Operation:         "variation",
		ImageData:         imageData,
		ImageFilename:     imageName,
	}
	estTokens := ratelimit.EstimateImageGenerationTokens(req.Model, req.Prompt, req.N)
	quotaCtx, _, qErr := withRequestQuotaState(r.Context(), r, idCtx, "", nil, req.GoRouteExtensions)
	if qErr != nil {
		httpx.WriteHTTPError(w, qErr)
		return
	}
	r = r.WithContext(quotaCtx)
	releaseQuota, err := s.acquireModalityBudgetWithHeaders(r.Context(), w, idCtx, req.Model, estTokens, reqID, func(gm *domain.GlobalModel) (int64, bool) {
		return finops.EstimateImageCostUpperBound(gm, "standard", req.Size, req.N)
	})
	if err != nil {
		s.collector.Record(admissionFailureObservation(err))
		httpx.WriteHTTPError(w, err)
		return
	}

	resp, meta, err := s.reliability.ExecuteImage(r.Context(), idCtx, &req)
	if err != nil {
		releaseQuota(-1, -1)
		s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
		httpx.WriteHTTPError(w, err)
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

	numImages := len(resp.Data)
	if numImages <= 0 {
		numImages = n
	}
	costMicros := finops.CalculateImageCostMicros(gm, "standard", size, numImages)
	releaseQuota(estTokens, costMicros)
	outputErr := s.sanitizeImagePrompts(r.Context(), idCtx.OrgID, resp.Data)
	status := modalityResponseStatus(outputErr)
	pricingStatus := domain.ResolvePricingStatus(gm)
	var provenance string
	if gm != nil {
		provenance = gm.PricingProvenanceSource
	}
	if !s.persistSpendEvent(w, r, domain.SpendEvent{
		ID:                      "sp_" + uuid.NewString(),
		RequestID:               reqID,
		OrgID:                   idCtx.OrgID,
		TeamID:                  idCtx.TeamID,
		UserID:                  idCtx.UserID,
		VirtualKeyID:            idCtx.VirtualKeyID,
		Endpoint:                "/v1/images/variations",
		Provider:                resp.Provider,
		RequestedModel:          model,
		ResolvedModel:           resp.Model,
		DeploymentID:            depID,
		PricingVersion:          pricingVer,
		PricingStatus:           pricingStatus,
		PricingProvenanceSource: provenance,
		CostMicros:              costMicros,
		StatusCode:              status,
		Modality:                domain.ModalityImage,
		ModalityUnits:           map[string]any{"images_count": numImages, "quality": "standard", "size": size},
		CreatedAt:               time.Now().UTC(),
	}) {
		return
	}

	s.emitRoutingTelemetryAndDebugHeaders(w, r, meta)
	w.Header().Set("Content-Type", "application/json")
	if outputErr != nil {
		httpx.WriteHTTPError(w, outputErr)
		return
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *GatewayServer) sanitizeImagePrompts(ctx context.Context, orgID string, data []domain.ImageItem) error {
	for i := range data {
		prompt, err := s.sanitizeGuardrailText(ctx, orgID, data[i].RevisedPrompt)
		if err != nil {
			return err
		}
		data[i].RevisedPrompt = prompt
	}
	return nil
}
