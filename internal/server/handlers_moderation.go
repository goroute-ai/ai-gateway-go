package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
)

// handleModerations serves `POST /v1/moderations` and `POST /moderations`.
func (s *GatewayServer) handleModerations(w http.ResponseWriter, r *http.Request) {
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

	var raw struct {
		Model             string                    `json:"model"`
		Input             any                       `json:"input"`
		GoRouteExtensions *domain.GoRouteExtensions `json:"goroute_extensions,omitempty"`
	}
	if gwErr := decodeBoundedJSON(w, r, maxDataPlaneSmallBodyBytes, &raw, "Failed to parse Moderation request body"); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}

	inputs, parts, parseErr := parseModerationInput(raw.Input)
	if parseErr != nil {
		httpx.WriteHTTPError(w, parseErr)
		return
	}
	if len(inputs) == 0 && len(parts) == 0 {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_input",
			Message:    "input parameter cannot be empty",
		})
		return
	}

	model := strings.TrimSpace(raw.Model)
	if model == "" {
		model = "omni-moderation-latest"
	}

	// 1. RBAC Model Allowlist + Custom Authorizer Check
	if err := s.authorizeInferenceModel(r.Context(), idCtx, model, r.Method, r.URL.Path); err != nil {
		s.collector.Record(observability.RequestObservation{StatusCode: http.StatusForbidden})
		httpx.WriteHTTPError(w, err)
		return
	}
	if gwErr := s.applyRoutingHints(r, idCtx, &raw.GoRouteExtensions); gwErr != nil {
		s.collector.Record(admissionFailureObservation(gwErr))
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	if len(inputs) > 0 {
		guardedInputs, guardrailErr := s.evaluateNonChatTextGuardrails(r.Context(), w, r, idCtx, &model, raw.GoRouteExtensions, "moderation", inputs...)
		if guardrailErr != nil {
			httpx.WriteHTTPError(w, guardrailErr)
			return
		}
		inputs = guardedInputs
		// Keep multimodal text parts synchronized with guardrail-redacted text.
		if len(parts) > 0 {
			textIdx := 0
			for i := range parts {
				if parts[i].Type == "text" && textIdx < len(inputs) {
					parts[i].Text = inputs[textIdx]
					textIdx++
				}
			}
		}
	}

	// Estimate the actual text volume, not only the number of input elements.
	estTokens := ratelimit.EstimateTextInputsTokens(model, inputs, 4)
	if estTokens <= 0 && len(parts) > 0 {
		estTokens = len(parts) * 4
	}
	quotaCtx, _, qErr := withRequestQuotaState(r.Context(), r, idCtx, "", nil, raw.GoRouteExtensions)
	if qErr != nil {
		httpx.WriteHTTPError(w, qErr)
		return
	}
	r = r.WithContext(quotaCtx)
	releaseQuota, err := s.acquireModalityBudgetWithHeaders(w, r.Context(), idCtx, model, estTokens, reqID, func(gm *domain.GlobalModel) (int64, bool) {
		return finops.EstimateModerationCostUpperBound(gm, estTokens)
	})
	if err != nil {
		s.collector.Record(admissionFailureObservation(err))
		httpx.WriteHTTPError(w, err)
		return
	}

	modReq := &domain.CanonicalModerationRequest{
		RequestID:         reqID,
		Model:             model,
		Input:             inputs,
		Parts:             parts,
		GoRouteExtensions: raw.GoRouteExtensions,
	}

	resp, meta, err := s.reliability.ExecuteModeration(r.Context(), idCtx, modReq)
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

	costMicros := int64(0)
	if gm != nil {
		if computed, ok := finops.EstimateModerationCostUpperBound(gm, estTokens); ok && computed >= 0 {
			costMicros = computed
		}
	}
	releaseQuota(estTokens, costMicros)
	pricingStatus := domain.ResolvePricingStatus(gm)

	s.collector.Record(observability.RequestObservation{
		Provider:       string(resp.Provider),
		DeploymentID:   depID,
		DeploymentName: depName,
		Model:          resp.Model,
		StatusCode:     http.StatusOK,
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
	resolvedModel := strings.TrimSpace(resp.Model)
	if gm != nil {
		provenance = gm.PricingProvenanceSource
		if resolvedModel == "" && strings.TrimSpace(gm.ModelName) != "" {
			resolvedModel = gm.ModelName
		}
	}
	if resolvedModel == "" {
		resolvedModel = model
	}

	if !s.persistSpendEvent(w, r, domain.SpendEvent{
		RequestID:               reqID,
		TraceID:                 traceID,
		OrgID:                   idCtx.OrgID,
		TeamID:                  idCtx.TeamID,
		UserID:                  idCtx.UserID,
		VirtualKeyID:            idCtx.VirtualKeyID,
		Endpoint:                r.URL.Path,
		RequestedModel:          model,
		ResolvedModel:           resolvedModel,
		Provider:                resp.Provider,
		DeploymentID:            depID,
		PricingVersion:          pricingVer,
		PricingStatus:           pricingStatus,
		PricingProvenanceSource: provenance,
		CostMicros:              costMicros,
		LatencyMs:               meta.LatencyMs,
		StatusCode:              http.StatusOK,
		Modality:                domain.ModalityModeration,
		ModalityUnits:           map[string]any{"input_items": len(inputs)},
		CreatedAt:               time.Now().UTC(),
	}) {
		return
	}
	_ = json.NewEncoder(w).Encode(resp)

	logger.InfoContext(r.Context(), "Moderation request completed",
		slog.String("component", "inference"),
		slog.String("request_id", reqID),
		slog.String("provider", string(resp.Provider)),
		slog.String("model", resp.Model),
		slog.Int("input_count", max(len(inputs), len(parts))),
		slog.Int64("cost_micros", costMicros),
		slog.Int64("latency_ms", meta.LatencyMs),
	)
}

const (
	maxModerationParts          = 16
	maxModerationHTTPSURLLength = 8 * 1024
	maxModerationDataImageBytes = 5 * 1024 * 1024
)

func parseModerationInput(rawInput any) ([]string, []domain.ModerationContentPart, *domain.GatewayError) {
	badReq := func(msg string) *domain.GatewayError {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_moderation_request",
			Message:    msg,
		}
	}
	switch v := rawInput.(type) {
	case nil:
		return nil, nil, nil
	case string:
		if strings.TrimSpace(v) == "" {
			return nil, nil, nil
		}
		return []string{v}, nil, nil
	case []string:
		var out []string
		for _, s := range v {
			if strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
		return out, nil, nil
	case []any:
		if len(v) == 0 {
			return nil, nil, nil
		}
		var inputs []string
		var parts []domain.ModerationContentPart
		sawString := false
		sawObject := false
		for _, item := range v {
			switch elem := item.(type) {
			case string:
				if sawObject {
					return nil, nil, badReq("input array cannot mix plain strings and multimodal content objects")
				}
				sawString = true
				if strings.TrimSpace(elem) != "" {
					inputs = append(inputs, elem)
				}
			case map[string]any:
				if sawString {
					return nil, nil, badReq("input array cannot mix plain strings and multimodal content objects")
				}
				sawObject = true
				if len(parts) >= maxModerationParts {
					return nil, nil, badReq(fmt.Sprintf("multimodal moderation input exceeds maximum of %d parts", maxModerationParts))
				}
				partType, _ := elem["type"].(string)
				switch partType {
				case "text":
					txt, ok := elem["text"].(string)
					if !ok || strings.TrimSpace(txt) == "" {
						return nil, nil, badReq("text moderation part requires non-empty string 'text'")
					}
					inputs = append(inputs, txt)
					parts = append(parts, domain.ModerationContentPart{Type: "text", Text: txt})
				case "image_url":
					imgObj, ok := elem["image_url"].(map[string]any)
					if !ok {
						return nil, nil, badReq("image_url moderation part requires object 'image_url.url'")
					}
					rawURL, ok := imgObj["url"].(string)
					if !ok || strings.TrimSpace(rawURL) == "" {
						return nil, nil, badReq("image_url moderation part requires non-empty string 'image_url.url'")
					}
					if gwErr := validateModerationImageURL(strings.TrimSpace(rawURL)); gwErr != nil {
						return nil, nil, gwErr
					}
					parts = append(parts, domain.ModerationContentPart{Type: "image_url", ImageURL: strings.TrimSpace(rawURL)})
				default:
					return nil, nil, badReq(fmt.Sprintf("unsupported moderation content part type %q (must be 'text' or 'image_url')", partType))
				}
			default:
				return nil, nil, badReq("input array elements must be strings or multimodal content objects")
			}
		}
		return inputs, parts, nil
	default:
		return nil, nil, badReq("input must be a string, array of strings, or array of multimodal content objects")
	}
}

func validateModerationImageURL(rawURL string) *domain.GatewayError {
	badReq := func(msg string) *domain.GatewayError {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_moderation_request",
			Message:    msg,
		}
	}
	lower := strings.ToLower(rawURL)
	if strings.HasPrefix(lower, "data:") {
		if !strings.HasPrefix(lower, "data:image/") {
			return badReq("data URI for moderation image_url must have an image/* MIME type")
		}
		meta, payload, ok := strings.Cut(rawURL, ",")
		if !ok {
			return badReq("malformed data URI for moderation image_url")
		}
		if strings.Contains(strings.ToLower(meta), ";base64") {
			if base64.StdEncoding.DecodedLen(len(payload)) > maxModerationDataImageBytes {
				return badReq("moderation data URI image exceeds 5 MiB limit")
			}
			decoded, err := base64.StdEncoding.DecodeString(payload)
			if err != nil {
				return badReq("invalid base64 payload in moderation image_url data URI")
			}
			if len(decoded) > maxModerationDataImageBytes {
				return badReq("moderation data URI image exceeds 5 MiB limit")
			}
		} else if len(payload) > maxModerationDataImageBytes {
			return badReq("moderation data URI image exceeds 5 MiB limit")
		}
		return nil
	}
	if len(rawURL) > maxModerationHTTPSURLLength {
		return badReq("moderation image_url exceeds 8 KiB length limit")
	}
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return badReq("moderation image_url must use https:// or data:image/* scheme")
	}
	return nil
}
