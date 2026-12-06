package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/batches"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
)

func (s *GatewayServer) batchConfig() batches.Config {
	if s == nil || s.cfg == nil {
		return batches.Config{}
	}
	return batches.Config{
		DurableWorkers:      s.cfg.Batch.DurableWorkers,
		WorkerCount:         s.cfg.Batch.WorkerCount,
		LeaseDuration:       s.cfg.Batch.LeaseDuration,
		MaxConcurrentPerOrg: s.cfg.Batch.MaxConcurrentPerOrg,
		MaxOutputBytes:      s.cfg.Batch.MaxOutputBytes,
	}
}

func (s *GatewayServer) newBatchesService() *batches.Service {
	return batches.NewService(s.repo, s.batchConfig(), batches.Dependencies{
		ConfigFunc:    s.batchConfig,
		StorageDir:    s.fileStorageDir,
		OpenInputFile: s.filesService().OpenStoredFile,
		AuthenticateVirtualKeyByID: func(ctx context.Context, vkID string) (*domain.IdentityContext, error) {
			if s.authSvc == nil {
				return nil, nil
			}
			return s.authSvc.AuthenticateVirtualKeyByID(ctx, vkID)
		},
		AuthorizeRequestedModel: func(ctx context.Context, idCtx *domain.IdentityContext, model string) error {
			return s.rbac.AuthorizeRequestedModel(ctx, idCtx, model)
		},
		HasCustomAuthorizer: func() bool {
			return s.customAuthorizer != nil
		},
		EvaluateCustomAuthorizer: s.evaluateCustomAuthorizer,
		ResolveModelMaxOutputTokens: func(ctx context.Context, orgID, model string) int {
			return s.resolveModelMaxOutputTokens(ctx, orgID, model)
		},
		TokenBudgetUpperBound: s.tokenBudgetUpperBound,
		IsBudgetPricingUnverified: func(err error) bool {
			return errors.Is(err, errBudgetPricingUnverified)
		},
		ZeroCostAdmissionAllowed:   s.zeroCostAdmissionAllowed,
		AcquireBatchSubmission:     s.acquireBatchSubmission,
		ReleaseBatchEnqueuedTokens: s.releaseBatchEnqueuedTokens,
		PrepareItemQuotaState:      s.prepareBatchItemQuotaState,
		AcquireBatchItemQuota:      s.acquireBatchItemQuota,
		ApplyChatRoutingHints:      s.applyChatRoutingHints,
		EvaluateChatInputGuardrails: func(ctx context.Context, req *http.Request, idCtx *domain.IdentityContext, body *domain.CanonicalChatRequest) (guardrails.PipelineRequestContext, error) {
			prc, _, err := s.evaluateChatInputGuardrails(ctx, nil, req, idCtx, body, "batch_item")
			return prc, err
		},
		EvaluateChatOutputGuardrails: func(ctx context.Context, prc guardrails.PipelineRequestContext, resp *domain.CanonicalChatResponse) error {
			_, err := s.evaluateChatOutputGuardrails(ctx, nil, prc, resp, "batch_item")
			return err
		},
		ExecuteChat: func(ctx context.Context, idCtx *domain.IdentityContext, body *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, *router.ExecutionMeta, error) {
			return s.reliability.ExecuteChat(ctx, idCtx, body)
		},
		HasSpendWorker: func() bool {
			return s.spendWorker != nil
		},
		RecordSpend: func(ctx context.Context, ev domain.SpendEvent) error {
			if s.spendWorker == nil {
				return nil
			}
			return s.spendWorker.Record(ctx, s.enrichSpendEvent(ctx, ev))
		},
	})
}

func (s *GatewayServer) batchesService() *batches.Service {
	if s == nil {
		return nil
	}
	if s.batchesSvc != nil {
		return s.batchesSvc
	}
	return s.newBatchesService()
}

// handleCreateBatch serves `POST /v1/batches` and `POST /batches`.
func (s *GatewayServer) handleCreateBatch(w http.ResponseWriter, r *http.Request) {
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

	var payload batches.CreateRequest
	if gwErr := decodeBoundedJSON(w, r, maxDataPlaneSmallBodyBytes, &payload, "Failed to parse batch request"); gwErr != nil {
		httpx.WriteHTTPError(w, gwErr)
		return
	}
	endpoint := strings.TrimSpace(payload.Endpoint)
	if endpoint == "" {
		endpoint = batches.DefaultEndpoint
	}
	logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
		Provider: "batches",
		Model:    endpoint,
	})

	res, err := s.batchesService().Create(r.Context(), idCtx, payload, r.Header)
	if err != nil {
		if gwErr, ok := errors.AsType[*domain.GatewayError](err); ok {
			httpx.WriteHTTPError(w, gwErr)
			return
		}
		writeInternalServerError(w, r, "db_error", "Failed to create batch", err)
		return
	}
	httpx.WriteRateLimitHeaders(w, res.RateLimitHeader)

	respBytes, err := json.Marshal(res.Batch)
	if err != nil {
		res.Rollback()
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "marshal_error",
			Message:    "Failed to encode batch response",
		})
		return
	}

	res.Dispatch()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(respBytes)
}

// handleListBatches serves `GET /v1/batches` and `GET /batches`.
func (s *GatewayServer) handleListBatches(w http.ResponseWriter, r *http.Request) {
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

	items, err := s.batchesService().List(r.Context(), idCtx.OrgID, 100)
	if err != nil {
		writeInternalServerError(w, r, "db_error", "Failed to list batches", err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		listFieldData:   items,
		listFieldObject: "list",
	})
}

// handleGetBatch serves `GET /v1/batches/{batch_id}` and `GET /batches/{batch_id}`.
func (s *GatewayServer) handleGetBatch(w http.ResponseWriter, r *http.Request) {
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

	batchID := chi.URLParam(r, "batch_id")
	b, err := s.batchesService().Get(r.Context(), idCtx.OrgID, batchID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(b)
}

// handleCancelBatch serves `POST /v1/batches/{batch_id}/cancel` and `POST /batches/{batch_id}/cancel`.
func (s *GatewayServer) handleCancelBatch(w http.ResponseWriter, r *http.Request) {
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

	batchID := chi.URLParam(r, "batch_id")
	b, err := s.batchesService().Cancel(r.Context(), idCtx, batchID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(b)
}

func (s *GatewayServer) acquireBatchSubmission(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	batchID string,
	estTokens, reservedCostMicros int64,
	allAttestedZeroCost bool,
) (batches.BudgetReleaseFunc, *domain.RateLimitHeaderMetadata, error) {
	if s.limiter == nil {
		return nil, nil, nil
	}
	if err := s.limiter.AcquireBatchEnqueuedTokens(ctx, idCtx, batchID, estTokens); err != nil {
		return nil, nil, err
	}

	if identityHasBudget(idCtx) {
		if reservedCostMicros == 0 && allAttestedZeroCost && s.zeroCostAdmissionAllowed() {
			effID := finops.WithoutBudgetLimits(idCtx)
			rawRel, meta, err := s.limiter.AcquireWithMeta(ctx, effID, 1)
			if err != nil {
				_ = s.limiter.ReleaseBatchEnqueuedTokens(context.Background(), idCtx, batchID)
				return nil, nil, err
			}
			rawRel(1)
			return nil, meta, nil
		}
		rawRelease, meta, err := s.limiter.AcquireWithBudgetAndMeta(ctx, idCtx, 1, reservedCostMicros, batchID)
		if err != nil {
			_ = s.limiter.ReleaseBatchEnqueuedTokens(context.Background(), idCtx, batchID)
			return nil, nil, err
		}
		return s.wrapBudgetRelease(context.Background(), idCtx, batchID, rawRelease), meta, nil
	}

	rawRel, meta, err := s.limiter.AcquireWithMeta(ctx, idCtx, 1)
	if err != nil {
		_ = s.limiter.ReleaseBatchEnqueuedTokens(context.Background(), idCtx, batchID)
		return nil, nil, err
	}
	rawRel(1)
	return nil, meta, nil
}

func (s *GatewayServer) releaseBatchEnqueuedTokens(ctx context.Context, idCtx *domain.IdentityContext, batchID string) error {
	if s.limiter == nil {
		return nil
	}
	return s.limiter.ReleaseBatchEnqueuedTokens(ctx, idCtx, batchID)
}

func (s *GatewayServer) prepareBatchItemQuotaState(
	ctx context.Context,
	req *http.Request,
	idCtx *domain.IdentityContext,
	user string,
	metadata map[string]string,
	ext *domain.GoRouteExtensions,
) (context.Context, func(string), error) {
	itemCtx, quotaState, err := withRequestQuotaState(ctx, req, idCtx, user, metadata, ext)
	if err != nil {
		return ctx, nil, err
	}
	return itemCtx, func(settlementRequestID string) {
		quotaState.SettlementRequestID = settlementRequestID
	}, nil
}

func (s *GatewayServer) resolveModelMaxOutputTokens(ctx context.Context, orgID, model string) int {
	if s == nil {
		return 0
	}
	if gm, _, err := s.resolveMatchedVerifiedModel(ctx, orgID, model); err == nil && gm != nil && gm.MaxOutputTokens > 0 {
		return gm.MaxOutputTokens
	}
	_, bareModel, canonicalID := config.ParseProviderModel(model)
	models, err := s.budgetModelCandidates(ctx, "", model)
	if err != nil {
		return 0
	}
	maxOut := 0
	for _, gm := range models {
		if gm == nil {
			continue
		}
		if gm.ID == model || gm.ID == canonicalID || gm.ModelName == model || (bareModel != "" && gm.ModelName == bareModel) {
			if gm.MaxOutputTokens > maxOut {
				maxOut = gm.MaxOutputTokens
			}
		}
	}
	return maxOut
}

// acquireBatchItemQuota acquires model and window descriptors immediately before
// provider dispatch for a single batch line item.
func (s *GatewayServer) acquireBatchItemQuota(
	ctx context.Context,
	id *domain.IdentityContext,
	req *domain.CanonicalChatRequest,
	requestID string,
) (batches.ItemQuotaReleaseFunc, error) {
	if s.limiter == nil {
		return func(int, int, int64) {}, nil
	}
	desc, err := s.buildExtendedQuotaDescriptors(ctx, id, req.Model, s.nowUTC())
	if err != nil {
		return nil, descriptorLookupError(err)
	}
	if len(desc) == 0 {
		return func(int, int, int64) {}, nil
	}
	estInput := ratelimit.EstimateRequestTokens(req)
	requestedOutput := 0
	if req.MaxTokens != nil {
		requestedOutput = *req.MaxTokens
	}
	estOutput := requestedOutput
	if estOutput == 0 {
		estOutput = s.resolveModelMaxOutputTokens(ctx, id.OrgID, req.Model)
	}
	var reserve int64
	if descriptorsHaveBudget(desc) {
		body, err := json.Marshal(req)
		if err != nil {
			return nil, requestBudgetEstimateError(err)
		}
		reserve, err = s.tokenBudgetUpperBound(ctx, id.OrgID, req.Model, max(estInput, len(body)), requestedOutput)
		if err != nil {
			return nil, requestBudgetEstimateError(err)
		}
		if reserve == 0 && s.zeroCostAdmissionAllowed() {
			desc = finops.WithoutDescriptorBudgets(desc)
			if len(desc) == 0 {
				return func(int, int, int64) {}, nil
			}
		}
	}
	release, err := s.reserveExtendedQuota(ctx, id.OrgID, requestID, estInput, estOutput, reserve, desc)
	if err != nil {
		return nil, err
	}
	stopRenewer := s.startReservationLeaseRenewerWithDescriptors(ctx, &domain.IdentityContext{OrgID: id.OrgID}, desc, requestID)
	return func(input, output int, cost int64) {
		stopRenewer()
		release(input, output, cost)
	}, nil
}
