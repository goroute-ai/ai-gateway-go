package batches

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/bufpool"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

const (
	// DefaultEndpoint is the default batch target endpoint.
	DefaultEndpoint = "/v1/chat/completions"
	// MaxJSONLRecordBytes caps a single JSONL input record (4 MiB).
	MaxJSONLRecordBytes = 4 << 20
	// MaxOutputBytesCap is the hard ceiling for batch output size (512 MiB).
	MaxOutputBytesCap int64 = 512 << 20
	// defaultBatchOutputBytes is used when Config.MaxOutputBytes is unset.
	defaultBatchOutputBytes int64 = 128 << 20
	// defaultLeaseDuration is used when Config.LeaseDuration is unset.
	defaultLeaseDuration = 60 * time.Second
	// defaultListLimit is the default maximum number of batches returned by List.
	defaultListLimit = 100
)

// CreateRequest carries validated parameters for POST /v1/batches.
type CreateRequest struct {
	InputFileID      string         `json:"input_file_id"`
	Endpoint         string         `json:"endpoint"`
	CompletionWindow string         `json:"completion_window"`
	Metadata         map[string]any `json:"metadata,omitempty"`
}

// CreateResult contains the persisted batch snapshot and rate-limit headers
// returned from batch creation.
type CreateResult struct {
	Batch           *domain.CanonicalBatch
	RateLimitHeader *domain.RateLimitHeaderMetadata
	Dispatch        func()
	Rollback        func()
}

// InputEstimate summarizes token and micro-dollar cost upper bounds for a JSONL input file.
type InputEstimate struct {
	ValidRequests       int
	EstimatedTokens     int64
	ReservedCostMicros  int64
	AllAttestedZeroCost bool
}

// Service coordinates batch submission, inspection, cancellation, and execution.
type Service struct {
	store Store
	cfg   Config
	deps  Dependencies
	pool  *WorkerPool
}

// NewService constructs a batch Service and its associated WorkerPool.
func NewService(store Store, cfg Config, deps Dependencies) *Service {
	s := &Service{
		store: store,
		cfg:   cfg,
		deps:  deps,
	}
	s.pool = NewWorkerPool(s)
	return s
}

// Pool returns the service's durable WorkerPool.
func (s *Service) Pool() *WorkerPool {
	if s == nil {
		return nil
	}
	return s.pool
}

// StartWorkers starts the durable batch worker pool when DurableWorkers is enabled.
func (s *Service) StartWorkers(ctx context.Context) {
	if s == nil || s.pool == nil {
		return
	}
	if s.config().DurableWorkers {
		s.pool.Start(ctx)
	}
}

// Shutdown stops the batch worker pool and waits for in-flight jobs up to ctx.
func (s *Service) Shutdown(ctx context.Context) {
	if s == nil || s.pool == nil {
		return
	}
	s.pool.Stop(ctx)
}

func (s *Service) config() Config {
	if s == nil {
		return Config{}
	}
	if s.deps.ConfigFunc != nil {
		return s.deps.ConfigFunc()
	}
	return s.cfg
}

// Create validates req, verifies tenant ownership of the input file, acquires
// submission quotas, persists the batch in validating state, and returns a
// snapshot plus a Dispatch function to schedule processing after response encoding.
func (s *Service) Create(ctx context.Context, idCtx *domain.IdentityContext, req CreateRequest, reqHeaders http.Header) (*CreateResult, error) {
	if idCtx == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "Missing virtual key identity context",
		}
	}
	normalized, gwErr := normalizeCreateRequest(req)
	if gwErr != nil {
		return nil, gwErr
	}

	inputFile, err := s.validateInputFile(ctx, idCtx.OrgID, normalized.InputFileID)
	if err != nil {
		return nil, err
	}

	est, err := s.EstimateBatchInput(ctx, idCtx, inputFile.StoragePath)
	if err != nil {
		return nil, err
	}

	batchID := "batch-" + uuid.NewString()
	var releaseBudget BudgetReleaseFunc
	var rlMeta *domain.RateLimitHeaderMetadata
	if s.deps.AcquireBatchSubmission != nil {
		releaseBudget, rlMeta, err = s.deps.AcquireBatchSubmission(
			ctx, idCtx, batchID, est.EstimatedTokens, est.ReservedCostMicros, est.AllAttestedZeroCost,
		)
		if err != nil {
			return nil, err
		}
	}

	rollback := func() {
		if releaseBudget != nil {
			releaseBudget(-1, -1)
		}
		if s.deps.ReleaseBatchEnqueuedTokens != nil {
			_ = s.deps.ReleaseBatchEnqueuedTokens(context.Background(), idCtx, batchID)
		}
	}

	batch := &domain.CanonicalBatch{
		ID:                 batchID,
		OrgID:              idCtx.OrgID,
		TeamID:             idCtx.TeamID,
		VirtualKeyID:       idCtx.VirtualKeyID,
		UserID:             idCtx.UserID,
		InputFileID:        inputFile.ID,
		Endpoint:           normalized.Endpoint,
		Status:             "validating",
		CompletionWindow:   normalized.CompletionWindow,
		CreatedAt:          time.Now().UTC(),
		Metadata:           normalized.Metadata,
		EstimatedTokens:    est.EstimatedTokens,
		ReservedCostMicros: est.ReservedCostMicros,
		RequestCounts:      domain.BatchCounts{},
	}

	if err := s.store.CreateBatch(ctx, batch); err != nil {
		rollback()
		return nil, fmt.Errorf("create batch: %w", err)
	}

	snapshot := cloneBatchSnapshot(batch)
	quotaHeaders := CloneRoutingHeaders(reqHeaders)
	job := JobOverride{
		Identity:      idCtx,
		InputFile:     inputFile,
		ReleaseBudget: releaseBudget,
		QuotaHeaders:  quotaHeaders,
	}

	dispatch := func() {
		if s.pool != nil && s.config().DurableWorkers {
			s.pool.RegisterOverride(batch.ID, job)
			s.pool.Nudge()
			return
		}
		batchCtx := auth.WithIdentity(context.Background(), idCtx)
		job.Local = true
		go s.RunLocalBatchJob(batchCtx, batch, job)
	}

	return &CreateResult{
		Batch:           snapshot,
		RateLimitHeader: rlMeta,
		Dispatch:        dispatch,
		Rollback:        rollback,
	}, nil
}

func normalizeCreateRequest(req CreateRequest) (CreateRequest, *domain.GatewayError) {
	if strings.TrimSpace(req.InputFileID) == "" {
		return CreateRequest{}, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_input_file_id",
			Message:    "input_file_id is required",
		}
	}
	if strings.TrimSpace(req.Endpoint) == "" {
		req.Endpoint = DefaultEndpoint
	}
	if strings.TrimSpace(req.CompletionWindow) == "" {
		req.CompletionWindow = "24h"
	}
	if req.Endpoint != DefaultEndpoint && req.Endpoint != "/chat/completions" {
		return CreateRequest{}, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "unsupported_batch_endpoint",
			Message:    "Only chat completions batch requests are currently supported",
		}
	}
	if req.CompletionWindow != "24h" {
		return CreateRequest{}, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "unsupported_completion_window",
			Message:    "completion_window must be 24h",
		}
	}
	return req, nil
}

func (s *Service) validateInputFile(ctx context.Context, orgID, fileID string) (*domain.CanonicalFile, error) {
	inputFile, err := s.store.GetFile(ctx, orgID, fileID)
	if err != nil || inputFile == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       "file_not_found",
			Message:    fmt.Sprintf("Input file %s not found for this organization", fileID),
		}
	}
	if inputFile.Purpose != "batch" || inputFile.Status != "uploaded" {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_batch_input_file",
			Message:    "input_file_id must reference an uploaded file with purpose 'batch'",
		}
	}
	return inputFile, nil
}

// List returns batches belonging to orgID.
func (s *Service) List(ctx context.Context, orgID string, limit int) ([]*domain.CanonicalBatch, error) {
	if limit <= 0 {
		limit = defaultListLimit
	}
	return s.store.ListBatches(ctx, orgID, limit)
}

// Get retrieves a single batch scoped to orgID.
func (s *Service) Get(ctx context.Context, orgID, batchID string) (*domain.CanonicalBatch, error) {
	b, err := s.store.GetBatch(ctx, orgID, batchID)
	if err != nil || b == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       "batch_not_found",
			Message:    fmt.Sprintf("Batch %s not found", batchID),
		}
	}
	return b, nil
}

// Cancel transitions a non-terminal batch to cancelled and releases its
// enqueued token hold.
func (s *Service) Cancel(ctx context.Context, idCtx *domain.IdentityContext, batchID string) (*domain.CanonicalBatch, error) {
	b, err := s.store.CancelBatchIfNonTerminal(ctx, idCtx.OrgID, batchID)
	if err != nil {
		if errors.Is(err, storage.ErrBatchAlreadyTerminal) {
			return nil, &domain.GatewayError{
				StatusCode: http.StatusConflict,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "batch_already_terminal",
				Message:    "Batch has already reached a terminal status and cannot be cancelled",
			}
		}
		return nil, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       "batch_not_found",
			Message:    fmt.Sprintf("Batch %s not found", batchID),
		}
	}

	if s.deps.ReleaseBatchEnqueuedTokens != nil {
		if relErr := s.deps.ReleaseBatchEnqueuedTokens(ctx, idCtx, b.ID); relErr != nil {
			logger.Warn("Failed to release batch enqueued token hold on cancel", "batch_id", b.ID, "error", relErr.Error())
		}
	}
	return b, nil
}

// EstimateBatchInput scans a JSONL batch file to compute total estimated tokens
// and conservative integer micro-dollar cost bounds before admission.
func (s *Service) EstimateBatchInput(ctx context.Context, idCtx *domain.IdentityContext, storagePath string) (InputEstimate, error) {
	diskFile, err := s.openInputFile(storagePath)
	if err != nil {
		return InputEstimate{}, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_batch_input_file",
			Message:    "Failed to open batch input file: " + err.Error(),
		}
	}
	defer func() { _ = diskFile.Close() }()

	scanner := bufio.NewScanner(diskFile)
	bufPtr := bufpool.GetScannerBuf()
	defer bufpool.PutScannerBuf(bufPtr)
	scanner.Buffer((*bufPtr)[:0], MaxJSONLRecordBytes)

	var est InputEstimate
	modelMaxOutCache := make(map[string]int)
	budgeted := identityHasBudget(idCtx)
	allAttestedZero := true

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var item batchLineItem
		if json.Unmarshal([]byte(line), &item) != nil {
			continue
		}
		lineEst, lineErr := s.estimateBatchLine(ctx, idCtx, &item, budgeted, modelMaxOutCache)
		if lineErr != nil {
			return InputEstimate{}, lineErr
		}
		est.ValidRequests++

		nextTokens, ok := addInt64Checked(est.EstimatedTokens, lineEst.tokens)
		if !ok {
			return InputEstimate{}, &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "batch_token_estimate_overflow",
				Message:    "Batch total estimated tokens exceed supported range",
			}
		}
		est.EstimatedTokens = nextTokens

		if budgeted {
			nextCost, costOK := addInt64Checked(est.ReservedCostMicros, lineEst.costMicros)
			if !costOK {
				return InputEstimate{}, &domain.GatewayError{
					StatusCode: http.StatusServiceUnavailable,
					Type:       domain.ErrorTypeBudgetExceeded,
					Code:       "budget_estimate_unavailable",
					Message:    "Batch upper-bound budget estimate exceeds supported range",
				}
			}
			if lineEst.costMicros > 0 || !s.zeroCostAdmissionAllowed() {
				allAttestedZero = false
			}
			est.ReservedCostMicros = nextCost
		}
	}

	if scanner.Err() != nil {
		return InputEstimate{}, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_batch_input_file",
			Message:    "Failed to scan batch input file: " + scanner.Err().Error(),
		}
	}
	if est.ValidRequests == 0 {
		return InputEstimate{}, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_batch_input_file",
			Message:    "Batch input file contains no valid JSONL requests",
		}
	}
	est.AllAttestedZeroCost = budgeted && est.ValidRequests > 0 && est.ReservedCostMicros == 0 && allAttestedZero
	return est, nil
}

type batchLineEstimate struct {
	tokens     int64
	costMicros int64
}

func (s *Service) estimateBatchLine(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	item *batchLineItem,
	budgeted bool,
	modelMaxOutCache map[string]int,
) (batchLineEstimate, error) {
	reqModel := strings.TrimSpace(item.Body.Model)
	if reqModel == "" {
		reqModel = "auto"
	}
	reqMaxOut := 0
	if item.Body.MaxTokens != nil {
		if *item.Body.MaxTokens < 0 {
			return batchLineEstimate{}, &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_max_tokens",
				Message:    "max_tokens in batch request cannot be negative",
			}
		}
		reqMaxOut = *item.Body.MaxTokens
	}

	inputTokens := ratelimit.EstimateRequestTokens(&item.Body)
	effMaxOut := reqMaxOut
	if effMaxOut == 0 {
		cachedOut, ok := modelMaxOutCache[reqModel]
		if !ok {
			if s.deps.ResolveModelMaxOutputTokens != nil {
				cachedOut = s.deps.ResolveModelMaxOutputTokens(ctx, idCtx.OrgID, reqModel)
			}
			modelMaxOutCache[reqModel] = cachedOut
		}
		effMaxOut = cachedOut
	}

	res := batchLineEstimate{
		tokens: int64(inputTokens) + int64(effMaxOut),
	}
	if budgeted {
		cost, err := s.estimateLineBudgetCost(ctx, idCtx.OrgID, reqModel, &item.Body, inputTokens, reqMaxOut)
		if err != nil {
			return batchLineEstimate{}, err
		}
		res.costMicros = cost
	}
	return res, nil
}

func (s *Service) estimateLineBudgetCost(
	ctx context.Context,
	orgID, reqModel string,
	body *domain.CanonicalChatRequest,
	inputTokens, reqMaxOut int,
) (int64, error) {
	budgetInputTokens := inputTokens
	encoded, encodeErr := json.Marshal(body)
	if encodeErr != nil {
		return 0, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeBudgetExceeded,
			Code:       "budget_estimate_unavailable",
			Message:    "A safe upper-bound cost could not be calculated before dispatch",
		}
	}
	if len(encoded) > budgetInputTokens {
		budgetInputTokens = len(encoded)
	}
	if s.deps.TokenBudgetUpperBound == nil {
		return 0, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeBudgetExceeded,
			Code:       "budget_estimate_unavailable",
			Message:    "A safe upper-bound cost could not be calculated before dispatch",
		}
	}
	lineCost, costErr := s.deps.TokenBudgetUpperBound(ctx, orgID, reqModel, budgetInputTokens, reqMaxOut)
	if costErr != nil {
		if s.deps.IsBudgetPricingUnverified != nil && s.deps.IsBudgetPricingUnverified(costErr) {
			return 0, &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypeBudgetExceeded,
				Code:       "pricing_unknown_budget_restricted",
				Message:    "Budgeted requests require known model pricing",
			}
		}
		return 0, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeBudgetExceeded,
			Code:       "budget_estimate_unavailable",
			Message:    "A safe upper-bound cost could not be calculated before dispatch",
		}
	}
	return lineCost, nil
}

func (s *Service) zeroCostAdmissionAllowed() bool {
	return s.deps.ZeroCostAdmissionAllowed != nil && s.deps.ZeroCostAdmissionAllowed()
}

func (s *Service) openInputFile(storagePath string) (*os.File, error) {
	if s.deps.OpenInputFile != nil {
		return s.deps.OpenInputFile(storagePath)
	}
	clean := filepath.Clean(storagePath)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.Open(filepath.Base(clean))
}

func identityHasBudget(id *domain.IdentityContext) bool {
	return id != nil && (id.KeyMaxBudgetMicros > 0 || id.TeamMaxBudgetMicros > 0 || id.UserMaxBudgetMicros > 0 || id.OrgMaxBudgetMicros > 0 || id.ProjectMaxBudgetMicros > 0 || id.TeamMemberMaxBudgetMicros > 0)
}

func addInt64Checked(a, b int64) (int64, bool) {
	if b > math.MaxInt64-a {
		return 0, false
	}
	return a + b, true
}

func cloneBatchSnapshot(b *domain.CanonicalBatch) *domain.CanonicalBatch {
	if b == nil {
		return nil
	}
	cp := *b
	if b.Metadata != nil {
		cp.Metadata = maps.Clone(b.Metadata)
	}
	return &cp
}

// CloneRoutingHeaders copies allowlisted X-Gateway-* routing headers for
// deferred batch execution.
func CloneRoutingHeaders(src http.Header) http.Header {
	out := make(http.Header)
	if src == nil {
		return out
	}
	allowed := map[string]bool{
		"X-Gateway-Session-Id":              true,
		"X-Gateway-Client-App":              true,
		"X-Gateway-Tags":                    true,
		"X-Gateway-Allowed-Region":          true,
		"X-Gateway-Preferred-Deployment-Id": true,
		"X-Gateway-Priority":                true,
		"X-Gateway-Hedge-After-Ms":          true,
		"X-Gateway-Drop-Params":             true,
		"X-Gateway-Routing-Strategy":        true,
	}
	for k, vals := range src {
		ck := http.CanonicalHeaderKey(k)
		if allowed[ck] || strings.HasPrefix(strings.ToLower(k), "x-gateway-tag-") {
			for _, v := range vals {
				out.Add(k, v)
			}
		}
	}
	return out
}
