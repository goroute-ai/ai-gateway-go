package batches

import (
	"context"
	"net/http"
	"os"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
)

// Store defines the narrow persistence surface required by the batches service
// and its durable worker pool.
type Store interface {
	GetFile(ctx context.Context, orgID, id string) (*domain.CanonicalFile, error)
	CreateFile(ctx context.Context, f *domain.CanonicalFile) error
	DeleteFile(ctx context.Context, orgID, id string) error

	CreateBatch(ctx context.Context, b *domain.CanonicalBatch) error
	ListBatches(ctx context.Context, orgID string, limit int) ([]*domain.CanonicalBatch, error)
	GetBatch(ctx context.Context, orgID, id string) (*domain.CanonicalBatch, error)
	UpdateBatchStatus(ctx context.Context, id, status, outputFileID string, counts domain.BatchCounts, completedAt *time.Time) error
	CancelBatchIfNonTerminal(ctx context.Context, orgID, id string) (*domain.CanonicalBatch, error)
	ClaimNextBatchJob(ctx context.Context, workerID string, leaseDuration time.Duration, maxConcurrentPerOrg int) (*domain.CanonicalBatch, error)
	RenewBatchJobLease(ctx context.Context, batchID, workerID string, leaseDuration time.Duration, checkpoint int64) (bool, error)
	FinalizeBatchJob(ctx context.Context, batchID, workerID, status, outputFileID, errorFileID string, counts domain.BatchCounts, lastErr string, completedAt *time.Time) error
}

// Config controls durable batch worker concurrency, leases, and output limits.
type Config struct {
	DurableWorkers      bool
	WorkerCount         int
	LeaseDuration       time.Duration
	MaxConcurrentPerOrg int
	MaxOutputBytes      int64
}

// BudgetReleaseFunc settles or cancels a reserved batch-level budget hold.
type BudgetReleaseFunc func(actualTokens int, overrideCostMicros int64)

// ItemQuotaReleaseFunc settles or cancels a per-item extended quota reservation.
type ItemQuotaReleaseFunc func(inputTokens, outputTokens int, costMicros int64)

// Dependencies groups the narrow cross-cutting hooks required by the batches
// service without coupling it to GatewayServer or storage.Repository.
type Dependencies struct {
	// ConfigFunc optionally resolves current batch configuration dynamically.
	ConfigFunc func() Config

	// StorageDir returns the directory used to stage and persist batch output files.
	StorageDir func() string
	// OpenInputFile safely opens a stored batch input file for reading.
	OpenInputFile func(storagePath string) (*os.File, error)

	// AuthenticateVirtualKeyByID re-hydrates an IdentityContext on remote replicas.
	AuthenticateVirtualKeyByID func(ctx context.Context, vkID string) (*domain.IdentityContext, error)
	// AuthorizeRequestedModel enforces model-scope RBAC for each batch line item.
	AuthorizeRequestedModel func(ctx context.Context, idCtx *domain.IdentityContext, model string) error
	// HasCustomAuthorizer reports whether a custom authorizer is installed.
	HasCustomAuthorizer func() bool
	// EvaluateCustomAuthorizer evaluates the custom authorizer for a batch line item.
	EvaluateCustomAuthorizer func(ctx context.Context, req *auth.AuthzRequest) error

	// ResolveModelMaxOutputTokens resolves the catalog max output token bound for a model.
	ResolveModelMaxOutputTokens func(ctx context.Context, orgID, model string) int
	// TokenBudgetUpperBound calculates the safe micro-dollar upper bound for a line item.
	TokenBudgetUpperBound func(ctx context.Context, orgID, model string, inputTokens, requestedOutput int) (int64, error)
	// IsBudgetPricingUnverified reports whether err indicates unverified model pricing.
	IsBudgetPricingUnverified func(err error) bool
	// ZeroCostAdmissionAllowed reports whether attested zero-cost items bypass budget holds.
	ZeroCostAdmissionAllowed func() bool
	// AcquireBatchSubmission acquires batch enqueued token holds and legacy budget/RPM admission.
	AcquireBatchSubmission func(ctx context.Context, idCtx *domain.IdentityContext, batchID string, estTokens, reservedCostMicros int64, allAttestedZeroCost bool) (BudgetReleaseFunc, *domain.RateLimitHeaderMetadata, error)
	// ReleaseBatchEnqueuedTokens releases the enqueued token hold for batchID.
	ReleaseBatchEnqueuedTokens func(ctx context.Context, idCtx *domain.IdentityContext, batchID string) error
	// PrepareItemQuotaState binds per-item quota attributes onto ctx and returns a setter for settlement ID.
	PrepareItemQuotaState func(ctx context.Context, req *http.Request, idCtx *domain.IdentityContext, user string, metadata map[string]string, ext *domain.GoRouteExtensions) (context.Context, func(settlementRequestID string), error)
	// AcquireBatchItemQuota reserves extended model/window quotas for a single batch line item.
	AcquireBatchItemQuota func(ctx context.Context, idCtx *domain.IdentityContext, req *domain.CanonicalChatRequest, requestID string) (ItemQuotaReleaseFunc, error)

	// ApplyChatRoutingHints parses routing headers/extensions for a batch line item.
	ApplyChatRoutingHints func(req *http.Request, idCtx *domain.IdentityContext, body *domain.CanonicalChatRequest) *domain.GatewayError
	// EvaluateChatInputGuardrails evaluates input guardrails for a batch line item.
	EvaluateChatInputGuardrails func(ctx context.Context, req *http.Request, idCtx *domain.IdentityContext, body *domain.CanonicalChatRequest) (guardrails.PipelineRequestContext, error)
	// EvaluateChatOutputGuardrails evaluates output guardrails for a completed batch line item.
	EvaluateChatOutputGuardrails func(ctx context.Context, prc guardrails.PipelineRequestContext, resp *domain.CanonicalChatResponse) error
	// ExecuteChat dispatches a single chat completion through the reliability/routing stack.
	ExecuteChat func(ctx context.Context, idCtx *domain.IdentityContext, body *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, *router.ExecutionMeta, error)

	// HasSpendWorker reports whether asynchronous spend persistence is active.
	HasSpendWorker func() bool
	// RecordSpend persists an enriched spend event for a completed batch item.
	RecordSpend func(ctx context.Context, ev domain.SpendEvent) error
}
