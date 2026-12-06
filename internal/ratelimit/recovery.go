package ratelimit

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
)

const (
	quotaRecoveryGrace      = 30 * time.Second
	quotaRecoveryRetention  = 24 * time.Hour
	quotaRecoveryPruneEvery = 300
)

// SetQuotaRecoveryRepository configures durable compensation journaling for interrupted admission operations.
func (l *Limiter) SetQuotaRecoveryRepository(repo storage.QuotaRecoveryRepository) {
	if l == nil {
		return
	}
	l.recoveryMu.Lock()
	l.recoveryRepo = repo
	l.recoveryMu.Unlock()
}

func (l *Limiter) quotaRecoveryRepository() storage.QuotaRecoveryRepository {
	if l == nil {
		return nil
	}
	l.recoveryMu.Lock()
	defer l.recoveryMu.Unlock()
	return l.recoveryRepo
}

// SetQuotaRecoveryObserver registers a callback for completed and failed recovery attempts.
func (l *Limiter) SetQuotaRecoveryObserver(observer func(context.Context, bool)) {
	l.recoveryMu.Lock()
	l.recoveryObserver = observer
	l.recoveryMu.Unlock()
}

func (l *Limiter) observeQuotaRecovery(ctx context.Context, success bool) {
	l.recoveryMu.Lock()
	observer := l.recoveryObserver
	l.recoveryMu.Unlock()
	if observer != nil {
		observer(ctx, success)
	}
}

func normalizeQuotaRecoveryMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case QuotaRecoveryModeOff:
		return QuotaRecoveryModeOff
	case QuotaRecoveryModeAll:
		return QuotaRecoveryModeAll
	default:
		return QuotaRecoveryModeMultiStage
	}
}

// SetQuotaRecoveryMode selects which admissions create a durable compensation
// plan. Unknown values fall back to the multi-stage default.
func (l *Limiter) SetQuotaRecoveryMode(mode string) {
	if l == nil {
		return
	}
	l.quotaRecoveryMode = normalizeQuotaRecoveryMode(mode)
}

func (l *Limiter) beginQuotaRecovery(ctx context.Context, operationID, requestID, orgID string, steps []storage.QuotaCompensation) (string, error) {
	repo := l.quotaRecoveryRepository()
	if repo == nil || len(steps) == 0 {
		return operationID, nil
	}
	op := &storage.QuotaRecoveryOperation{
		OperationID: operationID, RequestID: requestID, OrgID: orgID,
		Status: "pending", Compensations: steps, LeaseUntil: time.Now().UTC().Add(quotaRecoveryGrace),
	}
	if err := repo.CreateQuotaRecoveryOperation(ctx, op); err != nil {
		return op.OperationID, fmt.Errorf("persist quota recovery plan: %w", err)
	}
	return op.OperationID, nil
}

func (l *Limiter) completeQuotaRecovery(ctx context.Context, operationID string) error {
	if operationID == "" {
		return nil
	}
	repo := l.quotaRecoveryRepository()
	if repo == nil {
		return nil
	}
	return repo.CompleteQuotaRecoveryOperation(ctx, operationID)
}

// RecoverQuotaOperationsNow executes one bounded batch of leased compensation plans.
func (l *Limiter) RecoverQuotaOperationsNow(ctx context.Context) error {
	if l == nil {
		return nil
	}
	repo := l.quotaRecoveryRepository()
	if repo == nil || l.redis == nil || l.redis.Client() == nil {
		return nil
	}
	operations, err := repo.ClaimQuotaRecoveryOperations(ctx, 32, time.Minute)
	if err != nil {
		l.observeQuotaRecovery(ctx, false)
		return err
	}
	var firstErr error
	for _, op := range operations {
		if op == nil {
			continue
		}
		compensationErr := l.executeQuotaCompensations(ctx, op.Compensations)
		if compensationErr != nil {
			l.observeQuotaRecovery(ctx, false)
			if err := repo.RetryQuotaRecoveryOperation(ctx, op.OperationID, compensationErr.Error(), time.Now().UTC().Add(5*time.Second)); err != nil && firstErr == nil {
				firstErr = err
			}
			if firstErr == nil {
				firstErr = compensationErr
			}
			continue
		}
		completeErr := repo.CompleteQuotaRecoveryOperation(ctx, op.OperationID)
		l.observeQuotaRecovery(ctx, completeErr == nil)
		if firstErr == nil {
			firstErr = completeErr
		}
	}
	if l.recoveryPruneCounter.Add(1)%quotaRecoveryPruneEvery == 0 {
		if _, pruneErr := repo.PruneQuotaRecoveryOperations(ctx, time.Now().UTC().Add(-quotaRecoveryRetention), 1000); pruneErr != nil && firstErr == nil {
			firstErr = pruneErr
		}
	}
	return firstErr
}

func (l *Limiter) executeQuotaCompensations(ctx context.Context, steps []storage.QuotaCompensation) error {
	for _, step := range steps {
		if step.Script == "" {
			return fmt.Errorf("quota compensation script is empty")
		}
		_, err := l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
			rCtx, cancel := l.withRedisTimeout(ctx)
			defer cancel()
			return redis.NewScript(step.Script).Run(rCtx, rdb, step.Keys, step.Args...).Result()
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// StartQuotaRecovery launches the durable compensation sweeper.
func (l *Limiter) StartQuotaRecovery(ctx context.Context) {
	if l == nil || l.quotaRecoveryRepository() == nil {
		return
	}
	l.recoveryMu.Lock()
	if l.recoveryCancel != nil {
		l.recoveryMu.Unlock()
		return
	}
	recoveryCtx, cancel := context.WithCancel(ctx)
	l.recoveryCancel = cancel
	done := make(chan struct{})
	l.recoveryDone = done
	l.recoveryMu.Unlock()
	go func() {
		defer close(done)
		_ = l.RecoverQuotaOperationsNow(recoveryCtx)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-recoveryCtx.Done():
				return
			case <-ticker.C:
				_ = l.RecoverQuotaOperationsNow(recoveryCtx)
			}
		}
	}()
}

// StopQuotaRecovery stops the sweeper and waits for its current bounded batch.
func (l *Limiter) StopQuotaRecovery(ctx context.Context) error {
	if l == nil {
		return nil
	}
	l.recoveryMu.Lock()
	cancel := l.recoveryCancel
	done := l.recoveryDone
	l.recoveryCancel = nil
	l.recoveryMu.Unlock()
	if cancel == nil {
		return nil
	}
	cancel()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func quotaRecoveryReceiptKey(orgID, operationID, stage string) string {
	return "gw:quota:" + orgHashTag(orgID) + ":recovery_receipt:" + operationID + ":" + stage
}

// globalQuotaRecoveryReceiptKey keeps global receipts in the {global} slot used
// by the global limiter keys so Redis Cluster does not reject the script.
func globalQuotaRecoveryReceiptKey(operationID, stage string) string {
	return "gw:quota:{global}:recovery_receipt:" + operationID + ":" + stage
}

func legacyQuotaRecoverySteps(idCtx *domain.IdentityContext, estimatedTokens int, slotID, operationID string, keys, globalKeys []string, hasGlobal bool, globalRPM, globalTPM, globalConc int) []storage.QuotaCompensation {
	steps := []storage.QuotaCompensation{{
		Script: rollbackAcquireLua,
		Keys: append(rollbackKeys(keys),
			quotaRecoveryReceiptKey(idCtx.OrgID, operationID, "legacy:applied"),
			quotaRecoveryReceiptKey(idCtx.OrgID, operationID, "legacy:compensated")),
		Args: append([]any{
			estimatedTokens, slotID,
			idCtx.TeamRPMLimit, idCtx.TeamTPMLimit, idCtx.TeamMaxConcurrent,
			idCtx.UserRPMLimit, idCtx.UserTPMLimit, idCtx.UserMaxConcurrent,
			idCtx.OrgRPMLimit, idCtx.OrgTPMLimit, idCtx.OrgMaxConcurrent,
		}, operationID),
	}}
	if hasGlobal {
		steps = append(steps, storage.QuotaCompensation{
			Script: rollbackGlobalLua,
			Keys:   append(slices.Clone(globalKeys[:4]), globalQuotaRecoveryReceiptKey(operationID, "compensated")),
			Args:   []any{globalRPM, globalTPM, globalConc, estimatedTokens, slotID, operationID},
		})
	}
	return steps
}

func descriptorQuotaRecoveryStep(orgID string, active []domain.RateLimitDescriptor, now time.Time, windowSec int64, slotID, operationID, admissionKey string, estInput, estOutput int) storage.QuotaCompensation {
	if windowSec <= 0 {
		windowSec = 60
	}
	windowTTL := int(windowSec * 2)
	flags := make([]any, 0, len(active)*7)
	for _, d := range active {
		flags = append(flags,
			boolToInt(d.TPMLimit > 0), boolToInt(d.ITPMLimit > 0), boolToInt(d.OTPMLimit > 0),
			boolToInt(d.TPDLimit > 0), boolToInt(d.MaxConcurrent > 0), boolToInt(d.MaxBudgetMicros > 0),
			boolToInt(d.WindowType == domain.BudgetWindowRolling24h),
		)
	}
	args := []any{len(active), -estInput, -estOutput, -(estInput + estOutput), windowTTL, defaultDescriptorTPDTTLSec, slotID, int64(0), now.UnixMilli(), "recovery:" + slotID}
	args = append(args, flags...)
	// The descriptor admission script stores "1" as its applied marker; the
	// compensated marker is the operation ID.
	args = append(args, operationID, "1")
	return storage.QuotaCompensation{Script: reconcileDescriptorsLua, Keys: append(descriptorReconcileKeys(orgID, active, now, windowSec), admissionKey, quotaRecoveryReceiptKey(orgID, operationID, "descriptors:compensated")), Args: args}
}
