package ratelimit

import (
	"context"
	"fmt"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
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

func (l *Limiter) beginQuotaRecovery(ctx context.Context, operationID, requestID, orgID string, steps []storage.QuotaCompensation) (string, error) {
	repo := l.quotaRecoveryRepository()
	if repo == nil || len(steps) == 0 {
		return operationID, nil
	}
	op := &storage.QuotaRecoveryOperation{
		OperationID: operationID, RequestID: requestID, OrgID: orgID,
		Status: "pending", Compensations: steps, LeaseUntil: time.Now().UTC(),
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
	operations, err := repo.ClaimQuotaRecoveryOperations(ctx, 100, time.Minute)
	if err != nil {
		return err
	}
	var firstErr error
	for _, op := range operations {
		if op == nil {
			continue
		}
		compensationErr := l.executeQuotaCompensations(ctx, op.Compensations)
		if compensationErr != nil {
			if err := repo.RetryQuotaRecoveryOperation(ctx, op.OperationID, compensationErr.Error(), time.Now().UTC().Add(5*time.Second)); err != nil && firstErr == nil {
				firstErr = err
			}
			if firstErr == nil {
				firstErr = compensationErr
			}
			continue
		}
		if err := repo.CompleteQuotaRecoveryOperation(ctx, op.OperationID); err != nil && firstErr == nil {
			firstErr = err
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
			return redis.NewScript(step.Script).Run(ctx, rdb, step.Keys, step.Args...).Result()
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
	l.recoveryDone = make(chan struct{})
	l.recoveryMu.Unlock()
	go func() {
		defer close(l.recoveryDone)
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

func legacyQuotaRecoverySteps(idCtx *domain.IdentityContext, estimatedTokens int, slotID, operationID string, keys, globalKeys []string, hasGlobal bool, globalRPM, globalTPM, globalConc int) []storage.QuotaCompensation {
	steps := []storage.QuotaCompensation{{
		Script: rollbackAcquireLua,
		Keys:   append(rollbackKeys(keys), quotaRecoveryReceiptKey(idCtx.OrgID, operationID, "legacy")),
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
			Keys:   append(globalKeys, quotaRecoveryReceiptKey(idCtx.OrgID, operationID, "global")),
			Args:   []any{globalRPM, globalTPM, globalConc, estimatedTokens, slotID, operationID},
		})
	}
	return steps
}

func descriptorQuotaRecoveryStep(orgID string, active []domain.RateLimitDescriptor, now time.Time, slotID, operationID string, estInput, estOutput int) storage.QuotaCompensation {
	windowTTL := 120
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
	args = append(args, operationID)
	return storage.QuotaCompensation{Script: reconcileDescriptorsLua, Keys: append(descriptorReconcileKeys(orgID, active, now), quotaRecoveryReceiptKey(orgID, operationID, "descriptors")), Args: args}
}
