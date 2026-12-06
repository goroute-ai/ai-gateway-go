package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// checkFallbackModelQuota verifies per-model quota descriptors and remaining scope budget
// affordability on cross-provider fallback hops without double-counting top-level RPM/TPM
// or primary budget reservations already acquired on initial entry.
func (s *GatewayServer) checkFallbackModelQuota(ctx context.Context, idCtx *domain.IdentityContext, fallbackAlias string, estTokens int) error {
	if s == nil || idCtx == nil || strings.TrimSpace(fallbackAlias) == "" {
		return nil
	}
	if s.customAuthorizer != nil {
		if err := s.evaluateCustomAuthorizer(ctx, &auth.AuthzRequest{
			Identity:     idCtx,
			Action:       auth.AuthzActionInference,
			ResourceType: authzResourceTypeModel,
			ResourceID:   fallbackAlias,
			Model:        fallbackAlias,
		}); err != nil {
			return err
		}
	}
	now := s.nowUTC()
	effID := applyEffectiveTempBudgets(idCtx, now)
	var reqID string
	var maxOutput int
	if qState := requestQuotaStateFromContext(ctx); qState != nil {
		reqID = qState.SettlementRequestID
		maxOutput = qState.MaxOutputTokens
	}

	var descs []domain.RateLimitDescriptor
	if s.limiter != nil {
		var err error
		descs, err = s.buildExtendedQuotaDescriptors(ctx, effID, fallbackAlias, now)
		if err != nil {
			return err
		}
	}
	modelDescs, nonModelBudgetDescs := splitFallbackQuotaDescriptors(descs)

	fallbackCost, err := s.checkFallbackBudgetAffordability(ctx, effID, fallbackAlias, estTokens, maxOutput, reqID, modelDescs, nonModelBudgetDescs)
	if err != nil {
		return err
	}
	if s.limiter == nil || len(modelDescs) == 0 {
		return nil
	}
	fallbackReqID := "fallback-" + uuid.NewString()
	if _, _, err := s.limiter.AcquireDescriptorsWithMeta(ctx, effID.OrgID, fallbackReqID, estTokens, 0, fallbackCost, modelDescs); err != nil {
		return err
	}
	return s.limiter.RollbackDescriptorAcquire(ctx, effID.OrgID, fallbackReqID, estTokens, 0, modelDescs)
}

func splitFallbackQuotaDescriptors(descs []domain.RateLimitDescriptor) (modelDescs, nonModelBudgetDescs []domain.RateLimitDescriptor) {
	for _, d := range descs {
		switch d.ScopeType {
		case domain.QuotaScopeModelPerKey,
			domain.QuotaScopeModelPerTeam,
			domain.QuotaScopeModelPerProject,
			domain.QuotaScopeModelPerUser,
			domain.QuotaScopeModelPerOrg,
			domain.QuotaScopeModelPerEndUser:
			modelDescs = append(modelDescs, d)
		default:
			if d.MaxBudgetMicros > 0 {
				nonModelBudgetDescs = append(nonModelBudgetDescs, d)
			}
		}
	}
	return modelDescs, nonModelBudgetDescs
}

func (s *GatewayServer) checkFallbackBudgetAffordability(
	ctx context.Context,
	effID *domain.IdentityContext,
	fallbackAlias string,
	estTokens, maxOutput int,
	reqID string,
	modelDescs, nonModelBudgetDescs []domain.RateLimitDescriptor,
) (int64, error) {
	if !hasLegacyBudget(effID) && len(nonModelBudgetDescs) == 0 && !descriptorsHaveBudget(modelDescs) {
		return 0, nil
	}
	cost, estErr := s.tokenBudgetUpperBound(ctx, effID.OrgID, fallbackAlias, estTokens, maxOutput)
	if estErr != nil {
		return 0, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeBudgetExceeded,
			Code:       errCodeBudgetEstimateUnavailable,
			Message:    fmt.Sprintf("A safe upper-bound cost could not be calculated for fallback model %q", fallbackAlias),
		}
	}
	if s.limiter == nil {
		return cost, nil
	}
	if hasLegacyBudget(effID) {
		if err := s.limiter.CheckBudgetReserve(ctx, effID, cost, reqID); err != nil {
			return 0, &domain.GatewayError{
				StatusCode:    http.StatusTooManyRequests,
				Type:          domain.ErrorTypeBudgetExceeded,
				Code:          "fallback_budget_exceeded",
				Message:       fmt.Sprintf("Remaining budget cannot cover fallback model %q: %s", fallbackAlias, err.Error()),
				RetryAfterSec: 60,
			}
		}
	}
	if len(nonModelBudgetDescs) > 0 {
		if err := s.limiter.CheckDescriptorBudgetReserve(ctx, effID.OrgID, nonModelBudgetDescs, cost, reqID); err != nil {
			return 0, &domain.GatewayError{
				StatusCode:    http.StatusTooManyRequests,
				Type:          domain.ErrorTypeBudgetExceeded,
				Code:          "fallback_budget_exceeded",
				Message:       fmt.Sprintf("Remaining scope budget cannot cover fallback model %q: %s", fallbackAlias, err.Error()),
				RetryAfterSec: 60,
			}
		}
	}
	return cost, nil
}
