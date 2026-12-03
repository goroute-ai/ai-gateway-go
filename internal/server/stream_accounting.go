package server

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type streamAccountingTracker struct {
	repo      storage.StreamAccountingRepository
	session   *domain.StreamAccountingSession
	mu        sync.Mutex
	terminal  bool
	updateErr error
}

func (s *GatewayServer) startStreamAccounting(ctx context.Context, idCtx *domain.IdentityContext, requestID, endpoint, model string, estTokens int) *streamAccountingTracker {
	repo, ok := s.repo.(storage.StreamAccountingRepository)
	if !ok || repo == nil {
		return nil
	}
	session := &domain.StreamAccountingSession{
		RequestID: requestID, Endpoint: endpoint, RequestedModel: model,
		Status: domain.StreamAccountingStarted, ReservationTokens: estTokens,
	}
	if idCtx != nil {
		session.OrgID = idCtx.OrgID
		session.TeamID = idCtx.TeamID
		session.UserID = idCtx.UserID
		session.VirtualKeyID = idCtx.VirtualKeyID
	}
	if session.RequestID == "" || session.OrgID == "" {
		return nil
	}
	if err := repo.StartStreamAccounting(ctx, session); err != nil {
		return nil
	}
	return &streamAccountingTracker{repo: repo, session: session}
}

func (s *GatewayServer) streamAccountingRecoveryLoop(ctx context.Context) {
	if _, ok := s.repo.(storage.StreamAccountingRepository); !ok {
		return
	}
	s.recoverAbandonedStreamAccounting(ctx)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.recoverAbandonedStreamAccounting(ctx)
		}
	}
}

func (s *GatewayServer) recoverAbandonedStreamAccounting(ctx context.Context) {
	repo, ok := s.repo.(storage.StreamAccountingRepository)
	if !ok || repo == nil {
		return
	}
	sessions, err := repo.RecoverAbandonedStreamAccounting(ctx, time.Now().UTC().Add(-5*time.Minute), 100)
	if err != nil {
		logger.WarnContext(ctx, "stream accounting abandonment recovery failed", "component", "finops", "error", err)
		return
	}
	for _, session := range sessions {
		if session == nil || s.spendWorker == nil {
			continue
		}
		usage := domain.TokenUsage{PromptTokens: session.ReservationTokens, TotalTokens: session.ReservationTokens}
		event := domain.SpendEvent{
			ID:        "stream-accounting-recovery:" + session.RequestID,
			RequestID: session.RequestID, OrgID: session.OrgID, TeamID: session.TeamID, UserID: session.UserID,
			VirtualKeyID: session.VirtualKeyID, Endpoint: session.Endpoint, RequestedModel: session.RequestedModel,
			Provider: session.Provider, DeploymentID: session.WinningDeploymentID, Usage: usage,
			CostMicros: session.CostMicros, StatusCode: http.StatusServiceUnavailable, IsStream: true,
			CreatedAt: time.Now().UTC(),
		}
		if err := s.spendWorker.Record(ctx, event); err != nil {
			logger.ErrorContext(ctx, "failed to persist abandoned stream accounting event", "component", "finops", "request_id", session.RequestID, "error", err)
			continue
		}
		if s.collector != nil {
			s.collector.Record(observability.RequestObservation{Model: session.RequestedModel, StatusCode: http.StatusServiceUnavailable})
		}
		logger.WarnContext(ctx, "recovered abandoned streaming request with conservative reservation accounting", "component", "finops", "request_id", session.RequestID, "reservation_tokens", session.ReservationTokens)
	}
}

func streamAccountingStatusCode(ctx context.Context, err error) int {
	if err == nil {
		return http.StatusOK
	}
	if ctx != nil && ctx.Err() != nil {
		return 499
	}
	var gatewayErr *domain.GatewayError
	if errors.As(err, &gatewayErr) && gatewayErr.StatusCode > 0 {
		return gatewayErr.StatusCode
	}
	return http.StatusBadGateway
}

func requireStreamAccounting(s *GatewayServer, ctx context.Context, idCtx *domain.IdentityContext, requestID, endpoint, model string, estTokens int) (*streamAccountingTracker, error) {
	tracker := s.startStreamAccounting(ctx, idCtx, requestID, endpoint, model, estTokens)
	if tracker == nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusServiceUnavailable, Type: domain.ErrorTypeServer, Code: "stream_accounting_unavailable", Message: "Unable to persist streaming request start"}
	}
	return tracker, nil
}

func (t *streamAccountingTracker) Select(dep *domain.Deployment) {
	if t == nil || dep == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.terminal || t.updateErr != nil {
		return
	}
	t.session.WinningDeploymentID = dep.ID
	t.session.CandidateDeploymentIDs = append([]string(nil), dep.ID)
	if dep.GlobalModel != nil {
		t.session.Provider = dep.GlobalModel.Provider
	}
	if err := t.repo.UpdateStreamAccounting(context.Background(), t.session); err != nil {
		t.updateErr = err
	}
}

func (t *streamAccountingTracker) Err() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.updateErr
}

func (t *streamAccountingTracker) Finish(usage *domain.TokenUsage, meta *router.ExecutionMeta, statusCode int, streamErr error) error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.terminal {
		return t.updateErr
	}
	t.terminal = true
	if t.updateErr != nil {
		return t.updateErr
	}
	if usage != nil {
		t.session.Usage = *usage
	}
	if meta != nil {
		if meta.WinningDeployment != nil {
			t.session.WinningDeploymentID = meta.WinningDeployment.ID
			if meta.WinningDeployment.GlobalModel != nil {
				t.session.Provider = meta.WinningDeployment.GlobalModel.Provider
			}
		}
		if len(meta.Attempts) > 0 {
			usageValue, cost, _ := billableChatAttempts(meta, nil, nil)
			t.session.Usage = usageValue
			t.session.CostMicros = cost
			ids := make([]string, 0, len(meta.Attempts))
			for _, attempt := range meta.Attempts {
				ids = append(ids, attempt.DeploymentID)
			}
			t.session.CandidateDeploymentIDs = ids
		} else if meta.WinningDeployment != nil {
			t.session.CostMicros = finops.CalculateCostMicros(meta.WinningDeployment.GlobalModel, t.session.Usage)
		}
	}
	t.session.Status = domain.StreamAccountingSettled
	t.session.StatusCode = statusCode
	if streamErr != nil {
		t.session.ErrorCode = "stream_failed"
		var gatewayErr *domain.GatewayError
		if errors.As(streamErr, &gatewayErr) && gatewayErr.Code != "" {
			t.session.ErrorCode = gatewayErr.Code
		}
	}
	return t.repo.SettleStreamAccounting(context.Background(), t.session)
}
