package controlplane

import (
	"context"
	"net/http"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// AnalyticsServiceDeps configures dependencies for AnalyticsService.
type AnalyticsServiceDeps struct {
	Store      AnalyticsStore
	TeamSpend  storage.TeamSpendRepository
	SpendFlush SpendFlusher
}

// AnalyticsService orchestrates FinOps spend summaries, spend logs, and filtered audit logs.
type AnalyticsService struct {
	store      AnalyticsStore
	teamSpend  storage.TeamSpendRepository
	spendFlush SpendFlusher
}

// NewAnalyticsService constructs an AnalyticsService backed by a narrow AnalyticsStore.
func NewAnalyticsService(deps AnalyticsServiceDeps) *AnalyticsService {
	return &AnalyticsService{
		store:      deps.Store,
		teamSpend:  deps.TeamSpend,
		spendFlush: deps.SpendFlush,
	}
}

// Store returns the underlying AnalyticsStore for dynamic test-double identity checks.
func (s *AnalyticsService) Store() AnalyticsStore { return s.store }

// GetSpendSummary flushes buffered spend and returns an org- or team-scoped spend summary.
func (s *AnalyticsService) GetSpendSummary(ctx context.Context, orgID, teamID string, window storage.SpendSummaryWindow) (*storage.SpendSummary, error) {
	if s.spendFlush != nil {
		_ = s.spendFlush.FlushNow(ctx)
	}
	if teamID != "" {
		if s.teamSpend != nil {
			return s.teamSpend.GetTeamSpendSummary(ctx, orgID, teamID, window)
		}
		logs, err := s.store.ListSpendLogs(ctx, orgID, 10000)
		if err != nil {
			return nil, err
		}
		return SummarizeSpendEventsForTeam(logs, teamID), nil
	}
	return s.store.GetSpendSummary(ctx, orgID, window)
}

// ListSpendLogs flushes buffered spend and returns org- or team-scoped spend events up to fetchLimit.
func (s *AnalyticsService) ListSpendLogs(ctx context.Context, orgID, teamID string, fetchLimit int) ([]domain.SpendEvent, error) {
	if s.spendFlush != nil {
		_ = s.spendFlush.FlushNow(ctx)
	}
	if teamID != "" {
		return s.listTeamSpendLogs(ctx, orgID, teamID, fetchLimit)
	}
	return s.store.ListSpendLogs(ctx, orgID, fetchLimit)
}

func (s *AnalyticsService) listTeamSpendLogs(ctx context.Context, orgID, teamID string, fetchLimit int) ([]domain.SpendEvent, error) {
	if s.teamSpend != nil {
		logs, err := s.teamSpend.ListTeamSpendLogs(ctx, orgID, teamID, fetchLimit)
		if err != nil {
			return nil, err
		}
		if logs == nil {
			return []domain.SpendEvent{}, nil
		}
		return logs, nil
	}
	logs, err := s.store.ListSpendLogs(ctx, orgID, fetchLimit)
	if err != nil {
		return nil, err
	}
	filtered := make([]domain.SpendEvent, 0)
	for _, ev := range logs {
		if ev.TeamID == teamID {
			filtered = append(filtered, ev)
		}
	}
	return filtered, nil
}

// ListAuditLogs queries filtered audit logs and translates cursor validation errors.
func (s *AnalyticsService) ListAuditLogs(ctx context.Context, filter domain.AuditLogFilter) ([]*domain.AuditLog, string, error) {
	logs, nextCursor, err := s.store.ListAuditLogsFiltered(ctx, filter)
	if err != nil {
		if strings.Contains(err.Error(), "cursor") {
			return nil, "", &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_cursor",
				Message:    err.Error(),
			}
		}
		return nil, "", err
	}
	if logs == nil {
		logs = []*domain.AuditLog{}
	}
	return logs, nextCursor, nil
}

// SummarizeSpendEventsForTeam aggregates SpendEvent rows matching teamID using integer micro-dollars.
func SummarizeSpendEventsForTeam(events []domain.SpendEvent, teamID string) *storage.SpendSummary {
	sum := &storage.SpendSummary{
		SpendByProvider:   make(map[string]int64),
		SpendByModel:      make(map[string]int64),
		SpendByTeam:       make(map[string]int64),
		SpendByUser:       make(map[string]int64),
		SpendByVirtualKey: make(map[string]int64),
	}
	for _, ev := range events {
		if ev.TeamID != teamID {
			continue
		}
		sum.TotalRequests++
		sum.TotalTokens += int64(ev.Usage.TotalTokens)
		sum.TotalCostMicros += ev.CostMicros
		if reason := storage.ClassifyUnpricedReason(ev.PricingStatus); reason != "" {
			sum.UnpricedRequests++
			sum.UnpricedTokens += int64(ev.Usage.TotalTokens)
			if sum.UnpricedByReason == nil {
				sum.UnpricedByReason = make(map[string]int64)
			}
			sum.UnpricedByReason[reason]++
		}
		sum.SpendByProvider[string(ev.Provider)] += ev.CostMicros
		sum.SpendByModel[ev.ResolvedModel] += ev.CostMicros
		if ev.TeamID != "" {
			sum.SpendByTeam[ev.TeamID] += ev.CostMicros
		}
		if ev.UserID != "" {
			sum.SpendByUser[ev.UserID] += ev.CostMicros
		}
		if ev.VirtualKeyID != "" {
			sum.SpendByVirtualKey[ev.VirtualKeyID] += ev.CostMicros
		}
	}
	sum.TotalCostUSD = float64(sum.TotalCostMicros) / 1_000_000.0
	return sum
}
