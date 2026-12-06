package admission

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
)

const (
	// ErrCodeSpendPersistenceUnavailable is returned when spend accounting persistence fails.
	ErrCodeSpendPersistenceUnavailable = "spend_persistence_unavailable"
	// ErrMsgSpendPersistenceUnavailable is the standard message for spend persistence failures.
	ErrMsgSpendPersistenceUnavailable = "unable to persist request accounting"
)

// PricedBillableAttempt pairs an additional hedged/fallback attempt with its
// integer micro-dollar cost.
type PricedBillableAttempt struct {
	Attempt    domain.BillableAttempt
	CostMicros int64
}

// AdditionalBillableTotals aggregates token usage and integer micro-dollar cost
// across all non-winning billable attempts recorded in ExecutionMeta.
type AdditionalBillableTotals struct {
	PromptTokens     int
	CompletionTokens int
	TotalTokens      int
	CostMicros       int64
	Items            []PricedBillableAttempt
}

// AggregateAdditionalBillableAttempts sums usage and integer micro-dollar costs
// across all additional billable attempts using saturating micro-dollar addition.
func AggregateAdditionalBillableAttempts(meta *router.ExecutionMeta) AdditionalBillableTotals {
	var out AdditionalBillableTotals
	if meta == nil || len(meta.AdditionalBillableAttempts) == 0 {
		return out
	}
	for _, att := range meta.AdditionalBillableAttempts {
		if !att.HasUsage() {
			continue
		}
		u, _ := domain.SanitizeTokenUsage(&att.Usage)
		if u.TotalTokens <= 0 {
			u.TotalTokens = u.PromptTokens + u.CompletionTokens
		}
		att.Usage = u
		cost, _ := domain.SanitizeCostMicros(finops.CalculateCostMicros(att.GlobalModel, u))
		out.PromptTokens += u.PromptTokens
		out.CompletionTokens += u.CompletionTokens
		out.TotalTokens += u.TotalTokens
		out.CostMicros = domain.AddSafeMicroDollars(out.CostMicros, cost)
		out.Items = append(out.Items, PricedBillableAttempt{
			Attempt:    att,
			CostMicros: cost,
		})
	}
	return out
}

// BuildBillableAttemptSpendEvent constructs a SpendEvent for a hedged or
// fallback provider attempt using exact integer micro-dollars.
func BuildBillableAttemptSpendEvent(
	idCtx *domain.IdentityContext,
	reqID, traceID, endpoint string,
	modality domain.ModalityType,
	requestedModel string,
	isStream bool,
	att domain.BillableAttempt,
	costMicros int64,
) domain.SpendEvent {
	pricingVer := 1
	var provenance string
	if att.GlobalModel != nil {
		if att.GlobalModel.PricingVersion > 0 {
			pricingVer = att.GlobalModel.PricingVersion
		}
		provenance = att.GlobalModel.PricingProvenanceSource
	}
	resolvedModel := att.Model
	if resolvedModel == "" {
		resolvedModel = requestedModel
	}
	statusCode := http.StatusOK
	if att.Canceled {
		statusCode = 499
	} else if att.Error != "" {
		statusCode = http.StatusBadGateway
	}
	ev := domain.SpendEvent{
		ID:                      "sp_" + uuid.NewString(),
		RequestID:               reqID,
		TraceID:                 traceID,
		Endpoint:                endpoint,
		Modality:                modality,
		RequestedModel:          requestedModel,
		ResolvedModel:           resolvedModel,
		Provider:                att.Provider,
		DeploymentID:            att.DeploymentID,
		PricingVersion:          pricingVer,
		PricingStatus:           domain.ResolvePricingStatus(att.GlobalModel),
		PricingProvenanceSource: provenance,
		Usage:                   att.Usage,
		CostMicros:              costMicros,
		LatencyMs:               att.LatencyMs,
		StatusCode:              statusCode,
		IsStream:                isStream,
		ErrorMessage:            att.Error,
		CreatedAt:               time.Now().UTC(),
	}
	if idCtx != nil {
		ev.OrgID = idCtx.OrgID
		ev.TeamID = idCtx.TeamID
		ev.ProjectID = idCtx.ProjectID
		ev.UserID = idCtx.UserID
		ev.VirtualKeyID = idCtx.VirtualKeyID
	}
	return ev
}

// PersistAdditionalBillableAttempts records observability observations and
// durable spend events for each additional billable attempt.
func (s *Service) PersistAdditionalBillableAttempts(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	reqID, traceID, endpoint string,
	modality domain.ModalityType,
	requestedModel string,
	isStream bool,
	totals AdditionalBillableTotals,
) error {
	if s == nil || len(totals.Items) == 0 {
		return nil
	}
	settleCtx := context.Background()
	if ctx != nil {
		settleCtx = context.WithoutCancel(ctx)
	}
	settleCtx, cancel := context.WithTimeout(settleCtx, 2*time.Second)
	defer cancel()

	var firstErr error
	for _, item := range totals.Items {
		ev := BuildBillableAttemptSpendEvent(
			idCtx, reqID, traceID, endpoint, modality, requestedModel, isStream,
			item.Attempt, item.CostMicros,
		)
		if ctx != nil {
			ev = s.enrichSpendEvent(ctx, ev)
		}
		if s.deps.Collector != nil {
			s.deps.Collector.Record(observability.RequestObservation{
				Provider:         string(ev.Provider),
				DeploymentID:     ev.DeploymentID,
				DeploymentName:   item.Attempt.DeploymentName,
				Model:            ev.ResolvedModel,
				StatusCode:       ev.StatusCode,
				LatencyMs:        ev.LatencyMs,
				PromptTokens:     ev.Usage.PromptTokens,
				CompletionTokens: ev.Usage.CompletionTokens,
				CostMicros:       ev.CostMicros,
			})
		}
		if s.deps.SpendWorker != nil {
			if err := s.deps.SpendWorker.Record(settleCtx, ev); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// RecordLateHedgeUsage persists spend and telemetry for a losing hedged request
// that finished after the winning response was already returned.
func (s *Service) RecordLateHedgeUsage(ctx context.Context, ev router.LateHedgeUsageEvent) {
	if s == nil || !ev.Attempt.HasUsage() {
		return
	}
	u, _ := domain.SanitizeTokenUsage(&ev.Attempt.Usage)
	if u.TotalTokens <= 0 {
		u.TotalTokens = u.PromptTokens + u.CompletionTokens
	}
	ev.Attempt.Usage = u
	costMicros, _ := domain.SanitizeCostMicros(finops.CalculateCostMicros(ev.Attempt.GlobalModel, u))

	settleCtx := context.Background()
	if ctx != nil {
		settleCtx = context.WithoutCancel(ctx)
	}
	settleCtx, cancel := context.WithTimeout(settleCtx, 2*time.Second)
	defer cancel()

	spendEv := BuildBillableAttemptSpendEvent(
		ev.Identity,
		ev.RequestID,
		"",
		"/v1/chat/completions",
		domain.ModalityChat,
		ev.RequestedModel,
		ev.IsStream,
		ev.Attempt,
		costMicros,
	)
	if ctx != nil {
		spendEv = s.enrichSpendEvent(ctx, spendEv)
	}
	if s.deps.Collector != nil {
		s.deps.Collector.Record(observability.RequestObservation{
			Provider:         string(spendEv.Provider),
			DeploymentID:     spendEv.DeploymentID,
			DeploymentName:   ev.Attempt.DeploymentName,
			Model:            spendEv.ResolvedModel,
			StatusCode:       spendEv.StatusCode,
			LatencyMs:        spendEv.LatencyMs,
			PromptTokens:     spendEv.Usage.PromptTokens,
			CompletionTokens: spendEv.Usage.CompletionTokens,
			CostMicros:       spendEv.CostMicros,
		})
	}
	if s.deps.SpendWorker != nil {
		_ = s.deps.SpendWorker.Record(settleCtx, spendEv)
	}
}
