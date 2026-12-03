package server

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
	errCodeSpendPersistenceUnavailable = "spend_persistence_unavailable"
	errMsgSpendPersistenceUnavailable  = "unable to persist request accounting"
)

type pricedBillableAttempt struct {
	attempt    domain.BillableAttempt
	costMicros int64
}

type additionalBillableTotals struct {
	promptTokens     int
	completionTokens int
	totalTokens      int
	costMicros       int64
	items            []pricedBillableAttempt
}

func aggregateAdditionalBillableAttempts(meta *router.ExecutionMeta) additionalBillableTotals {
	var out additionalBillableTotals
	if meta == nil || len(meta.AdditionalBillableAttempts) == 0 {
		return out
	}
	for _, att := range meta.AdditionalBillableAttempts {
		if !att.HasUsage() {
			continue
		}
		u := att.Usage
		if u.TotalTokens <= 0 {
			u.TotalTokens = u.PromptTokens + u.CompletionTokens
		}
		att.Usage = u
		cost := finops.CalculateCostMicros(att.GlobalModel, u)
		out.promptTokens += u.PromptTokens
		out.completionTokens += u.CompletionTokens
		out.totalTokens += u.TotalTokens
		out.costMicros += cost
		out.items = append(out.items, pricedBillableAttempt{
			attempt:    att,
			costMicros: cost,
		})
	}
	return out
}

func buildBillableAttemptSpendEvent(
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

func (s *GatewayServer) persistAdditionalBillableAttempts(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	reqID, traceID, endpoint string,
	modality domain.ModalityType,
	requestedModel string,
	isStream bool,
	totals additionalBillableTotals,
) error {
	if len(totals.items) == 0 {
		return nil
	}
	settleCtx := context.Background()
	if ctx != nil {
		settleCtx = context.WithoutCancel(ctx)
	}
	settleCtx, cancel := context.WithTimeout(settleCtx, 2*time.Second)
	defer cancel()

	var firstErr error
	for _, item := range totals.items {
		ev := buildBillableAttemptSpendEvent(
			idCtx, reqID, traceID, endpoint, modality, requestedModel, isStream,
			item.attempt, item.costMicros,
		)
		if ctx != nil {
			ev = enrichSpendEventFromContext(ctx, ev)
		}
		if s.collector != nil {
			s.collector.Record(observability.RequestObservation{
				Provider:         string(ev.Provider),
				DeploymentID:     ev.DeploymentID,
				DeploymentName:   item.attempt.DeploymentName,
				Model:            ev.ResolvedModel,
				StatusCode:       ev.StatusCode,
				LatencyMs:        ev.LatencyMs,
				PromptTokens:     ev.Usage.PromptTokens,
				CompletionTokens: ev.Usage.CompletionTokens,
				CostMicros:       ev.CostMicros,
			})
		}
		if s.spendWorker != nil {
			if err := s.spendWorker.Record(settleCtx, ev); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (s *GatewayServer) recordLateHedgeUsage(ctx context.Context, ev router.LateHedgeUsageEvent) {
	if s == nil || !ev.Attempt.HasUsage() {
		return
	}
	u := ev.Attempt.Usage
	if u.TotalTokens <= 0 {
		u.TotalTokens = u.PromptTokens + u.CompletionTokens
	}
	ev.Attempt.Usage = u
	costMicros := finops.CalculateCostMicros(ev.Attempt.GlobalModel, u)

	settleCtx := context.Background()
	if ctx != nil {
		settleCtx = context.WithoutCancel(ctx)
	}
	settleCtx, cancel := context.WithTimeout(settleCtx, 2*time.Second)
	defer cancel()

	spendEv := buildBillableAttemptSpendEvent(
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
		spendEv = enrichSpendEventFromContext(ctx, spendEv)
	}
	if s.collector != nil {
		s.collector.Record(observability.RequestObservation{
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
	if s.spendWorker != nil {
		_ = s.spendWorker.Record(settleCtx, spendEv)
	}
}
