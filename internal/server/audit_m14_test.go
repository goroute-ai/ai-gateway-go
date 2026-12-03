package server

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
)

func TestAuditM14SettlementSumsBillableAttempts(t *testing.T) {
	winner := &domain.CanonicalChatResponse{Usage: domain.TokenUsage{PromptTokens: 2, CompletionTokens: 3, TotalTokens: 5}}
	meta := &router.ExecutionMeta{Attempts: []router.AttemptResult{
		{Usage: winner.Usage, CostMicros: 25},
		{Usage: domain.TokenUsage{PromptTokens: 4, CompletionTokens: 6, TotalTokens: 10}, CostMicros: 40, Canceled: true},
	}}
	usage, cost, attempts := billableChatAttempts(meta, winner, nil)
	if attempts != 2 || usage.PromptTokens != 6 || usage.CompletionTokens != 9 || usage.TotalTokens != 15 || cost != 65 {
		t.Fatalf("expected all billable attempts in settlement, got usage=%+v cost=%d attempts=%d", usage, cost, attempts)
	}
	if winner.Usage.TotalTokens != 5 {
		t.Fatalf("winner response was mutated: %+v", winner.Usage)
	}

	usage, cost, attempts = billableChatAttempts(&router.ExecutionMeta{}, winner, nil)
	if attempts != 0 || usage.TotalTokens != 5 || cost != 0 {
		t.Fatalf("ordinary non-hedged compatibility changed: usage=%+v cost=%d attempts=%d", usage, cost, attempts)
	}
}
