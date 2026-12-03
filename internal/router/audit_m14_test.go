package router

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestAuditM14BlockedLoserRace(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		name := "chat"
		if streaming {
			name = "stream"
		}
		t.Run(name, func(t *testing.T) {
			cfg := config.RouterConfig{
				DropUnsupportedParams: true,
				MaxHedgeConcurrency:   2,
				BaseRetryDelay:        time.Millisecond,
				MaxRetryDelay:         5 * time.Millisecond,
			}
			repo, reg, vault, _, _, rm, org := newRoutingTestEnv(t, nil, cfg)
			slowStarted := make(chan struct{})
			releaseSlow := make(chan struct{})
			var slowOnce sync.Once
			adp := &routingMockAdapter{
				provider: domain.ProviderOpenAI,
				chatFn: func(ctx context.Context, dep *domain.Deployment, req *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, error) {
					if strings.Contains(dep.DeploymentName, "slow") {
						slowOnce.Do(func() { close(slowStarted) })
						<-releaseSlow
						return &domain.CanonicalChatResponse{
							ID: "slow-loser", Provider: domain.ProviderOpenAI, Model: req.ResolvedModel,
							Usage: domain.TokenUsage{PromptTokens: 4, CompletionTokens: 6, TotalTokens: 10},
						}, nil
					}
					return &domain.CanonicalChatResponse{
						ID: "fast-winner", Provider: domain.ProviderOpenAI, Model: req.ResolvedModel,
						Usage: domain.TokenUsage{PromptTokens: 2, CompletionTokens: 3, TotalTokens: 5},
					}, nil
				},
				streamFn: func(ctx context.Context, dep *domain.Deployment, req *domain.CanonicalChatRequest, emit adapter.StreamChunkHandler) (*domain.TokenUsage, error) {
					if strings.Contains(dep.DeploymentName, "slow") {
						slowOnce.Do(func() { close(slowStarted) })
						<-releaseSlow
						_ = emit(&domain.CanonicalStreamChunk{Choices: []domain.CanonicalStreamChoice{{Delta: domain.CanonicalStreamDelta{Content: "loser-must-not-leak"}}}})
						return &domain.TokenUsage{PromptTokens: 4, CompletionTokens: 6, TotalTokens: 10}, context.Canceled
					}
					_ = emit(&domain.CanonicalStreamChunk{Choices: []domain.CanonicalStreamChoice{{Delta: domain.CanonicalStreamDelta{Content: "winner-only"}}}})
					return &domain.TokenUsage{PromptTokens: 2, CompletionTokens: 3, TotalTokens: 5}, nil
				},
			}
			reg.Register(adp)

			group := &domain.ModelGroup{
				OrgID: org.ID, Alias: "audit-m14-race", RoutingStrategy: domain.StrategyFastestResponse, IsActive: true,
			}
			if err := repo.CreateModelGroup(t.Context(), group); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"slow", "fast"} {
				registerRoutingModelAndDep(t, repo, vault, org.ID, group, &domain.GlobalModel{
					ID: "openai/audit-m14-" + name, Provider: domain.ProviderOpenAI, ModelName: "audit-m14-" + name,
					SupportsInference: true, SupportsStreaming: true, LifecycleStatus: domain.ModelStatusActive,
					Capabilities: domain.ModelCapabilities{Reasoning: domain.CapabilityUnsupported},
				}, "dep-"+name, "http://localhost")
			}

			type outcome struct {
				resp  *domain.CanonicalChatResponse
				usage *domain.TokenUsage
				meta  *ExecutionMeta
				text  string
				err   error
			}
			resultCh := make(chan outcome, 1)
			req := &domain.CanonicalChatRequest{
				RequestID: "req-audit-m14", Model: group.Alias, ReasoningEffort: "high",
				Messages: []domain.CanonicalMessage{{Role: "user", Content: "synthetic race"}},
			}
			if streaming {
				go func() {
					var text strings.Builder
					usage, meta, err := rm.ExecuteStream(t.Context(), &domain.IdentityContext{OrgID: org.ID}, req, func(chunk *domain.CanonicalStreamChunk) error {
						for _, choice := range chunk.Choices {
							text.WriteString(choice.Delta.Content)
						}
						return nil
					}, nil)
					resultCh <- outcome{usage: usage, meta: meta, text: text.String(), err: err}
				}()
			} else {
				go func() {
					resp, meta, err := rm.ExecuteChat(t.Context(), &domain.IdentityContext{OrgID: org.ID}, req)
					resultCh <- outcome{resp: resp, meta: meta, err: err}
				}()
			}

			select {
			case <-slowStarted:
			case <-time.After(2 * time.Second):
				t.Fatal("slow loser never started")
			}
			select {
			case result := <-resultCh:
				t.Fatalf("race returned before blocked loser joined: %+v", result)
			case <-time.After(20 * time.Millisecond):
			}
			close(releaseSlow)

			var result outcome
			select {
			case result = <-resultCh:
			case <-time.After(2 * time.Second):
				t.Fatal("race did not finish after loser release")
			}
			if result.err != nil || result.meta == nil {
				t.Fatalf("race failed: %+v", result)
			}
			if streaming {
				if result.text != "winner-only" {
					t.Fatalf("loser stream content leaked to client: %q", result.text)
				}
			} else if result.resp == nil || result.resp.ID != "fast-winner" {
				t.Fatalf("wrong client response: %+v", result.resp)
			}
			if len(result.meta.Attempts) != 2 {
				t.Fatalf("expected two immutable attempt results, got %+v", result.meta.Attempts)
			}
			var total domain.TokenUsage
			var sawSlow, sawFast bool
			for _, attempt := range result.meta.Attempts {
				total.PromptTokens += attempt.Usage.PromptTokens
				total.CompletionTokens += attempt.Usage.CompletionTokens
				total.TotalTokens += attempt.Usage.TotalTokens
				if !slices.Contains(attempt.DroppedParams, "reasoning_effort") {
					t.Fatalf("attempt did not retain dropped parameters: %+v", attempt)
				}
				switch attempt.DeploymentName {
				case "dep-slow":
					sawSlow = true
					if attempt.Usage.TotalTokens != 10 {
						t.Fatalf("losing usage was discarded: %+v", attempt)
					}
					if streaming && !attempt.Canceled {
						t.Fatalf("canceled usage-reporting loser not marked canceled: %+v", attempt)
					}
				case "dep-fast":
					sawFast = true
					if attempt.Usage.TotalTokens != 5 {
						t.Fatalf("winning usage mismatch: %+v", attempt)
					}
				}
			}
			if !strings.Contains(strings.Join(result.meta.Attempts[0].DroppedParams, ","), "reasoning_effort") && !strings.Contains(strings.Join(result.meta.Attempts[1].DroppedParams, ","), "reasoning_effort") {
				t.Fatal("reasoning_effort drop missing from both attempt snapshots")
			}
			if !sawSlow || !sawFast || total.TotalTokens != 15 || total.PromptTokens != 6 || total.CompletionTokens != 9 {
				t.Fatalf("incorrect aggregate attempt accounting: total=%+v attempts=%+v", total, result.meta.Attempts)
			}
		})
	}
}
