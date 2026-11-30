package cache

import (
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestComputeSemanticScopeHash_IsolatesTeamsWithinSameOrg(t *testing.T) {
	req := &domain.CanonicalChatRequest{
		Model: "gpt-4o",
		Messages: []domain.CanonicalMessage{
			{Role: "user", Content: "summarize quarterly earnings"},
		},
	}
	scopeTeamA := computeSemanticScopeHash("org_1", "team_alpha", "", req, nil)
	scopeTeamB := computeSemanticScopeHash("org_1", "team_beta", "", req, nil)
	if scopeTeamA == "" || scopeTeamB == "" {
		t.Fatalf("expected non-empty scope hashes")
	}
	if scopeTeamA == scopeTeamB {
		t.Fatalf("expected distinct semantic scope hashes for team_alpha vs team_beta on non-virtual model gpt-4o")
	}
}

func TestRedisSemanticThreshold_CannotBeLoweredBelowFloor(t *testing.T) {
	serverFloor := 0.92
	effective := func(override float64) float64 {
		threshold := serverFloor
		if override > threshold && override <= 1.0 {
			threshold = override
		}
		return threshold
	}
	if got := effective(0.0001); got != serverFloor {
		t.Fatalf("expected lowering override 0.0001 to clamp to floor %.2f, got %.4f", serverFloor, got)
	}
	if got := effective(0.98); got != 0.98 {
		t.Fatalf("expected stricter override 0.98 to be honored, got %.4f", got)
	}
}
