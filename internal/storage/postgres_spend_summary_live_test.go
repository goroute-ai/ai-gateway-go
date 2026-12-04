package storage

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// TestPostgresSpendSummaryBoundedWindow verifies the live SQL applies the
// default and clamped [start, end] window predicates.
func TestPostgresSpendSummaryBoundedWindow(t *testing.T) {
	ctx := context.Background()
	pool, err := NewPostgresPool(ctx, livePostgresDSN())
	if err != nil {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatalf("GATEWAY_REQUIRE_LIVE_DEPS=1 set, but PostgreSQL unreachable: %v", err)
		}
		t.Skipf("skipping live PostgreSQL spend summary test: %v", err)
	}
	defer pool.Close()

	var schemaReady bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'spend_logs')`).Scan(&schemaReady); err != nil {
		t.Fatalf("check schema readiness: %v", err)
	}
	if !schemaReady {
		if err := RunMigrationsDir(ctx, pool, filepath.Join("..", "..", "migrations")); err != nil {
			t.Fatalf("run migrations: %v", err)
		}
	}
	repo, err := NewPostgresRepository(ctx, pool)
	if err != nil {
		t.Fatalf("new repository: %v", err)
	}
	now := time.Now().UTC()
	orgID := fmt.Sprintf("org-summary-live-%d", now.UnixNano())
	teamID := orgID + "-team"
	events := []domain.SpendEvent{
		{ID: orgID + "-fresh", OrgID: orgID, TeamID: teamID, Endpoint: "/v1/chat/completions", RequestedModel: "m", ResolvedModel: "m", Provider: domain.ProviderOpenAI, CostMicros: 100, CreatedAt: now.Add(-time.Hour)},
		{ID: orgID + "-old", OrgID: orgID, TeamID: teamID, Endpoint: "/v1/chat/completions", RequestedModel: "m", ResolvedModel: "m", Provider: domain.ProviderOpenAI, CostMicros: 200, CreatedAt: now.AddDate(0, 0, -60)},
		{ID: orgID + "-ancient", OrgID: orgID, TeamID: teamID, Endpoint: "/v1/chat/completions", RequestedModel: "m", ResolvedModel: "m", Provider: domain.ProviderOpenAI, CostMicros: 400, CreatedAt: now.AddDate(0, 0, -200)},
	}
	if err := repo.RecordSpendBatch(ctx, events); err != nil {
		t.Fatalf("record spend batch: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM spend_logs WHERE org_id = $1`, orgID)
	})

	defaultSummary, err := repo.GetSpendSummary(ctx, orgID)
	if err != nil {
		t.Fatalf("default summary: %v", err)
	}
	if defaultSummary.TotalCostMicros != 100 {
		t.Fatalf("default 30d window total = %d, want 100", defaultSummary.TotalCostMicros)
	}
	explicit, err := repo.GetSpendSummary(ctx, orgID, SpendSummaryWindow{Start: now.AddDate(0, 0, -90), End: now})
	if err != nil {
		t.Fatalf("explicit summary: %v", err)
	}
	if explicit.TotalCostMicros != 300 {
		t.Fatalf("90d window total = %d, want 300", explicit.TotalCostMicros)
	}
	clamped, err := repo.GetSpendSummary(ctx, orgID, SpendSummaryWindow{Start: now.AddDate(0, 0, -500), End: now})
	if err != nil {
		t.Fatalf("clamped summary: %v", err)
	}
	if clamped.TotalCostMicros != 300 {
		t.Fatalf("clamped window total = %d, want 300", clamped.TotalCostMicros)
	}
	teamSummary, err := repo.GetTeamSpendSummary(ctx, orgID, teamID)
	if err != nil {
		t.Fatalf("team summary: %v", err)
	}
	if teamSummary.TotalCostMicros != 100 {
		t.Fatalf("team default window total = %d, want 100", teamSummary.TotalCostMicros)
	}
}
