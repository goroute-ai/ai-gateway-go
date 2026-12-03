package storage

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func openLiveStreamAccountingRepo(t *testing.T) *PostgresRepository {
	t.Helper()
	ctx := t.Context()
	pool, err := NewPostgresPool(ctx, livePostgresDSN())
	if err != nil {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatalf("PostgreSQL is required: %v", err)
		}
		t.Skipf("skipping live PostgreSQL stream accounting test: %v", err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatal(err)
	}
	if err := RunMigrationsDir(ctx, pool, filepath.Join("..", "..", "migrations")); err != nil {
		t.Fatal(err)
	}
	repo, err := NewPostgresRepository(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	return repo
}

func TestPostgresStreamAccountingLifecycle(t *testing.T) {
	ctx := t.Context()
	repo := openLiveStreamAccountingRepo(t)

	session := &domain.StreamAccountingSession{
		RequestID: "req-stream-live", OrgID: "org-stream-live", VirtualKeyID: "vk-stream-live",
		Endpoint: "/v1/chat/completions", RequestedModel: "synthetic-model", ReservationTokens: 64, CostMicros: 1200,
	}
	if err := repo.StartStreamAccounting(ctx, session); err != nil {
		t.Fatal(err)
	}
	session.WinningDeploymentID = "dep-stream-live"
	session.CandidateDeploymentIDs = []string{"dep-stream-live"}
	if err := repo.UpdateStreamAccounting(ctx, session); err != nil {
		t.Fatal(err)
	}
	session.Status = domain.StreamAccountingSettled
	session.Usage = domain.TokenUsage{PromptTokens: 10, CompletionTokens: 7, TotalTokens: 17}
	if err := repo.SettleStreamAccounting(ctx, session); err != nil {
		t.Fatal(err)
	}
	stored, err := repo.GetStreamAccounting(ctx, session.RequestID)
	if err != nil || stored.Status != domain.StreamAccountingSettled || stored.Usage.TotalTokens != 17 || stored.WinningDeploymentID != "dep-stream-live" {
		t.Fatalf("unexpected PostgreSQL session: %+v, %v", stored, err)
	}

	abandoned := &domain.StreamAccountingSession{
		RequestID: "req-stream-live-abandoned", OrgID: "org-stream-live",
		RequestedModel: "synthetic-model", ReservationTokens: 32, CostMicros: 800,
	}
	if err := repo.StartStreamAccounting(ctx, abandoned); err != nil {
		t.Fatal(err)
	}
	recovered, err := repo.RecoverAbandonedStreamAccounting(ctx, time.Now().Add(time.Hour), 10)
	if err != nil || len(recovered) != 1 || recovered[0].RequestID != abandoned.RequestID || recovered[0].CostMicros != 800 {
		t.Fatalf("unexpected PostgreSQL recovery: %+v, %v", recovered, err)
	}
	stored, err = repo.GetStreamAccounting(ctx, abandoned.RequestID)
	if err != nil || stored.Status != domain.StreamAccountingAbandoned {
		t.Fatalf("abandoned state not persisted: %+v, %v", stored, err)
	}
}
