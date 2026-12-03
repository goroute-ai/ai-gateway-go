package storage

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestAuditM16PostgresStreamAccountingLifecycle(t *testing.T) {
	ctx := context.Background()
	pool, err := NewPostgresPool(ctx, livePostgresDSN())
	if err != nil {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatalf("PostgreSQL is required: %v", err)
		}
		t.Skipf("skipping live PostgreSQL stream accounting test: %v", err)
	}
	defer pool.Close()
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
	session := &domain.StreamAccountingSession{
		RequestID: "req-live-m16", OrgID: "org-live-m16", VirtualKeyID: "vk-live-m16",
		Endpoint: "/v1/chat/completions", RequestedModel: "synthetic-model", ReservationTokens: 64,
	}
	if err := repo.StartStreamAccounting(ctx, session); err != nil {
		t.Fatal(err)
	}
	session.WinningDeploymentID = "dep-live-m16"
	session.CandidateDeploymentIDs = []string{"dep-live-m16"}
	if err := repo.UpdateStreamAccounting(ctx, session); err != nil {
		t.Fatal(err)
	}
	session.Status = domain.StreamAccountingSettled
	session.Usage = domain.TokenUsage{PromptTokens: 10, CompletionTokens: 7, TotalTokens: 17}
	if err := repo.SettleStreamAccounting(ctx, session); err != nil {
		t.Fatal(err)
	}
	stored, err := repo.GetStreamAccounting(ctx, session.RequestID)
	if err != nil || stored.Status != domain.StreamAccountingSettled || stored.Usage.TotalTokens != 17 || stored.WinningDeploymentID != "dep-live-m16" {
		t.Fatalf("unexpected PostgreSQL session: %+v, %v", stored, err)
	}

	abandoned := &domain.StreamAccountingSession{RequestID: "req-live-m16-abandoned", OrgID: "org-live-m16", RequestedModel: "synthetic-model", ReservationTokens: 32}
	if err := repo.StartStreamAccounting(ctx, abandoned); err != nil {
		t.Fatal(err)
	}
	recovered, err := repo.RecoverAbandonedStreamAccounting(ctx, time.Now().Add(time.Hour), 10)
	if err != nil || len(recovered) != 1 || recovered[0].RequestID != abandoned.RequestID {
		t.Fatalf("unexpected PostgreSQL recovery: %+v, %v", recovered, err)
	}
	stored, err = repo.GetStreamAccounting(ctx, abandoned.RequestID)
	if err != nil || stored.Status != domain.StreamAccountingAbandoned {
		t.Fatalf("abandoned state not persisted: %+v, %v", stored, err)
	}
}
