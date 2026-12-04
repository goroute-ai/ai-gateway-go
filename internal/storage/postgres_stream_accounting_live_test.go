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
	if _, err := repo.SettleStreamAccounting(ctx, session); err != nil {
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

func TestPostgresStreamAccountingClaimAndPrune(t *testing.T) {
	ctx := t.Context()
	repo := openLiveStreamAccountingRepo(t)

	active := &domain.StreamAccountingSession{
		RequestID: "req-stream-live-claim", OrgID: "org-stream-live",
		Endpoint: "/v1/chat/completions", RequestedModel: "synthetic-model", ReservationTokens: 20, CostMicros: 500,
	}
	if err := repo.StartStreamAccounting(ctx, active); err != nil {
		t.Fatal(err)
	}
	claimed, err := repo.ClaimStaleStreamAccountingSessions(ctx, time.Now().UTC().Add(time.Hour), 10)
	if err != nil || len(claimed) != 1 || claimed[0].RequestID != active.RequestID {
		t.Fatalf("expected 1 claimed stale session, got %+v err=%v", claimed, err)
	}
	openRow, err := repo.GetStreamAccounting(ctx, active.RequestID)
	if err != nil || openRow.Status != domain.StreamAccountingStarted {
		t.Fatalf("expected claimed session to remain request_started, got %+v err=%v", openRow, err)
	}

	settled := &domain.StreamAccountingSession{
		RequestID: "req-stream-live-settled", OrgID: "org-stream-live",
		Endpoint: "/v1/chat/completions", RequestedModel: "synthetic-model", ReservationTokens: 10,
	}
	if err := repo.StartStreamAccounting(ctx, settled); err != nil {
		t.Fatal(err)
	}
	settled.Status = domain.StreamAccountingSettled
	if _, err := repo.SettleStreamAccounting(ctx, settled); err != nil {
		t.Fatal(err)
	}
	pruned, err := repo.PruneTerminalStreamAccountingSessionsBefore(ctx, time.Now().UTC().Add(time.Hour))
	if err != nil || pruned != 1 {
		t.Fatalf("expected 1 terminal session pruned, got pruned=%d err=%v", pruned, err)
	}
	if _, err := repo.GetStreamAccounting(ctx, active.RequestID); err != nil {
		t.Fatalf("expected active session retained after prune: %v", err)
	}
}
