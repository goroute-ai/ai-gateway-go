package storage

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/jackc/pgx/v5/pgxpool"
)

func setupA2AOutboxLiveFixture(t *testing.T, ctx context.Context) (*pgxpool.Pool, *PostgresRepository, *domain.A2ATask, *domain.A2ATaskEvent) {
	t.Helper()
	pool, err := NewPostgresPool(ctx, livePostgresDSN())
	if err != nil {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatalf("PostgreSQL is required: %v", err)
		}
		t.Skipf("skipping live PostgreSQL A2A outbox test: %v", err)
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
	org := &domain.Organization{Name: "A2A Outbox Org", Slug: "a2a-outbox", IsActive: true}
	if err := repo.CreateOrganization(ctx, org); err != nil {
		t.Fatal(err)
	}
	agent := &domain.A2AAgent{OrgID: org.ID, Name: "A2A Outbox Agent", Slug: "a2a-outbox", EndpointURL: "https://agent.invalid/a2a", IsActive: true}
	if err := repo.CreateA2AAgent(ctx, agent); err != nil {
		t.Fatal(err)
	}
	task := &domain.A2ATask{AgentID: agent.ID, OrgID: org.ID, VirtualKeyID: "key", State: domain.A2ATaskStateWorking, InputMessageJSON: `{}`}
	if err := repo.CreateA2ATask(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := repo.SetA2APushNotificationConfig(ctx, &domain.A2APushNotificationConfig{TaskID: task.ID, TargetURL: "https://subscriber.invalid/webhook"}); err != nil {
		t.Fatal(err)
	}
	event, err := repo.AppendA2ATaskEvent(ctx, task.ID, "status", `{"state":"working"}`)
	if err != nil {
		t.Fatal(err)
	}
	return pool, repo, task, event
}

func assertA2AOutboxRetryAndDeadLetter(t *testing.T, ctx context.Context, pool *pgxpool.Pool, repo *PostgresRepository) *domain.A2AOutboxEvent {
	t.Helper()
	claimed, err := repo.ClaimPendingA2AOutboxEvents(ctx, 10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("outbox events=%d err=%v", len(claimed), err)
	}
	outbox := claimed[0]
	outbox.Status = domain.OutboxStatusPending
	outbox.NextAttemptAt = time.Now().UTC().Add(275 * time.Millisecond)
	if err := repo.UpdateA2AOutboxEvent(ctx, outbox); err != nil {
		t.Fatal(err)
	}
	var persistedRetry time.Time
	var status string
	var attempts int
	if err := pool.QueryRow(ctx, `SELECT next_attempt_at, status, attempt_count FROM a2a_outbox_events WHERE id=$1`, outbox.ID).Scan(&persistedRetry, &status, &attempts); err != nil {
		t.Fatal(err)
	}
	if delta := persistedRetry.Sub(outbox.NextAttemptAt); delta > time.Millisecond || delta < -time.Millisecond {
		t.Fatalf("persisted retry=%s, requested=%s", persistedRetry, outbox.NextAttemptAt)
	}
	if status != domain.OutboxStatusPending || attempts != 1 {
		t.Fatalf("status=%s attempts=%d", status, attempts)
	}
	outbox.Status = domain.OutboxStatusDeadLetter
	outbox.AttemptCount = 3
	if err := repo.UpdateA2AOutboxEvent(ctx, outbox); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM a2a_outbox_events WHERE id=$1`, outbox.ID).Scan(&status); err != nil || status != domain.OutboxStatusDeadLetter {
		t.Fatalf("dead-letter status=%s err=%v", status, err)
	}
	return outbox
}

func TestPostgresA2AOutboxBackoffAndEnvelope(t *testing.T) {
	ctx := t.Context()
	pool, repo, task, event := setupA2AOutboxLiveFixture(t, ctx)

	publications, err := repo.ClaimPendingA2AStreamPublications(ctx, 10)
	if err != nil || len(publications) != 1 {
		t.Fatalf("publications=%d err=%v", len(publications), err)
	}
	var envelope domain.A2AStreamEnvelope
	if err := json.Unmarshal([]byte(publications[0].PayloadJSON), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Version != 1 || envelope.EventID != event.ID || envelope.EventSeq != 1 || envelope.TaskID != task.ID || envelope.State != "working" || string(envelope.Payload) != event.PayloadJSON {
		t.Fatalf("unexpected persisted envelope: %+v", envelope)
	}

	outbox := assertA2AOutboxRetryAndDeadLetter(t, ctx, pool, repo)

	if _, err := pool.Exec(ctx, `
		CREATE FUNCTION reject_a2a_outbox() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic outbox insert failure'; END $$;
		CREATE TRIGGER reject_a2a_outbox BEFORE INSERT ON a2a_outbox_events FOR EACH ROW EXECUTE FUNCTION reject_a2a_outbox();
	`); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.AppendA2ATaskEvent(ctx, task.ID, "status", `{"state":"completed"}`); err == nil {
		t.Fatal("expected transactional outbox insert failure")
	}
	var lastSeq int64
	if err := pool.QueryRow(ctx, `SELECT last_event_seq FROM a2a_tasks WHERE id=$1`, task.ID).Scan(&lastSeq); err != nil || lastSeq != 1 {
		t.Fatalf("task sequence advanced after rollback: seq=%d err=%v", lastSeq, err)
	}
	if _, err := pool.Exec(ctx, `DROP TRIGGER reject_a2a_outbox ON a2a_outbox_events; DROP FUNCTION reject_a2a_outbox()`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DROP TABLE a2a_outbox_events`); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateA2AOutboxEvent(ctx, outbox); err == nil {
		t.Fatal("expected state-update failure to be visible")
	}
}
