package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestPostgresAuditSIEMOutboxCapacityLeasesAndRestart(t *testing.T) {
	ctx := context.Background()
	pool, err := NewPostgresPool(ctx, livePostgresDSN())
	if err != nil {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatalf("PostgreSQL is required: %v", err)
		}
		t.Skipf("skipping live PostgreSQL audit SIEM outbox test: %v", err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatal(err)
	}
	if err := RunMigrationsDir(ctx, pool, filepath.Join("..", "..", "migrations")); err != nil {
		t.Fatal(err)
	}
	first, err := NewPostgresRepository(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewPostgresRepository(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b"} {
		if err := first.EnqueueAuditSIEMOutboxEvent(ctx, &domain.AuditLog{
			ID: id, Action: "key.created",
			Details: map[string]any{"nested": map[string]any{"authorization": "synthetic-secret"}},
		}, 2); err != nil {
			t.Fatal(err)
		}
	}
	if err := second.EnqueueAuditSIEMOutboxEvent(ctx, &domain.AuditLog{ID: "overflow"}, 2); !errors.Is(err, ErrAuditSIEMOutboxCapacity) {
		t.Fatalf("cross-replica overflow=%v", err)
	}
	claimed, err := first.ClaimAuditSIEMOutboxBatch(ctx, "owner-a", 1, 25*time.Millisecond)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim=%+v err=%v", claimed, err)
	}
	if err := first.RenewAuditSIEMOutboxLease(ctx, "owner-a", []string{claimed[0].ID}, 25*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	other, err := second.ClaimAuditSIEMOutboxBatch(ctx, "owner-b", 10, 25*time.Millisecond)
	if err != nil || len(other) != 1 || other[0].ID == claimed[0].ID {
		t.Fatalf("unexpired lease was stolen or wrong row claimed: %+v err=%v", other, err)
	}
	if err := second.RenewAuditSIEMOutboxLease(ctx, "owner-b", []string{other[0].ID}, time.Hour); err != nil {
		t.Fatal(err)
	}
	time.Sleep(35 * time.Millisecond)
	recovered, err := second.ClaimAuditSIEMOutboxBatch(ctx, "owner-c", 10, 25*time.Millisecond)
	if err != nil || len(recovered) != 1 || recovered[0].ID != claimed[0].ID || recovered[0].AttemptCount != 2 {
		t.Fatalf("recovered=%+v err=%v", recovered, err)
	}
	if err := second.MarkAuditSIEMOutboxDelivered(ctx, "owner-c", []string{claimed[0].ID}); err != nil {
		t.Fatal(err)
	}
	if err := second.MarkAuditSIEMOutboxDelivered(ctx, "owner-b", []string{other[0].ID}); err != nil {
		t.Fatal(err)
	}
	if err := first.EnqueueAuditSIEMOutboxEvent(ctx, &domain.AuditLog{ID: "dead"}, 2); err != nil {
		t.Fatal(err)
	}
	deadEvent, err := first.ClaimAuditSIEMOutboxBatch(ctx, "owner-dead", 1, time.Minute)
	if err != nil || len(deadEvent) != 1 {
		t.Fatalf("dead claim=%+v err=%v", deadEvent, err)
	}
	if err := first.MarkAuditSIEMOutboxRetry(ctx, "owner-dead", []string{deadEvent[0].ID}, errors.New("synthetic terminal failure"), time.Now(), 1); err != nil {
		t.Fatal(err)
	}
	pending, dead, err := second.GetAuditSIEMOutboxDepths(ctx)
	if err != nil || pending != 0 || dead != 1 {
		t.Fatalf("after restart pending=%d dead=%d err=%v", pending, dead, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit_siem_outbox (id, idempotency_key, payload_json) VALUES ('malformed', 'malformed-key', '"not-json"'::jsonb)`); err != nil {
		t.Fatal(err)
	}
	if _, err := second.ClaimAuditSIEMOutboxBatch(ctx, "owner-malformed", 10, time.Minute); err == nil {
		t.Fatal("malformed durable payload must fail the claim")
	}
	var attempts int
	if err := pool.QueryRow(ctx, `SELECT attempt_count FROM audit_siem_outbox WHERE id='malformed'`).Scan(&attempts); err != nil || attempts != 0 {
		t.Fatalf("malformed claim did not roll back: attempts=%d err=%v", attempts, err)
	}
	if _, err := pool.Exec(ctx, `DROP TABLE audit_siem_outbox`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := second.GetAuditSIEMOutboxDepths(ctx); err == nil {
		t.Fatal("durable depth failure must be visible")
	}
}
