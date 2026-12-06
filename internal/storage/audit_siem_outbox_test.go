package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestAuditSIEMOutboxMemoryCapacityLeaseRecoveryAndOwnership(t *testing.T) {
	ctx := context.Background()
	repo := NewMemoryRepository()
	for _, id := range []string{"a", "b"} {
		if err := repo.EnqueueAuditSIEMOutboxEvent(ctx, &domain.AuditLog{ID: id, Action: "key.created"}, 2); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.EnqueueAuditSIEMOutboxEvent(ctx, &domain.AuditLog{ID: "overflow"}, 2); !errors.Is(err, ErrAuditSIEMOutboxCapacity) {
		t.Fatalf("overflow error=%v", err)
	}
	claimed, err := repo.ClaimAuditSIEMOutboxBatch(ctx, "owner-a", 1, 25*time.Millisecond)
	if err != nil || len(claimed) != 1 || claimed[0].AttemptCount != 1 {
		t.Fatalf("claim=%+v err=%v", claimed, err)
	}
	if err := repo.RenewAuditSIEMOutboxLease(ctx, "owner-a", []string{claimed[0].ID}, 25*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	other, err := repo.ClaimAuditSIEMOutboxBatch(ctx, "owner-b", 10, 25*time.Millisecond)
	if err != nil || len(other) != 1 || other[0].ID == claimed[0].ID {
		t.Fatalf("unexpired lease was stolen or wrong row claimed: %+v err=%v", other, err)
	}
	if err := repo.RenewAuditSIEMOutboxLease(ctx, "owner-b", []string{other[0].ID}, time.Hour); err != nil {
		t.Fatal(err)
	}
	time.Sleep(35 * time.Millisecond)
	recovered, err := repo.ClaimAuditSIEMOutboxBatch(ctx, "owner-c", 10, 25*time.Millisecond)
	if err != nil || len(recovered) != 1 || recovered[0].ID != claimed[0].ID || recovered[0].AttemptCount != 2 {
		t.Fatalf("expired lease recovery=%+v err=%v", recovered, err)
	}
	if err := repo.RenewAuditSIEMOutboxLease(ctx, "owner-a", []string{claimed[0].ID}, time.Minute); err == nil {
		t.Fatal("former owner renewed a stolen lease")
	}
	if err := repo.MarkAuditSIEMOutboxDelivered(ctx, "owner-c", []string{claimed[0].ID}); err != nil {
		t.Fatal(err)
	}
	pending, dead, err := repo.GetAuditSIEMOutboxDepths(ctx)
	if err != nil || pending != 1 || dead != 0 {
		t.Fatalf("pending=%d dead=%d err=%v", pending, dead, err)
	}
}

func TestAuditSIEMOutboxRetainsBacklogBeyondLegacyChannelCapacity(t *testing.T) {
	ctx := context.Background()
	repo := NewMemoryRepository()
	const total = 5000
	for i := 0; i < total; i++ {
		id := fmt.Sprintf("event-%d", i)
		if err := repo.EnqueueAuditSIEMOutboxEvent(ctx, &domain.AuditLog{ID: id, Action: "key.created"}, 0); err != nil {
			t.Fatalf("enqueue %s: %v", id, err)
		}
	}
	pending, dead, err := repo.GetAuditSIEMOutboxDepths(ctx)
	if err != nil || pending != total || dead != 0 {
		t.Fatalf("pending=%d dead=%d err=%v, want %d retained events", pending, dead, err, total)
	}
	delivered := 0
	for {
		batch, err := repo.ClaimAuditSIEMOutboxBatch(ctx, "owner", 500, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if len(batch) == 0 {
			break
		}
		ids := make([]string, len(batch))
		for i := range batch {
			ids[i] = batch[i].ID
		}
		if err := repo.MarkAuditSIEMOutboxDelivered(ctx, "owner", ids); err != nil {
			t.Fatal(err)
		}
		delivered += len(batch)
	}
	if delivered != total {
		t.Fatalf("delivered=%d, want %d", delivered, total)
	}
	pending, dead, err = repo.GetAuditSIEMOutboxDepths(ctx)
	if err != nil || pending != 0 || dead != 0 {
		t.Fatalf("after drain pending=%d dead=%d err=%v", pending, dead, err)
	}
}

func TestAuditSIEMOutboxRedactsPayloadAndDeadLetterError(t *testing.T) {
	ctx := context.Background()
	repo := NewMemoryRepository()
	if err := repo.EnqueueAuditSIEMOutboxEvent(ctx, &domain.AuditLog{
		ID: "redact", Action: "key.created",
		Details: map[string]any{
			"nested": map[string]any{
				"authorization": "Bearer synthetic-raw-token",
				"api_key":       "synthetic-secret-value",
			},
		},
	}, 10); err != nil {
		t.Fatal(err)
	}
	claimed, err := repo.ClaimAuditSIEMOutboxBatch(ctx, "owner-redact", 1, time.Minute)
	if err != nil || len(claimed) != 1 || claimed[0].Log == nil {
		t.Fatalf("claim=%+v err=%v", claimed, err)
	}
	raw := fmt.Sprintf("%v", claimed[0].Log.Details["nested"])
	if strings.Contains(raw, "synthetic-raw-token") || strings.Contains(raw, "synthetic-secret-value") {
		t.Fatalf("redacted outbox payload leaked a secret: %v", claimed[0].Log.Details["nested"])
	}
	if err := repo.MarkAuditSIEMOutboxDeadLetter(ctx, "owner-redact", []string{claimed[0].ID}, errors.New("synthetic failure with Bearer raw-failure-token")); err != nil {
		t.Fatal(err)
	}
	pending, dead, err := repo.GetAuditSIEMOutboxDepths(ctx)
	if err != nil || pending != 0 || dead != 1 {
		t.Fatalf("pending=%d dead=%d err=%v", pending, dead, err)
	}
}

func TestAuditSIEMOutboxNilPoolFailsClosed(t *testing.T) {
	ctx := t.Context()
	pg := &PostgresRepository{}
	pg.ConfigureAuditSIEMOutbox(10)
	if enabled, limit := pg.auditSIEMOutboxConfig(); !enabled || limit != 10 {
		t.Fatalf("auditSIEMOutboxConfig() = (%v, %d), want (true, 10)", enabled, limit)
	}
	if err := pg.EnqueueAuditSIEMOutboxEvent(ctx, &domain.AuditLog{ID: "nil-pool", Action: "key.created"}, 10); !errors.Is(err, errPostgresPoolUninitialized) {
		t.Fatalf("EnqueueAuditSIEMOutboxEvent err = %v, want %v", err, errPostgresPoolUninitialized)
	}
	if _, err := pg.ClaimAuditSIEMOutboxBatch(ctx, "owner", 1, time.Minute); !errors.Is(err, errPostgresPoolUninitialized) {
		t.Fatalf("ClaimAuditSIEMOutboxBatch err = %v, want %v", err, errPostgresPoolUninitialized)
	}
	if err := pg.RenewAuditSIEMOutboxLease(ctx, "owner", []string{"id"}, time.Minute); !errors.Is(err, errPostgresPoolUninitialized) {
		t.Fatalf("RenewAuditSIEMOutboxLease err = %v, want %v", err, errPostgresPoolUninitialized)
	}
	if err := pg.MarkAuditSIEMOutboxDelivered(ctx, "owner", []string{"id"}); !errors.Is(err, errPostgresPoolUninitialized) {
		t.Fatalf("MarkAuditSIEMOutboxDelivered err = %v, want %v", err, errPostgresPoolUninitialized)
	}
	if err := pg.MarkAuditSIEMOutboxRetry(ctx, "owner", []string{"id"}, errors.New("boom"), time.Now().UTC(), 3); !errors.Is(err, errPostgresPoolUninitialized) {
		t.Fatalf("MarkAuditSIEMOutboxRetry err = %v, want %v", err, errPostgresPoolUninitialized)
	}
	if err := pg.MarkAuditSIEMOutboxDeadLetter(ctx, "owner", []string{"id"}, errors.New("boom")); !errors.Is(err, errPostgresPoolUninitialized) {
		t.Fatalf("MarkAuditSIEMOutboxDeadLetter err = %v, want %v", err, errPostgresPoolUninitialized)
	}
	if _, _, err := pg.GetAuditSIEMOutboxDepths(ctx); !errors.Is(err, errPostgresPoolUninitialized) {
		t.Fatalf("GetAuditSIEMOutboxDepths err = %v, want %v", err, errPostgresPoolUninitialized)
	}
	if _, err := pg.PruneDeliveredAuditSIEMOutbox(ctx, time.Now().UTC().Add(time.Second), 10); !errors.Is(err, errPostgresPoolUninitialized) {
		t.Fatalf("PruneDeliveredAuditSIEMOutbox err = %v, want %v", err, errPostgresPoolUninitialized)
	}

	mem := NewMemoryRepository()
	mem.ConfigureAuditSIEMOutbox(10)
	if err := mem.EnqueueAuditSIEMOutboxEvent(ctx, &domain.AuditLog{ID: "mem-lifecycle", Action: "key.created"}, 10); err != nil {
		t.Fatal(err)
	}
	claimed, err := mem.ClaimAuditSIEMOutboxBatch(ctx, "owner", 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim=%+v err=%v", claimed, err)
	}
	if err := mem.MarkAuditSIEMOutboxDelivered(ctx, "owner", []string{claimed[0].ID}); err != nil {
		t.Fatal(err)
	}
	removed, err := mem.PruneDeliveredAuditSIEMOutbox(ctx, time.Now().UTC().Add(time.Second), 10)
	if err != nil || removed != 1 {
		t.Fatalf("removed=%d err=%v", removed, err)
	}
}

func TestPruneDeliveredAuditSIEMOutboxPreservesPendingAndDeadLetter(t *testing.T) {
	ctx := context.Background()
	repo := NewMemoryRepository()
	for _, id := range []string{"delivered", "pending", "dead"} {
		if err := repo.EnqueueAuditSIEMOutboxEvent(ctx, &domain.AuditLog{ID: id, Action: "key.created"}, 10); err != nil {
			t.Fatal(err)
		}
	}
	delivered, err := repo.ClaimAuditSIEMOutboxBatch(ctx, "owner", 1, time.Minute)
	if err != nil || len(delivered) != 1 {
		t.Fatalf("delivered claim=%+v err=%v", delivered, err)
	}
	if err := repo.MarkAuditSIEMOutboxDelivered(ctx, "owner", []string{delivered[0].ID}); err != nil {
		t.Fatal(err)
	}
	dead, err := repo.ClaimAuditSIEMOutboxBatch(ctx, "owner", 1, time.Minute)
	if err != nil || len(dead) != 1 {
		t.Fatalf("dead claim=%+v err=%v", dead, err)
	}
	if err := repo.MarkAuditSIEMOutboxDeadLetter(ctx, "owner", []string{dead[0].ID}, errors.New("terminal")); err != nil {
		t.Fatal(err)
	}
	removed, err := repo.PruneDeliveredAuditSIEMOutbox(ctx, time.Now().UTC().Add(time.Second), 10)
	if err != nil || removed != 1 {
		t.Fatalf("removed=%d err=%v, want 1", removed, err)
	}
	pending, deadCount, err := repo.GetAuditSIEMOutboxDepths(ctx)
	if err != nil || pending != 1 || deadCount != 1 {
		t.Fatalf("pending=%d dead=%d err=%v, want pending and dead-letter rows preserved", pending, deadCount, err)
	}
}
