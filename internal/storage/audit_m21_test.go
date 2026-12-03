package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestAuditM21MemoryCapacityLeaseRecoveryAndOwnership(t *testing.T) {
	ctx := context.Background()
	repo := NewMemoryRepository()
	for _, id := range []string{"a", "b"} {
		if err := repo.EnqueueAuditSIEMEvent(ctx, &domain.AuditLog{ID: id, Action: "key.created"}, 2); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.EnqueueAuditSIEMEvent(ctx, &domain.AuditLog{ID: "overflow"}, 2); !errors.Is(err, ErrAuditSIEMOutboxCapacity) {
		t.Fatalf("overflow error=%v", err)
	}
	claimed, err := repo.ClaimAuditSIEMEvents(ctx, "owner-a", 1, 25*time.Millisecond)
	if err != nil || len(claimed) != 1 || claimed[0].AttemptCount != 1 {
		t.Fatalf("claim=%+v err=%v", claimed, err)
	}
	if err := repo.RenewAuditSIEMLease(ctx, "owner-a", []string{claimed[0].ID}, 25*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	other, err := repo.ClaimAuditSIEMEvents(ctx, "owner-b", 10, 25*time.Millisecond)
	if err != nil || len(other) != 1 || other[0].ID == claimed[0].ID {
		t.Fatalf("unexpired lease was stolen or wrong row claimed: %+v err=%v", other, err)
	}
	if err := repo.RenewAuditSIEMLease(ctx, "owner-b", []string{other[0].ID}, time.Hour); err != nil {
		t.Fatal(err)
	}
	time.Sleep(35 * time.Millisecond)
	recovered, err := repo.ClaimAuditSIEMEvents(ctx, "owner-c", 10, 25*time.Millisecond)
	if err != nil || len(recovered) != 1 || recovered[0].ID != claimed[0].ID || recovered[0].AttemptCount != 2 {
		t.Fatalf("expired lease recovery=%+v err=%v", recovered, err)
	}
	if err := repo.RenewAuditSIEMLease(ctx, "owner-a", []string{claimed[0].ID}, time.Minute); err == nil {
		t.Fatal("former owner renewed a stolen lease")
	}
	if err := repo.MarkAuditSIEMEventsDelivered(ctx, "owner-c", []string{claimed[0].ID}); err != nil {
		t.Fatal(err)
	}
	pending, dead, err := repo.CountAuditSIEMEvents(ctx)
	if err != nil || pending != 1 || dead != 0 {
		t.Fatalf("pending=%d dead=%d err=%v", pending, dead, err)
	}
}
