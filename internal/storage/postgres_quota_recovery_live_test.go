package storage

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAuditM18PostgresQuotaRecoveryJournal(t *testing.T) {
	ctx := context.Background()
	pool, err := NewPostgresPool(ctx, livePostgresDSN())
	if err != nil {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatalf("PostgreSQL is required: %v", err)
		}
		t.Skipf("skipping live PostgreSQL quota recovery test: %v", err)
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
	op := &QuotaRecoveryOperation{
		OperationID: "quota-recovery-live-m18", RequestID: "req-live-m18", OrgID: "org-live-m18",
		Compensations: []QuotaCompensation{{Script: "return 1", Keys: []string{"key"}, Args: []any{1}}},
		LeaseUntil: time.Now().Add(-time.Second),
	}
	if err := repo.CreateQuotaRecoveryOperation(ctx, op); err != nil {
		t.Fatal(err)
	}
	claimed, err := repo.ClaimQuotaRecoveryOperations(ctx, 10, time.Hour)
	if err != nil || len(claimed) != 1 || claimed[0].OperationID != op.OperationID {
		t.Fatalf("unexpected claim: %+v, %v", claimed, err)
	}
	claimed, err = repo.ClaimQuotaRecoveryOperations(ctx, 10, time.Hour)
	if err != nil || len(claimed) != 0 {
		t.Fatalf("leased operation was reclaimed: %+v, %v", claimed, err)
	}
	if err := repo.RetryQuotaRecoveryOperation(ctx, op.OperationID, "injected retry", time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	claimed, err = repo.ClaimQuotaRecoveryOperations(ctx, 10, time.Hour)
	if err != nil || len(claimed) != 1 || claimed[0].LastError != "injected retry" {
		t.Fatalf("retry was not durable: %+v, %v", claimed, err)
	}
	if err := repo.CompleteQuotaRecoveryOperation(ctx, op.OperationID); err != nil {
		t.Fatal(err)
	}
	claimed, err = repo.ClaimQuotaRecoveryOperations(ctx, 10, time.Hour)
	if err != nil || len(claimed) != 0 {
		t.Fatalf("completed operation remains pending: %+v, %v", claimed, err)
	}
}
