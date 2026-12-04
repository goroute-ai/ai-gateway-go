package ratelimit

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestQuotaRecoveryLeaseGrace(t *testing.T) {
	repo := storage.NewMemoryRepository()
	limiter := NewLimiter(nil, 60, 300)
	limiter.SetQuotaRecoveryRepository(repo)
	ctx := context.Background()

	steps := []storage.QuotaCompensation{{Script: "return 1", Keys: []string{"k"}, Args: []any{}}}
	opID, err := limiter.beginQuotaRecovery(ctx, "op-lease", "req-lease", "org-lease", steps)
	if err != nil {
		t.Fatalf("begin quota recovery: %v", err)
	}

	claimed, err := repo.ClaimQuotaRecoveryOperations(ctx, 10, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(claimed) != 0 {
		t.Fatalf("fresh recovery operation was claimable immediately: %d", len(claimed))
	}

	if err := repo.RetryQuotaRecoveryOperation(ctx, opID, "", time.Now().UTC().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	claimed, err = repo.ClaimQuotaRecoveryOperations(ctx, 10, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(claimed) != 1 || claimed[0].OperationID != opID {
		t.Fatalf("stale recovery operation was not claimable: %+v", claimed)
	}
}

func TestQuotaRecoveryCompleteIsIdempotentAndPrunable(t *testing.T) {
	repo := storage.NewMemoryRepository()
	ctx := context.Background()
	op := &storage.QuotaRecoveryOperation{
		OperationID:   "op-prune",
		RequestID:     "req-prune",
		OrgID:         "org-prune",
		Compensations: []storage.QuotaCompensation{{Script: "return 1", Keys: []string{"k"}}},
		LeaseUntil:    time.Now().UTC().Add(-time.Minute),
	}
	if err := repo.CreateQuotaRecoveryOperation(ctx, op); err != nil {
		t.Fatal(err)
	}
	if err := repo.CompleteQuotaRecoveryOperation(ctx, op.OperationID); err != nil {
		t.Fatal(err)
	}
	if err := repo.CompleteQuotaRecoveryOperation(ctx, op.OperationID); err != nil {
		t.Fatalf("second completion should be idempotent: %v", err)
	}
	removed, err := repo.PruneQuotaRecoveryOperations(ctx, time.Now().UTC().Add(time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("expected one pruned operation, got %d", removed)
	}
}

func TestGlobalRollbackRequiresAppliedReceipt(t *testing.T) {
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	limiter := NewLimiter(fabric, 60, 300)
	ctx := context.Background()

	keys := globalAcquireKeys(123)
	if err := mr.Set(keys[0], "5"); err != nil {
		t.Fatal(err)
	}
	if err := mr.Set(keys[1], "100"); err != nil {
		t.Fatal(err)
	}
	applied := globalQuotaRecoveryReceiptKey("op-never", "applied")
	compensated := globalQuotaRecoveryReceiptKey("op-never", "compensated")
	run := func() int64 {
		res, err := limiter.rollbackGlobalScr.Run(ctx, fabric.Client(), append(keys, applied, compensated),
			1000, 1000, 10, 50, "slot-never", "op-never").Result()
		if err != nil {
			t.Fatalf("rollback global: %v", err)
		}
		value, ok := res.(int64)
		if !ok {
			t.Fatalf("unexpected rollback result %T", res)
		}
		return value
	}

	if got := run(); got != 3 {
		t.Fatalf("rollback without applied receipt returned %d, want 3 (skip)", got)
	}
	if got, _ := mr.Get(keys[0]); got != "5" {
		t.Fatalf("global rpm was decremented without an applied receipt: %s", got)
	}
	if got, _ := mr.Get(keys[1]); got != "100" {
		t.Fatalf("global tpm was decremented without an applied receipt: %s", got)
	}

	if err := mr.Set(applied, "op-never"); err != nil {
		t.Fatal(err)
	}
	if got := run(); got != 1 {
		t.Fatalf("rollback with applied receipt returned %d, want 1", got)
	}
	if got, _ := mr.Get(keys[0]); got != "4" {
		t.Fatalf("global rpm after rollback = %s, want 4", got)
	}
	if got, _ := mr.Get(keys[1]); got != "50" {
		t.Fatalf("global tpm after rollback = %s, want 50", got)
	}
}

type countingQuotaRecoveryRepo struct {
	storage.QuotaRecoveryRepository
	mu      sync.Mutex
	created int
}

func (c *countingQuotaRecoveryRepo) CreateQuotaRecoveryOperation(_ context.Context, _ *storage.QuotaRecoveryOperation) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.created++
	return nil
}

func (c *countingQuotaRecoveryRepo) CompleteQuotaRecoveryOperation(context.Context, string) error {
	return nil
}

func (c *countingQuotaRecoveryRepo) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.created
}

func TestQuotaRecoveryDefaultSkipsSingleStageDescriptors(t *testing.T) {
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	limiter := NewLimiter(fabric, 60, 300)
	repo := &countingQuotaRecoveryRepo{}
	limiter.SetQuotaRecoveryRepository(repo)
	ctx := context.Background()
	descs := []domain.RateLimitDescriptor{{
		ScopeType: domain.QuotaScopeKey,
		ScopeID:   "vk-mode",
		RPMLimit:  10,
		TPMLimit:  1000,
	}}

	release, err := limiter.AcquireDescriptors(ctx, "org-mode", "req-mode-1", 10, 5, 0, descs)
	if err != nil {
		t.Fatalf("acquire descriptors: %v", err)
	}
	release(10, 5, 0)
	if got := repo.calls(); got != 0 {
		t.Fatalf("default multi-stage mode journaled a single-script descriptor admission: %d", got)
	}

	limiter.SetQuotaRecoveryMode(QuotaRecoveryModeAll)
	release, err = limiter.AcquireDescriptors(ctx, "org-mode", "req-mode-2", 10, 5, 0, descs)
	if err != nil {
		t.Fatalf("acquire descriptors in all mode: %v", err)
	}
	release(10, 5, 0)
	if got := repo.calls(); got != 1 {
		t.Fatalf("all mode created %d recovery plans, want 1", got)
	}
}
