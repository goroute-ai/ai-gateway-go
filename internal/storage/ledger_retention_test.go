package storage

import (
	"context"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

//nolint:gocyclo // sequential lifecycle assertions are clearer inline.
func TestRetentionPrunesBoundedSpendAndAuditLogs(t *testing.T) {
	repo := NewMemoryRepository()
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -120)
	events := []domain.SpendEvent{
		{ID: "spend-old-1", OrgID: "org-retention", CreatedAt: old},
		{ID: "spend-old-2", OrgID: "org-retention", CreatedAt: old.Add(-time.Minute)},
		{ID: "spend-new", OrgID: "org-retention", CreatedAt: now},
	}
	if err := repo.RecordSpendBatch(context.Background(), events); err != nil {
		t.Fatalf("record spend batch: %v", err)
	}
	for _, id := range []string{"audit-old-1", "audit-old-2", "audit-new"} {
		created := now
		if id != "audit-new" {
			created = old
		}
		if err := repo.RecordAuditLog(context.Background(), &domain.AuditLog{ID: id, ActorID: "tester", Action: "test", Resource: "test", ResourceID: id, CreatedAt: created}); err != nil {
			t.Fatalf("record audit log: %v", err)
		}
	}

	spendPruned, err := repo.PruneSpendLogsBefore(context.Background(), now.AddDate(0, 0, -90), 1)
	if err != nil {
		t.Fatalf("prune spend logs: %v", err)
	}
	if spendPruned != 1 {
		t.Fatalf("expected exactly one bounded spend prune, got %d", spendPruned)
	}
	auditPruned, err := repo.PruneAuditLogsBefore(context.Background(), now.AddDate(0, 0, -30), 1)
	if err != nil {
		t.Fatalf("prune audit logs: %v", err)
	}
	if auditPruned != 1 {
		t.Fatalf("expected exactly one bounded audit prune, got %d", auditPruned)
	}

	spendPruned, err = repo.PruneSpendLogsBefore(context.Background(), now.AddDate(0, 0, -90), 5000)
	if err != nil {
		t.Fatalf("prune remaining spend logs: %v", err)
	}
	if spendPruned != 1 {
		t.Fatalf("expected one remaining spend log pruned, got %d", spendPruned)
	}
	auditPruned, err = repo.PruneAuditLogsBefore(context.Background(), now.AddDate(0, 0, -30), 5000)
	if err != nil {
		t.Fatalf("prune remaining audit logs: %v", err)
	}
	if auditPruned != 1 {
		t.Fatalf("expected one remaining audit log pruned, got %d", auditPruned)
	}

	logs, err := repo.ListSpendLogs(context.Background(), "org-retention", 10)
	if err != nil {
		t.Fatalf("list spend logs: %v", err)
	}
	if len(logs) != 1 || logs[0].ID != "spend-new" {
		t.Fatalf("expected only the fresh spend log to remain, got %+v", logs)
	}
	auditLogs, err := repo.ListAuditLogs(context.Background(), "", 10)
	if err != nil {
		t.Fatalf("list audit logs: %v", err)
	}
	if len(auditLogs) != 1 || auditLogs[0].ID != "audit-new" {
		t.Fatalf("expected only the fresh audit log to remain, got %+v", auditLogs)
	}
}

func TestSpendSummaryWindowDefaultsAndBounds(t *testing.T) {
	repo := NewMemoryRepository()
	now := time.Now().UTC()
	events := []domain.SpendEvent{
		{ID: "fresh", OrgID: "org-window", CreatedAt: now.Add(-time.Hour), CostMicros: 100},
		{ID: "old", OrgID: "org-window", CreatedAt: now.AddDate(0, 0, -60), CostMicros: 200},
		{ID: "ancient", OrgID: "org-window", CreatedAt: now.AddDate(0, 0, -200), CostMicros: 400},
	}
	if err := repo.RecordSpendBatch(context.Background(), events); err != nil {
		t.Fatalf("record spend batch: %v", err)
	}

	defaultSummary, err := repo.GetSpendSummary(context.Background(), "org-window")
	if err != nil {
		t.Fatalf("default summary: %v", err)
	}
	if defaultSummary.TotalCostMicros != 100 {
		t.Fatalf("default 30d window should include only fresh spend, got %d", defaultSummary.TotalCostMicros)
	}

	explicit, err := repo.GetSpendSummary(context.Background(), "org-window", SpendSummaryWindow{
		Start: now.AddDate(0, 0, -90),
		End:   now,
	})
	if err != nil {
		t.Fatalf("explicit summary: %v", err)
	}
	if explicit.TotalCostMicros != 300 {
		t.Fatalf("90d window should include fresh and old spend, got %d", explicit.TotalCostMicros)
	}

	longSummary, err := repo.GetSpendSummary(context.Background(), "org-window", SpendSummaryWindow{
		Start: now.AddDate(0, 0, -500),
		End:   now,
	})
	if err != nil {
		t.Fatalf("clamped summary: %v", err)
	}
	if longSummary.TotalCostMicros != 300 {
		t.Fatalf("historical window clamped to 90d must exclude the 200d-old event, got %d", longSummary.TotalCostMicros)
	}

	if _, err := repo.GetSpendSummary(context.Background(), "org-window", SpendSummaryWindow{
		Start: now,
		End:   now.Add(-time.Hour),
	}); err == nil {
		t.Fatal("expected inverted spend summary window to be rejected")
	}
}
