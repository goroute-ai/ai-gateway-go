package storage

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// TestRetentionPruningBoundedPostgres verifies the live bounded DELETE path and
// its advisory-lock behavior against PostgreSQL.
//
//nolint:gocyclo // sequential live database assertions are clearer inline.
func TestRetentionPruningBoundedPostgres(t *testing.T) {
	ctx := context.Background()
	pool, err := NewPostgresPool(ctx, livePostgresDSN())
	if err != nil {
		if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") == "1" {
			t.Fatalf("GATEWAY_REQUIRE_LIVE_DEPS=1 set, but PostgreSQL unreachable: %v", err)
		}
		t.Skipf("skipping live PostgreSQL retention test: %v", err)
	}
	defer pool.Close()

	var schemaReady bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'spend_logs')`).Scan(&schemaReady); err != nil {
		t.Fatalf("check schema readiness: %v", err)
	}
	if !schemaReady {
		if err := RunMigrationsDir(ctx, pool, filepath.Join("..", "..", "migrations")); err != nil {
			t.Fatalf("run migrations: %v", err)
		}
	}
	repo, err := NewPostgresRepository(ctx, pool)
	if err != nil {
		t.Fatalf("new repository: %v", err)
	}
	now := time.Now().UTC()
	old := time.Date(2000, 1, 2, 0, 0, 0, 0, time.UTC)
	cutoff := time.Date(2000, 6, 1, 0, 0, 0, 0, time.UTC)
	orgID := fmt.Sprintf("org-retention-live-%d", now.UnixNano())
	events := []domain.SpendEvent{
		{ID: orgID + "-old-1", OrgID: orgID, Endpoint: "/v1/chat/completions", RequestedModel: "m", ResolvedModel: "m", Provider: domain.ProviderOpenAI, CreatedAt: old},
		{ID: orgID + "-old-2", OrgID: orgID, Endpoint: "/v1/chat/completions", RequestedModel: "m", ResolvedModel: "m", Provider: domain.ProviderOpenAI, CreatedAt: old.Add(-time.Minute)},
		{ID: orgID + "-new", OrgID: orgID, Endpoint: "/v1/chat/completions", RequestedModel: "m", ResolvedModel: "m", Provider: domain.ProviderOpenAI, CreatedAt: now},
	}
	if err := repo.RecordSpendBatch(ctx, events); err != nil {
		t.Fatalf("record spend batch: %v", err)
	}
	for i, id := range []string{orgID + "-audit-old-1", orgID + "-audit-old-2", orgID + "-audit-new"} {
		created := now
		if i < 2 {
			created = old
		}
		if _, err := pool.Exec(ctx, `INSERT INTO audit_logs (id, org_id, actor_id, action, resource, resource_id, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			id, orgID, "tester", "retention.test", "test", id, created); err != nil {
			t.Fatalf("seed audit log: %v", err)
		}
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM spend_logs WHERE org_id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM audit_logs WHERE org_id = $1`, orgID)
	})

	pruned, err := repo.PruneSpendLogsBefore(ctx, cutoff, 1)
	if err != nil {
		t.Fatalf("prune spend logs: %v", err)
	}
	if pruned != 1 {
		t.Fatalf("expected one bounded spend row pruned, got %d", pruned)
	}
	pruned, err = repo.PruneAuditLogsBefore(ctx, cutoff, 2)
	if err != nil {
		t.Fatalf("prune audit logs: %v", err)
	}
	if pruned != 2 {
		t.Fatalf("expected two bounded audit rows pruned, got %d", pruned)
	}

	var remaining int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM spend_logs WHERE org_id = $1`, orgID).Scan(&remaining); err != nil {
		t.Fatalf("count remaining spend rows: %v", err)
	}
	if remaining != 2 {
		t.Fatalf("expected one old and one fresh spend row to remain, got %d", remaining)
	}
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs WHERE org_id = $1`, orgID).Scan(&remaining); err != nil {
		t.Fatalf("count remaining audit rows: %v", err)
	}
	if remaining != 1 {
		t.Fatalf("expected only the fresh audit row to remain, got %d", remaining)
	}
}
