package ratelimit

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestResetSpendCountersClearsLocalSpendOnce(t *testing.T) {
	l := NewLimiter(nil, 60, 300)
	const key = "key:example"
	l.localSpent[key] = 500
	events := []storage.BudgetResetEvent{{
		ID: "reset-1", Scope: "key", EntityID: "example", OrgID: "org", ResetAt: time.Now().UTC(),
	}}
	if err := l.ResetSpendCounters(t.Context(), events); err != nil {
		t.Fatal(err)
	}
	if spent := l.localSpent[key]; spent != 0 {
		t.Fatalf("spend after reset = %d, want 0", spent)
	}
	l.localSpent[key] = 12
	if err := l.ResetSpendCounters(t.Context(), events); err != nil {
		t.Fatal(err)
	}
	if spent := l.localSpent[key]; spent != 12 {
		t.Fatalf("spend after repeated reset = %d, want 12", spent)
	}
}

func TestCalendarBudgetEpochSeparatesSpendAndReservations(t *testing.T) {
	now := time.Now().UTC()
	window := domain.BudgetWindowLimit{
		ScopeType: domain.QuotaScopeOrg, ScopeID: "org", WindowType: domain.BudgetWindowDaily,
		WindowResetAt: now.Add(time.Hour), MaxBudgetMicros: 1000,
	}
	first := buildDescriptorKeySet("org", window.ToDescriptor(), now.Unix()/60, now.Format("20060102"))
	window.WindowResetAt = window.WindowResetAt.AddDate(0, 0, 1)
	second := buildDescriptorKeySet("org", window.ToDescriptor(), now.Unix()/60, now.Format("20060102"))
	if first.spend == second.spend || first.resSum == second.resSum {
		t.Fatal("distinct calendar budget epochs share spend or reservation state")
	}
}

type budgetEpochFixture struct {
	epoch int64
}

func (f *budgetEpochFixture) GetBudgetSpendEpochs(_ context.Context, _, _, _, _ string) (storage.BudgetSpendEpochs, error) {
	return storage.BudgetSpendEpochs{Org: f.epoch}, nil
}

func TestDurableResetKeepsSpendInNewEpoch(t *testing.T) {
	redisServer := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(redisServer.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Close() })
	l := NewLimiter(fabric, 60, 300)
	repo := &budgetEpochFixture{}
	l.SetBudgetSpendEpochRepository(repo)

	ctx := t.Context()
	const orgID = "epoch-org"
	l.RecordSpendIncrement(ctx, "", "", orgID, 70)
	repo.epoch = time.Now().UTC().Unix()

	// The durable reset is visible immediately, even before its outbox copy is delivered.
	l.RecordSpendIncrement(ctx, "", "", orgID, 12)
	event := storage.BudgetResetEvent{
		ID: "reset-epoch", Scope: "org", EntityID: orgID, OrgID: orgID, ResetAt: time.Unix(repo.epoch, 0),
	}
	if err := l.ResetSpendCounters(ctx, []storage.BudgetResetEvent{event}); err != nil {
		t.Fatal(err)
	}
	keys, err := l.currentSpendKeys(ctx, "", "", "", orgID)
	if err != nil {
		t.Fatal(err)
	}
	assertRedisInt(t, redisServer, keys[3], "12")
	if redisServer.TTL(keys[3]) <= 0 {
		t.Fatal("expected the epoch's spend key to expire")
	}
}
