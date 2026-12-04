package server

import (
	"context"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestStreamSettlementAdjustsRecoveredReservationExactlyOnce(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name       string
		recovered  int64
		actual     int64
		wantDelta  int64
		wantAction domain.StreamSettlementAction
	}{
		{name: "actual_above_reservation", recovered: 500, actual: 700, wantDelta: 200, wantAction: domain.StreamSettlementAdjustment},
		{name: "actual_below_reservation", recovered: 500, actual: 300, wantDelta: -200, wantAction: domain.StreamSettlementAdjustment},
		{name: "actual_equals_reservation", recovered: 500, actual: 500, wantDelta: 0, wantAction: domain.StreamSettlementAdjustment},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := storage.NewMemoryRepository()
			start := &domain.StreamAccountingSession{
				RequestID:         "req-adjust",
				OrgID:             "org-adjust",
				Endpoint:          "/v1/chat/completions",
				RequestedModel:    "model-adjust",
				ReservationTokens: 100,
				SettlementID:      "settle-adjust",
			}
			if err := repo.StartStreamAccounting(ctx, start); err != nil {
				t.Fatalf("start: %v", err)
			}

			recovery := *start
			recovery.Status = domain.StreamAccountingAbandoned
			recovery.CostMicros = tc.recovered
			recovery.Usage = domain.TokenUsage{PromptTokens: 100, TotalTokens: 100}
			result, err := repo.SettleStreamAccounting(ctx, &recovery)
			if err != nil || result.Action != domain.StreamSettlementFullCharge {
				t.Fatalf("recovery settle = %+v err=%v", result, err)
			}

			final := *start
			final.Status = domain.StreamAccountingSettled
			final.CostMicros = tc.actual
			final.Usage = domain.TokenUsage{PromptTokens: 80, CompletionTokens: 20, TotalTokens: 100}
			result, err = repo.SettleStreamAccounting(ctx, &final)
			if err != nil || result.Action != tc.wantAction || result.DeltaMicros != tc.wantDelta {
				t.Fatalf("adjustment settle = %+v err=%v, want delta %d", result, err, tc.wantDelta)
			}
			if result.SettlementID != "settle-adjust:adj" {
				t.Fatalf("adjustment settlement id = %q", result.SettlementID)
			}

			second, err := repo.SettleStreamAccounting(ctx, &final)
			if err != nil || second.Action != domain.StreamSettlementAlreadySettled || second.DeltaMicros != 0 {
				t.Fatalf("second settle = %+v err=%v, want already-settled no-op", second, err)
			}

			stored, err := repo.GetStreamAccounting(ctx, start.RequestID)
			if err != nil || stored.Status != domain.StreamAccountingSettledAdjusted || stored.CostMicros != tc.actual || stored.RecoveredEstimatedMicros != tc.recovered {
				t.Fatalf("stored session = %+v err=%v", stored, err)
			}
		})
	}
}

func TestStreamAccountingHeartbeatUsesBoundedCadence(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	session := &domain.StreamAccountingSession{
		RequestID:         "req-heartbeat",
		OrgID:             "org-heartbeat",
		Endpoint:          "/v1/chat/completions",
		RequestedModel:    "model-heartbeat",
		ReservationTokens: 10,
		SettlementID:      "settle-heartbeat",
	}
	if err := repo.StartStreamAccounting(ctx, session); err != nil {
		t.Fatalf("start: %v", err)
	}

	base := time.Now().UTC().Add(-time.Hour)
	if err := repo.TouchStreamAccountingSession(ctx, session.RequestID, base); err != nil {
		t.Fatal(err)
	}
	tracker := &streamAccountingTracker{
		repo:           repo,
		session:        session,
		lastTouch:      base,
		heartbeatEvery: 30 * time.Second,
		now:            func() time.Time { return base.Add(31 * time.Second) },
	}

	tracker.heartbeat()
	stored, err := repo.GetStreamAccounting(ctx, session.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if !stored.UpdatedAt.After(base) {
		t.Fatalf("expected first heartbeat to persist, updated_at=%v", stored.UpdatedAt)
	}
	first := stored.UpdatedAt

	tracker.now = func() time.Time { return base.Add(41 * time.Second) }
	tracker.heartbeat()
	stored, _ = repo.GetStreamAccounting(ctx, session.RequestID)
	if !stored.UpdatedAt.Equal(first) {
		t.Fatalf("heartbeat was not throttled: got %v want %v", stored.UpdatedAt, first)
	}

	tracker.now = func() time.Time { return base.Add(62 * time.Second) }
	tracker.heartbeat()
	stored, _ = repo.GetStreamAccounting(ctx, session.RequestID)
	if !stored.UpdatedAt.Equal(base.Add(62 * time.Second)) {
		t.Fatalf("expected second heartbeat at +31s, got %v", stored.UpdatedAt)
	}
}

func TestStreamRecoveryEventIDIsBounded(t *testing.T) {
	ids := []string{
		streamRecoveryEventID(&domain.StreamAccountingSession{RequestID: "req", SettlementID: "00000000-0000-0000-0000-000000000000"}),
		streamRecoveryEventID(&domain.StreamAccountingSession{RequestID: "req"}),
	}
	for _, id := range ids {
		if len(id) > domain.MaxSpendEventIdentifierLen || len(id) < 10 {
			t.Fatalf("recovery event id %q has length %d", id, len(id))
		}
	}
}

func TestBoundedRequestIDHashesOversizedValues(t *testing.T) {
	oversized := ""
	for i := 0; i < 200; i++ {
		oversized += "a"
	}
	got := boundedRequestID(oversized)
	if len(got) > domain.MaxSpendEventIdentifierLen || got == oversized {
		t.Fatalf("bounded request id length=%d value=%q", len(got), got)
	}
	if boundedRequestID("req-ok") != "req-ok" {
		t.Fatal("valid request ids must pass through unchanged")
	}
}
