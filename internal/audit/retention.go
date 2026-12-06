package audit

import (
	"context"
	"log/slog"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/logger"
)

const (
	// ledgerRetentionBatchLimit bounds rows deleted per source per tick so
	// pruning never produces unbounded WAL or long-running table locks.
	ledgerRetentionBatchLimit = 5000
	ledgerRetentionInterval   = time.Hour
)

// StartLedgerRetentionPruner launches a bounded background pruner for spend and
// audit detail rows. Retention values of 0 disable pruning for that source.
func StartLedgerRetentionPruner(ctx context.Context, store RetentionStore, spendDays, auditDays int) {
	if store == nil || (spendDays <= 0 && auditDays <= 0) {
		return
	}
	go func() {
		PruneLedgerOnce(ctx, store, spendDays, auditDays, time.Now().UTC())
		ticker := time.NewTicker(ledgerRetentionInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				PruneLedgerOnce(ctx, store, spendDays, auditDays, time.Now().UTC())
			}
		}
	}()
}

// PruneLedgerOnce executes one bounded retention pass across spend and audit logs.
func PruneLedgerOnce(ctx context.Context, store RetentionStore, spendDays, auditDays int, now time.Time) {
	if store == nil {
		return
	}
	if spendDays > 0 {
		before := now.AddDate(0, 0, -spendDays)
		if n, err := store.PruneSpendLogsBefore(ctx, before, ledgerRetentionBatchLimit); err != nil {
			logger.WarnContext(ctx, "Spend log retention prune failed",
				slog.String("component", "ledger_retention"),
				slog.String("error", err.Error()),
			)
		} else if n > 0 {
			logger.InfoContext(ctx, "Pruned expired spend logs",
				slog.String("component", "ledger_retention"),
				slog.Int64("rows", n),
				slog.Int("retention_days", spendDays),
			)
		}
	}
	if auditDays > 0 {
		before := now.AddDate(0, 0, -auditDays)
		if n, err := store.PruneAuditLogsBefore(ctx, before, ledgerRetentionBatchLimit); err != nil {
			logger.WarnContext(ctx, "Audit log retention prune failed",
				slog.String("component", "ledger_retention"),
				slog.String("error", err.Error()),
			)
		} else if n > 0 {
			logger.InfoContext(ctx, "Pruned expired audit logs",
				slog.String("component", "ledger_retention"),
				slog.Int64("rows", n),
				slog.Int("retention_days", auditDays),
			)
		}
	}
}
