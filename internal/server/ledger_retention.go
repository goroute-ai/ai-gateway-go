package server

import (
	"context"
	"log/slog"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

const (
	// ledgerRetentionBatchLimit bounds rows deleted per source per tick so
	// pruning never produces unbounded WAL or long-running table locks.
	ledgerRetentionBatchLimit = 5000
	ledgerRetentionInterval   = time.Hour
)

// startLedgerRetentionPruner starts a bounded background pruner for spend and
// audit detail rows. Retention values of 0 disable pruning for that source.
func (s *GatewayServer) startLedgerRetentionPruner(ctx context.Context) {
	if s == nil || s.repo == nil || s.cfg == nil {
		return
	}
	spendDays := s.cfg.FinOps.SpendLogRetentionDays
	auditDays := s.cfg.Audit.RetentionDays
	if spendDays <= 0 && auditDays <= 0 {
		return
	}
	repo, ok := s.repo.(storage.LedgerRetentionRepository)
	if !ok {
		return
	}
	go func() {
		prune := func() {
			now := time.Now().UTC()
			if spendDays > 0 {
				before := now.AddDate(0, 0, -spendDays)
				if n, err := repo.PruneSpendLogsBefore(ctx, before, ledgerRetentionBatchLimit); err != nil {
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
				if n, err := repo.PruneAuditLogsBefore(ctx, before, ledgerRetentionBatchLimit); err != nil {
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
		prune()
		ticker := time.NewTicker(ledgerRetentionInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				prune()
			}
		}
	}()
}
