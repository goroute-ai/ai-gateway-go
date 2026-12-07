package audit

import (
	"context"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// SIEMOutboxStore defines the narrow durable outbox persistence surface
// required by SIEMSink.
type SIEMOutboxStore interface {
	EnqueueAuditSIEMOutboxEvent(ctx context.Context, log *domain.AuditLog, maxQueueSize int) error
	GetAuditSIEMOutboxDepths(ctx context.Context) (pending, deadLetter int64, err error)
	PruneDeliveredAuditSIEMOutbox(ctx context.Context, before time.Time, limit int) (int64, error)
	ClaimAuditSIEMOutboxBatch(ctx context.Context, owner string, batchSize int, lease time.Duration) ([]storage.AuditSIEMOutboxEvent, error)
	RenewAuditSIEMOutboxLease(ctx context.Context, owner string, ids []string, lease time.Duration) error
	MarkAuditSIEMOutboxRetry(ctx context.Context, owner string, ids []string, lastErr error, nextAttemptAt time.Time, maxAttempts int) error
	MarkAuditSIEMOutboxDelivered(ctx context.Context, owner string, ids []string) error
}

// RetentionStore defines the narrow ledger pruning persistence surface
// required by StartLedgerRetentionPruner.
type RetentionStore interface {
	PruneSpendLogsBefore(ctx context.Context, before time.Time, limit int) (int64, error)
	PruneAuditLogsBefore(ctx context.Context, before time.Time, limit int) (int64, error)
}
