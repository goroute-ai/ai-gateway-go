package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/jackc/pgx/v5"
)

// batchJobColumns is the canonical column list used by the durable batch lease APIs.
const batchJobColumns = `id, org_id, COALESCE(team_id::text, ''), virtual_key_id, user_id, input_file_id, COALESCE(output_file_id, ''), COALESCE(error_file_id, ''), endpoint, status, completion_window, created_at, completed_at, metadata, request_counts, estimated_tokens, reserved_cost_micros, COALESCE(upstream_provider, ''), COALESCE(upstream_id, ''), COALESCE(lease_owner, ''), lease_until, attempt_count, checkpoint_line, last_error`

type batchRowScanner interface {
	Scan(dest ...any) error
}

func scanBatchRow(row batchRowScanner) (*domain.CanonicalBatch, error) {
	var b domain.CanonicalBatch
	var metaJSON, countsJSON []byte
	if err := row.Scan(
		&b.ID, &b.OrgID, &b.TeamID, &b.VirtualKeyID, &b.UserID, &b.InputFileID, &b.OutputFileID, &b.ErrorFileID,
		&b.Endpoint, &b.Status, &b.CompletionWindow, &b.CreatedAt, &b.CompletedAt,
		&metaJSON, &countsJSON, &b.EstimatedTokens, &b.ReservedCostMicros,
		&b.UpstreamProvider, &b.UpstreamID, &b.LeaseOwner, &b.LeaseUntil,
		&b.AttemptCount, &b.CheckpointLine, &b.LastError,
	); err != nil {
		return nil, err
	}
	if len(metaJSON) > 0 {
		if err := json.Unmarshal(metaJSON, &b.Metadata); err != nil {
			return nil, fmt.Errorf("decode batch metadata: %w", err)
		}
	}
	if len(countsJSON) > 0 {
		if err := json.Unmarshal(countsJSON, &b.RequestCounts); err != nil {
			return nil, fmt.Errorf("decode batch request counts: %w", err)
		}
	}
	return &b, nil
}

func batchStatusTerminal(status string) bool {
	switch status {
	case "completed", "failed", "expired", "cancelled":
		return true
	default:
		return false
	}
}

func leaseIntervalMillis(ttl time.Duration) int64 {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	ms := ttl.Milliseconds()
	if ms <= 0 {
		ms = 1
	}
	return ms
}

// ClaimNextBatchJob atomically leases the oldest claimable batch for workerID.
// Organizations that already have maxPerOrgInFlight active leases are skipped.
func (p *PostgresRepository) ClaimNextBatchJob(ctx context.Context, workerID string, leaseTTL time.Duration, maxPerOrgInFlight int) (*domain.CanonicalBatch, error) {
	if p == nil || p.pool == nil {
		return nil, errors.New("storage: postgres pool is nil")
	}
	workerID = sanitizeLeaseOwner(workerID)
	const q = `
WITH claimable AS (
    SELECT b.id
    FROM batches b
    WHERE (b.status = 'validating'
           OR (b.status = 'in_progress' AND (b.lease_until IS NULL OR b.lease_until <= NOW())))
      AND ($3 <= 0 OR (
            SELECT COUNT(*)
            FROM batches o
            WHERE o.org_id = b.org_id
              AND o.id <> b.id
              AND o.status IN ('in_progress', 'cancelling')
              AND o.lease_owner IS NOT NULL
              AND o.lease_owner <> ''
              AND o.lease_until IS NOT NULL
              AND o.lease_until > NOW()
          ) < $3)
    ORDER BY b.created_at ASC
    FOR UPDATE SKIP LOCKED
    LIMIT 1
)
UPDATE batches b
SET status = 'in_progress',
    lease_owner = $1,
    lease_until = NOW() + ($2 * INTERVAL '1 millisecond'),
    attempt_count = b.attempt_count + 1,
    checkpoint_line = CASE WHEN b.status = 'validating' THEN 0 ELSE b.checkpoint_line END,
    last_error = CASE WHEN b.status = 'validating' THEN '' ELSE b.last_error END
FROM claimable c
WHERE b.id = c.id
RETURNING b.id, b.org_id, COALESCE(b.team_id::text, ''), b.virtual_key_id, b.user_id, b.input_file_id, COALESCE(b.output_file_id, ''), COALESCE(b.error_file_id, ''), b.endpoint, b.status, b.completion_window, b.created_at, b.completed_at, b.metadata, b.request_counts, b.estimated_tokens, b.reserved_cost_micros, COALESCE(b.upstream_provider, ''), COALESCE(b.upstream_id, ''), COALESCE(b.lease_owner, ''), b.lease_until, b.attempt_count, b.checkpoint_line, b.last_error`
	row := p.pool.QueryRow(ctx, q, workerID, leaseIntervalMillis(leaseTTL), maxPerOrgInFlight)
	b, err := scanBatchRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("claim next batch job: %w", err)
	}
	return b, nil
}

// RenewBatchJobLease extends the lease for workerID and records progress.
// It returns false when the lease was stolen, expired, cancelled, or finalized.
func (p *PostgresRepository) RenewBatchJobLease(ctx context.Context, batchID, workerID string, leaseTTL time.Duration, checkpointLine int64) (bool, error) {
	workerID = sanitizeLeaseOwner(workerID)
	const q = `
UPDATE batches
SET lease_until = NOW() + ($3 * INTERVAL '1 millisecond'),
    checkpoint_line = GREATEST(checkpoint_line, $4)
WHERE id = $1
  AND lease_owner = $2
  AND status = 'in_progress'
  AND lease_until IS NOT NULL
  AND lease_until > NOW()`
	tag, err := p.pool.Exec(ctx, q, batchID, workerID, leaseIntervalMillis(leaseTTL), checkpointLine)
	if err != nil {
		return false, fmt.Errorf("renew batch job lease: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// CancelBatchIfNonTerminal transitions a non-terminal batch to cancelled.
// It returns ErrBatchAlreadyTerminal when the batch already reached a terminal state.
func (p *PostgresRepository) CancelBatchIfNonTerminal(ctx context.Context, orgID, batchID string) (*domain.CanonicalBatch, error) {
	if _, err := p.GetBatch(ctx, orgID, batchID); err != nil {
		return nil, err
	}
	const q = `
UPDATE batches
SET status = 'cancelled',
    completed_at = COALESCE(completed_at, NOW()),
    lease_until = NOW(),
    lease_owner = NULL
WHERE id = $1
  AND org_id::text = $2
  AND status NOT IN ('completed', 'failed', 'expired', 'cancelled')
RETURNING ` + batchJobColumns
	b, err := scanBatchRow(p.pool.QueryRow(ctx, q, batchID, orgID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrBatchAlreadyTerminal
		}
		return nil, fmt.Errorf("cancel batch: %w", err)
	}
	return b, nil
}

// FinalizeBatchJob transitions a leased batch to a terminal status only while
// workerID still owns a non-terminal lease.
func (p *PostgresRepository) FinalizeBatchJob(ctx context.Context, batchID, workerID, status, outputFileID, errorFileID string, counts domain.BatchCounts, lastError string, completedAt *time.Time) error {
	workerID = sanitizeLeaseOwner(workerID)
	countsJSON, _ := json.Marshal(counts)
	const q = `
UPDATE batches
SET status = $3,
    output_file_id = COALESCE(NULLIF($4, ''), output_file_id),
    error_file_id = COALESCE(NULLIF($5, ''), error_file_id),
    request_counts = $6,
    last_error = $7,
    completed_at = $8,
    lease_until = NULL,
    lease_owner = NULL
WHERE id = $1
  AND lease_owner = $2
  AND status NOT IN ('completed', 'failed', 'expired', 'cancelled')`
	tag, err := p.pool.Exec(ctx, q, batchID, workerID, status, outputFileID, errorFileID, countsJSON, lastError, completedAt)
	if err != nil {
		return fmt.Errorf("finalize batch job: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrBatchAlreadyTerminal
	}
	return nil
}
