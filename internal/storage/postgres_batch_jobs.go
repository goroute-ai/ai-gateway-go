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

const batchSelectColumns = `id, org_id, COALESCE(team_id::text, ''), input_file_id, COALESCE(output_file_id, ''), COALESCE(error_file_id, ''), endpoint, status, completion_window, created_at, completed_at, metadata, request_counts, estimated_tokens, reserved_cost_micros, COALESCE(upstream_provider, ''), COALESCE(upstream_id, ''), request_identity_json, routing_headers_json, COALESCE(job_owner, ''), job_lease_expires_at, job_attempt_count, job_next_attempt_at, job_cancel_requested`

type batchRowScanner interface {
	Scan(dest ...any) error
}

func scanBatchRow(row batchRowScanner) (*domain.CanonicalBatch, error) {
	var batch domain.CanonicalBatch
	var metaJSON, countsJSON, identityJSON, headersJSON []byte
	if err := row.Scan(
		&batch.ID, &batch.OrgID, &batch.TeamID, &batch.InputFileID, &batch.OutputFileID, &batch.ErrorFileID,
		&batch.Endpoint, &batch.Status, &batch.CompletionWindow, &batch.CreatedAt, &batch.CompletedAt,
		&metaJSON, &countsJSON, &batch.EstimatedTokens, &batch.ReservedCostMicros, &batch.UpstreamProvider, &batch.UpstreamID,
		&identityJSON, &headersJSON, &batch.JobOwner, &batch.JobLeaseExpiresAt, &batch.JobAttemptCount, &batch.JobNextAttemptAt, &batch.JobCancelRequested,
	); err != nil {
		return nil, err
	}
	if len(metaJSON) > 0 {
		if err := json.Unmarshal(metaJSON, &batch.Metadata); err != nil {
			return nil, fmt.Errorf("decode batch metadata: %w", err)
		}
	}
	if len(countsJSON) > 0 {
		if err := json.Unmarshal(countsJSON, &batch.RequestCounts); err != nil {
			return nil, fmt.Errorf("decode batch request counts: %w", err)
		}
	}
	if len(identityJSON) > 0 && string(identityJSON) != "null" {
		if err := json.Unmarshal(identityJSON, &batch.RequestIdentity); err != nil {
			return nil, fmt.Errorf("decode batch identity: %w", err)
		}
	}
	if len(headersJSON) > 0 && string(headersJSON) != "null" {
		if err := json.Unmarshal(headersJSON, &batch.RoutingHeaders); err != nil {
			return nil, fmt.Errorf("decode batch routing headers: %w", err)
		}
	}
	return &batch, nil
}

func (p *PostgresRepository) ClaimBatchJobs(ctx context.Context, owner string, limit int, lease time.Duration) ([]*domain.CanonicalBatch, error) {
	if owner == "" {
		return nil, fmt.Errorf("batch job owner is required")
	}
	if limit <= 0 {
		limit = 1
	}
	if lease <= 0 {
		lease = 30 * time.Second
	}
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	query := fmt.Sprintf(`
		WITH candidates AS (
			SELECT id FROM batches
			WHERE status IN ('validating','in_progress') AND job_next_attempt_at <= NOW()
			ORDER BY created_at,id LIMIT $1 FOR UPDATE SKIP LOCKED
		)
		UPDATE batches b SET status='in_progress', job_owner=$2, job_attempt_count=b.job_attempt_count+1,
			job_lease_expires_at=NOW()+($3 * INTERVAL '1 second'),
			job_next_attempt_at=NOW()+($3 * INTERVAL '1 second'), job_updated_at=NOW()
		UPDATE batches b SET status='in_progress', job_owner=$2, job_attempt_count=b.job_attempt_count+1,
			job_lease_expires_at=NOW()+($3 * INTERVAL '1 second'),
			job_next_attempt_at=NOW()+($3 * INTERVAL '1 second'), job_updated_at=NOW()
		WHERE b.id IN (SELECT id FROM candidates) RETURNING %s`, batchSelectColumns)
	rows, err := tx.Query(ctx, query, limit, owner, lease.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.CanonicalBatch
	for rows.Next() {
		batch, err := scanBatchRow(rows)
		if err != nil {
			return nil, fmt.Errorf("scan claimed batch: %w", err)
		}
		out = append(out, batch)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *PostgresRepository) RenewBatchJob(ctx context.Context, owner, batchID string, lease time.Duration) error {
	if lease <= 0 {
		lease = 30 * time.Second
	}
	tag, err := p.pool.Exec(ctx, `UPDATE batches SET job_lease_expires_at=NOW()+($3 * INTERVAL '1 second'), job_next_attempt_at=NOW()+($3 * INTERVAL '1 second'), job_updated_at=NOW() WHERE id=$1 AND job_owner=$2 AND status IN ('validating','in_progress')`, batchID, owner, lease.Seconds())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrBatchJobNotOwned
	}
	return nil
}

func (p *PostgresRepository) RetryBatchJob(ctx context.Context, owner, batchID string, retryAt time.Time, maxAttempts int) error {
	tag, err := p.pool.Exec(ctx, `UPDATE batches SET status=CASE WHEN $4 > 0 AND job_attempt_count >= $4 THEN 'failed' ELSE 'validating' END, completed_at=CASE WHEN $4 > 0 AND job_attempt_count >= $4 THEN NOW() ELSE NULL END, job_owner=NULL, job_lease_expires_at=NULL, job_next_attempt_at=$3, job_updated_at=NOW() WHERE id=$1 AND job_owner=$2 AND status IN ('validating','in_progress')`, batchID, owner, retryAt.UTC(), maxAttempts)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrBatchJobNotOwned
	}
	return nil
}

func (p *PostgresRepository) CancelBatch(ctx context.Context, orgID, batchID string) (*domain.CanonicalBatch, error) {
	query := fmt.Sprintf(`UPDATE batches SET status='cancelled', completed_at=NOW(), job_cancel_requested=TRUE, job_owner=NULL, job_lease_expires_at=NULL, job_updated_at=NOW()
		WHERE id=$1 AND ($2='' OR org_id::text=$2) AND status NOT IN ('completed','failed','cancelled','expired') RETURNING %s`, batchSelectColumns)
	batch, err := scanBatchRow(p.pool.QueryRow(ctx, query, batchID, orgID))
	if err == nil {
		return batch, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	existing, getErr := p.GetBatch(ctx, orgID, batchID)
	if getErr != nil {
		return nil, getErr
	}
	if isTerminalBatchStatus(existing.Status) {
		return nil, ErrBatchTerminal
	}
	return nil, fmt.Errorf("cancel batch %s: %w", batchID, err)
}
