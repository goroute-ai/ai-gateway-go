package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func scanQuotaRecoveryOperation(row rowScanner) (*QuotaRecoveryOperation, error) {
	var op QuotaRecoveryOperation
	var steps []byte
	if err := row.Scan(&op.OperationID, &op.RequestID, &op.OrgID, &op.Status, &steps, &op.LeaseUntil, &op.LastError, &op.CreatedAt, &op.UpdatedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(steps, &op.Compensations); err != nil {
		return nil, fmt.Errorf("decode quota recovery compensations: %w", err)
	}
	return &op, nil
}

func (p *PostgresRepository) CreateQuotaRecoveryOperation(ctx context.Context, op *QuotaRecoveryOperation) error {
	if p.pool == nil {
		return p.mem.CreateQuotaRecoveryOperation(ctx, op)
	}
	if op == nil || strings.TrimSpace(op.OperationID) == "" || len(op.Compensations) == 0 {
		return fmt.Errorf("quota recovery operation_id and compensations are required")
	}
	steps, err := json.Marshal(op.Compensations)
	if err != nil {
		return err
	}
	_, err = p.pool.Exec(ctx, `
		INSERT INTO quota_recovery_operations (operation_id, request_id, org_id, status, compensations, lease_until, last_error)
		VALUES ($1,$2,$3,'pending',$4,COALESCE($5::timestamptz,NOW()),$6)`,
		op.OperationID, op.RequestID, op.OrgID, steps, op.LeaseUntil, op.LastError)
	if err != nil {
		return fmt.Errorf("create quota recovery operation: %w", err)
	}
	return nil
}

func (p *PostgresRepository) CompleteQuotaRecoveryOperation(ctx context.Context, operationID string) error {
	if p.pool == nil {
		return p.mem.CompleteQuotaRecoveryOperation(ctx, operationID)
	}
	tag, err := p.pool.Exec(ctx, `UPDATE quota_recovery_operations SET status='completed', last_error='', updated_at=NOW() WHERE operation_id=$1`, strings.TrimSpace(operationID))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("quota recovery operation %q: %w", operationID, ErrNotFound)
	}
	return nil
}

func (p *PostgresRepository) ClaimQuotaRecoveryOperations(ctx context.Context, limit int, lease time.Duration) ([]*QuotaRecoveryOperation, error) {
	if p.pool == nil {
		return p.mem.ClaimQuotaRecoveryOperations(ctx, limit, lease)
	}
	if limit <= 0 {
		limit = 100
	}
	if lease <= 0 {
		lease = time.Minute
	}
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `
		SELECT operation_id, request_id, org_id, status, compensations, lease_until, last_error, created_at, updated_at
		FROM quota_recovery_operations
		WHERE status='pending' AND lease_until <= NOW()
		ORDER BY created_at, operation_id LIMIT $1 FOR UPDATE SKIP LOCKED`, limit)
	if err != nil {
		return nil, err
	}
	var out []*QuotaRecoveryOperation
	for rows.Next() {
		op, scanErr := scanQuotaRecoveryOperation(rows)
		if scanErr != nil {
			rows.Close()
			return nil, scanErr
		}
		out = append(out, op)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for _, op := range out {
		op.LeaseUntil = time.Now().UTC().Add(lease)
		if _, err := tx.Exec(ctx, `UPDATE quota_recovery_operations SET lease_until=$2, updated_at=NOW() WHERE operation_id=$1 AND status='pending'`, op.OperationID, op.LeaseUntil); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *PostgresRepository) RetryQuotaRecoveryOperation(ctx context.Context, operationID, lastError string, leaseUntil time.Time) error {
	if p.pool == nil {
		return p.mem.RetryQuotaRecoveryOperation(ctx, operationID, lastError, leaseUntil)
	}
	_, err := p.pool.Exec(ctx, `UPDATE quota_recovery_operations SET status='pending', last_error=$2, lease_until=$3, updated_at=NOW() WHERE operation_id=$1`, strings.TrimSpace(operationID), lastError, leaseUntil.UTC())
	return err
}
