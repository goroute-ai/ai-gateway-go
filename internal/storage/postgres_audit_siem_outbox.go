package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/redaction"
	"github.com/jackc/pgx/v5"
)

func (p *PostgresRepository) EnqueueAuditSIEMEvent(ctx context.Context, log *domain.AuditLog, limit int) error {
	if log == nil {
		return fmt.Errorf("enqueue audit SIEM event: nil log")
	}
	log.ID = strings.TrimSpace(log.ID)
	if log.ID == "" {
		log.ID = uuid.NewString()
	}
	if log.CreatedAt.IsZero() {
		log.CreatedAt = time.Now().UTC()
	}
	log.Details = redaction.Map(log.Details)
	log.BeforeValue = redaction.Map(log.BeforeValue)
	log.AfterValue = redaction.Map(log.AfterValue)
	payload, err := json.Marshal(log)
	if err != nil {
		return fmt.Errorf("marshal audit SIEM event: %w", err)
	}
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(538476534043421598)`); err != nil {
		return fmt.Errorf("lock audit SIEM capacity: %w", err)
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit_siem_outbox WHERE id=$1)`, log.ID).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	if limit > 0 {
		var pending int64
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM audit_siem_outbox WHERE status IN ('pending','processing')`).Scan(&pending); err != nil {
			return err
		}
		if pending >= int64(limit) {
			return ErrAuditSIEMOutboxCapacity
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_siem_outbox (id,payload_json,next_attempt_at,created_at) VALUES ($1,$2,NOW(),$3) ON CONFLICT (id) DO NOTHING`, log.ID, payload, log.CreatedAt); err != nil {
		return fmt.Errorf("insert audit SIEM outbox: %w", err)
	}
	return tx.Commit(ctx)
}

func (p *PostgresRepository) ClaimAuditSIEMEvents(ctx context.Context, owner string, limit int, lease time.Duration) ([]AuditSIEMOutboxEvent, error) {
	if strings.TrimSpace(owner) == "" {
		return nil, fmt.Errorf("claim audit SIEM events: empty owner")
	}
	if limit <= 0 {
		limit = 50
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
		WITH candidates AS (
			SELECT id FROM audit_siem_outbox
			WHERE (status='pending' AND next_attempt_at <= NOW())
			   OR (status='processing' AND next_attempt_at <= NOW())
			ORDER BY created_at,id LIMIT $1 FOR UPDATE SKIP LOCKED
		)
		UPDATE audit_siem_outbox o SET status='processing', attempt_count=o.attempt_count+1,
			lock_owner=$2, locked_at=NOW(), next_attempt_at=NOW()+($3 * INTERVAL '1 second'), updated_at=NOW()
		FROM candidates c WHERE o.id=c.id
		RETURNING o.id,o.payload_json,o.status,o.attempt_count,o.next_attempt_at,o.lock_owner,o.locked_at,COALESCE(o.last_error,''),o.created_at`, limit, owner, lease.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AuditSIEMOutboxEvent, 0)
	for rows.Next() {
		var event AuditSIEMOutboxEvent
		var payload []byte
		if err := rows.Scan(&event.ID, &payload, &event.Status, &event.AttemptCount, &event.NextAttemptAt, &event.LockOwner, &event.LockedAt, &event.LastError, &event.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan audit SIEM outbox: %w", err)
		}
		if err := json.Unmarshal(payload, &event.Log); err != nil {
			return nil, fmt.Errorf("decode audit SIEM outbox %s: %w", event.ID, err)
		}
		out = append(out, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit SIEM outbox: %w", err)
	}
	rows.Close()
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *PostgresRepository) RenewAuditSIEMLease(ctx context.Context, owner string, ids []string, lease time.Duration) error {
	if len(ids) == 0 {
		return nil
	}
	if lease <= 0 {
		lease = time.Minute
	}
	tag, err := p.pool.Exec(ctx, `UPDATE audit_siem_outbox SET locked_at=NOW(), next_attempt_at=NOW()+($3 * INTERVAL '1 second'), updated_at=NOW() WHERE id=ANY($1) AND status='processing' AND lock_owner=$2`, ids, owner, lease.Seconds())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(ids)) {
		return fmt.Errorf("renew audit SIEM lease: affected %d of %d events", tag.RowsAffected(), len(ids))
	}
	return nil
}

func (p *PostgresRepository) MarkAuditSIEMEventsDelivered(ctx context.Context, owner string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	tag, err := p.pool.Exec(ctx, `UPDATE audit_siem_outbox SET status='delivered', lock_owner=NULL, locked_at=NULL, last_error=NULL, updated_at=NOW() WHERE id=ANY($1) AND status='processing' AND lock_owner=$2`, ids, owner)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(ids)) {
		return fmt.Errorf("acknowledge audit SIEM events: affected %d of %d", tag.RowsAffected(), len(ids))
	}
	return nil
}

func (p *PostgresRepository) RetryAuditSIEMEvents(ctx context.Context, owner string, ids []string, cause error, retryAt time.Time, maxAttempts int) error {
	if len(ids) == 0 {
		return nil
	}
	message := ""
	if cause != nil {
		message = cause.Error()
		if len(message) > 2048 {
			message = message[:2048]
		}
	}
	tag, err := p.pool.Exec(ctx, `UPDATE audit_siem_outbox SET status=CASE WHEN attempt_count >= $5 THEN 'dead_letter' ELSE 'pending' END, next_attempt_at=$4, lock_owner=NULL, locked_at=NULL, last_error=$3, updated_at=NOW() WHERE id=ANY($1) AND status='processing' AND lock_owner=$2`, ids, owner, message, retryAt.UTC(), maxAttempts)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(ids)) {
		return fmt.Errorf("retry audit SIEM events: affected %d of %d", tag.RowsAffected(), len(ids))
	}
	return nil
}

func (p *PostgresRepository) CountAuditSIEMEvents(ctx context.Context) (int64, int64, error) {
	var pending, dead int64
	if err := p.pool.QueryRow(ctx, `SELECT COUNT(*) FILTER (WHERE status IN ('pending','processing')), COUNT(*) FILTER (WHERE status='dead_letter') FROM audit_siem_outbox`).Scan(&pending, &dead); err != nil {
		return 0, 0, err
	}
	return pending, dead, nil
}
