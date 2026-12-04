package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/jackc/pgx/v5"
)

const reserveAuditSIEMOutboxCapacitySQL = `
	INSERT INTO outbox_capacity_gauges (outbox_name, pending_count)
	VALUES ('audit_siem', 1)
	ON CONFLICT (outbox_name) DO UPDATE
	SET pending_count = outbox_capacity_gauges.pending_count + 1,
	    updated_at = NOW()
	WHERE outbox_capacity_gauges.pending_count < $1
	RETURNING pending_count`

const incrementAuditSIEMOutboxCapacitySQL = `
	INSERT INTO outbox_capacity_gauges (outbox_name, pending_count)
	VALUES ('audit_siem', 1)
	ON CONFLICT (outbox_name) DO UPDATE
	SET pending_count = outbox_capacity_gauges.pending_count + 1,
	    updated_at = NOW()`

const releaseAuditSIEMOutboxCapacitySQL = `
	UPDATE outbox_capacity_gauges
	SET pending_count = GREATEST(pending_count - $1, 0), updated_at = NOW()
	WHERE outbox_name = 'audit_siem'`

func (p *PostgresRepository) ConfigureAuditSIEMOutbox(limit int) {
	if p == nil {
		return
	}
	p.auditSIEMConfigureMu.Lock()
	p.auditSIEMOutboxEnabled = true
	p.auditSIEMOutboxLimit = limit
	p.auditSIEMConfigureMu.Unlock()
	if p.pool == nil && p.mem != nil {
		p.mem.ConfigureAuditSIEMOutbox(limit)
	}
}

func (p *PostgresRepository) auditSIEMOutboxConfig() (bool, int) {
	if p == nil {
		return false, 0
	}
	p.auditSIEMConfigureMu.RLock()
	defer p.auditSIEMConfigureMu.RUnlock()
	return p.auditSIEMOutboxEnabled, p.auditSIEMOutboxLimit
}

func (p *PostgresRepository) EnqueueAuditSIEMOutboxEvent(ctx context.Context, log *domain.AuditLog, limit int) error {
	if log == nil {
		return fmt.Errorf("enqueue audit SIEM event: nil log")
	}
	if p.pool == nil {
		return p.mem.EnqueueAuditSIEMOutboxEvent(ctx, log, limit)
	}
	cp := sanitizeAuditSIEMLog(log)
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := p.enqueueAuditSIEMOutboxTx(ctx, tx, cp, limit); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *PostgresRepository) EnqueueAuditSIEMEvent(ctx context.Context, log *domain.AuditLog, limit int) error {
	return p.EnqueueAuditSIEMOutboxEvent(ctx, log, limit)
}

func (p *PostgresRepository) enqueueAuditSIEMOutboxTx(ctx context.Context, tx pgx.Tx, log *domain.AuditLog, limit int) error {
	payload, err := json.Marshal(log)
	if err != nil {
		return fmt.Errorf("marshal audit SIEM event: %w", err)
	}
	key := auditSIEMIdempotencyKey(log.ID)
	createdAt := log.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	tag, err := tx.Exec(ctx, `
		INSERT INTO audit_siem_outbox (id, audit_log_id, idempotency_key, payload_json, next_attempt_at, created_at)
		VALUES ($1, NULLIF($2, ''), $3, $4, NOW(), $5)
		ON CONFLICT (idempotency_key) DO NOTHING`,
		uuid.NewString(), log.ID, key, payload, createdAt)
	if err != nil {
		return fmt.Errorf("insert audit SIEM outbox: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	if limit > 0 {
		var pending int64
		if err := tx.QueryRow(ctx, reserveAuditSIEMOutboxCapacitySQL, limit).Scan(&pending); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrAuditSIEMOutboxCapacity
			}
			return fmt.Errorf("reserve audit SIEM outbox capacity: %w", err)
		}
		return nil
	}
	if _, err := tx.Exec(ctx, incrementAuditSIEMOutboxCapacitySQL); err != nil {
		return fmt.Errorf("increment audit SIEM outbox capacity: %w", err)
	}
	return nil
}

func (p *PostgresRepository) ClaimAuditSIEMOutboxBatch(ctx context.Context, owner string, limit int, lease time.Duration) ([]AuditSIEMOutboxEvent, error) {
	if strings.TrimSpace(owner) == "" {
		return nil, fmt.Errorf("claim audit SIEM events: empty owner")
	}
	if p.pool == nil {
		return p.mem.ClaimAuditSIEMOutboxBatch(ctx, owner, limit, lease)
	}
	if limit <= 0 {
		limit = 50
	}
	if lease <= 0 {
		lease = time.Minute
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `
		WITH candidates AS (
			SELECT id FROM audit_siem_outbox
			WHERE (status = 'pending' AND next_attempt_at <= NOW())
			   OR (status = 'processing' AND lease_until IS NOT NULL AND lease_until <= NOW())
			ORDER BY created_at, id
			LIMIT $1 FOR UPDATE SKIP LOCKED
		)
		UPDATE audit_siem_outbox o
		SET status = 'processing', lease_owner = $2,
		    lease_until = NOW() + ($3 * INTERVAL '1 second'),
		    attempt_count = o.attempt_count + 1, updated_at = NOW()
		FROM candidates c WHERE o.id = c.id
		RETURNING o.id, COALESCE(o.audit_log_id, ''), o.idempotency_key, o.payload_json, o.status,
		    o.attempt_count, o.next_attempt_at, COALESCE(o.lease_owner, ''), o.lease_until,
		    COALESCE(o.last_error, ''), o.delivered_at, o.created_at, o.updated_at`,
		limit, owner, lease.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AuditSIEMOutboxEvent, 0, limit)
	for rows.Next() {
		var event AuditSIEMOutboxEvent
		var payload []byte
		if err := rows.Scan(
			&event.ID, &event.AuditLogID, &event.IdempotencyKey, &payload, &event.Status,
			&event.AttemptCount, &event.NextAttemptAt, &event.LeaseOwner, &event.LeaseUntil,
			&event.LastError, &event.DeliveredAt, &event.CreatedAt, &event.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan audit SIEM outbox: %w", err)
		}
		var log domain.AuditLog
		if err := json.Unmarshal(payload, &log); err != nil {
			return nil, fmt.Errorf("decode audit SIEM outbox %s: %w", event.ID, err)
		}
		event.Log = &log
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

func (p *PostgresRepository) ClaimAuditSIEMEvents(ctx context.Context, owner string, limit int, lease time.Duration) ([]AuditSIEMOutboxEvent, error) {
	return p.ClaimAuditSIEMOutboxBatch(ctx, owner, limit, lease)
}

func (p *PostgresRepository) RenewAuditSIEMOutboxLease(ctx context.Context, owner string, ids []string, lease time.Duration) error {
	if len(ids) == 0 {
		return nil
	}
	if p.pool == nil {
		return p.mem.RenewAuditSIEMOutboxLease(ctx, owner, ids, lease)
	}
	if lease <= 0 {
		lease = time.Minute
	}
	tag, err := p.pool.Exec(ctx, `
		UPDATE audit_siem_outbox
		SET lease_until = NOW() + ($3 * INTERVAL '1 second'), updated_at = NOW()
		WHERE id = ANY($1) AND status = 'processing' AND lease_owner = $2`,
		ids, owner, lease.Seconds())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(ids)) {
		return fmt.Errorf("renew audit SIEM lease: affected %d of %d events", tag.RowsAffected(), len(ids))
	}
	return nil
}

func (p *PostgresRepository) RenewAuditSIEMLease(ctx context.Context, owner string, ids []string, lease time.Duration) error {
	return p.RenewAuditSIEMOutboxLease(ctx, owner, ids, lease)
}

func (p *PostgresRepository) MarkAuditSIEMOutboxDelivered(ctx context.Context, owner string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	if p.pool == nil {
		return p.mem.MarkAuditSIEMOutboxDelivered(ctx, owner, ids)
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `
		UPDATE audit_siem_outbox
		SET status = 'delivered', lease_owner = NULL, lease_until = NULL,
		    last_error = '', delivered_at = NOW(), updated_at = NOW()
		WHERE id = ANY($1) AND status = 'processing' AND lease_owner = $2`,
		ids, owner)
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		if _, err := tx.Exec(ctx, releaseAuditSIEMOutboxCapacitySQL, tag.RowsAffected()); err != nil {
			return fmt.Errorf("release delivered audit SIEM outbox capacity: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(ids)) {
		return fmt.Errorf("acknowledge audit SIEM events: affected %d of %d", tag.RowsAffected(), len(ids))
	}
	return nil
}

func (p *PostgresRepository) MarkAuditSIEMEventsDelivered(ctx context.Context, owner string, ids []string) error {
	return p.MarkAuditSIEMOutboxDelivered(ctx, owner, ids)
}

func (p *PostgresRepository) MarkAuditSIEMOutboxRetry(ctx context.Context, owner string, ids []string, cause error, retryAt time.Time, maxAttempts int) error {
	if len(ids) == 0 {
		return nil
	}
	if p.pool == nil {
		return p.mem.MarkAuditSIEMOutboxRetry(ctx, owner, ids, cause, retryAt, maxAttempts)
	}
	message := auditSIEMErrorMessage(cause)
	rows, err := p.pool.Query(ctx, `
		UPDATE audit_siem_outbox
		SET status = CASE WHEN attempt_count >= $5 THEN 'dead_letter' ELSE 'pending' END,
		    next_attempt_at = $4, lease_owner = NULL, lease_until = NULL,
		    last_error = $3, updated_at = NOW()
		WHERE id = ANY($1) AND status = 'processing' AND lease_owner = $2
		RETURNING status`, ids, owner, message, retryAt.UTC(), maxAttempts)
	if err != nil {
		return err
	}
	defer rows.Close()
	var affected, dead int64
	for rows.Next() {
		var status string
		if err := rows.Scan(&status); err != nil {
			return err
		}
		affected++
		if status == "dead_letter" {
			dead++
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if dead > 0 {
		if _, err := p.pool.Exec(ctx, releaseAuditSIEMOutboxCapacitySQL, dead); err != nil {
			return fmt.Errorf("release dead-lettered audit SIEM outbox capacity: %w", err)
		}
	}
	if affected != int64(len(ids)) {
		return fmt.Errorf("retry audit SIEM events: affected %d of %d", affected, len(ids))
	}
	return nil
}

func (p *PostgresRepository) RetryAuditSIEMEvents(ctx context.Context, owner string, ids []string, cause error, retryAt time.Time, maxAttempts int) error {
	return p.MarkAuditSIEMOutboxRetry(ctx, owner, ids, cause, retryAt, maxAttempts)
}

func (p *PostgresRepository) MarkAuditSIEMOutboxDeadLetter(ctx context.Context, owner string, ids []string, cause error) error {
	if len(ids) == 0 {
		return nil
	}
	if p.pool == nil {
		return p.mem.MarkAuditSIEMOutboxDeadLetter(ctx, owner, ids, cause)
	}
	message := auditSIEMErrorMessage(cause)
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `
		UPDATE audit_siem_outbox
		SET status = 'dead_letter', lease_owner = NULL, lease_until = NULL,
		    last_error = $3, updated_at = NOW()
		WHERE id = ANY($1) AND status = 'processing' AND lease_owner = $2`,
		ids, owner, message)
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		if _, err := tx.Exec(ctx, releaseAuditSIEMOutboxCapacitySQL, tag.RowsAffected()); err != nil {
			return fmt.Errorf("release dead-lettered audit SIEM outbox capacity: %w", err)
		}
	}
	return tx.Commit(ctx)
}

func (p *PostgresRepository) GetAuditSIEMOutboxDepths(ctx context.Context) (int64, int64, error) {
	if p.pool == nil {
		return p.mem.GetAuditSIEMOutboxDepths(ctx)
	}
	var pending, dead int64
	if err := p.pool.QueryRow(ctx, `
		SELECT
		    COALESCE((SELECT pending_count FROM outbox_capacity_gauges WHERE outbox_name = 'audit_siem'), 0),
		    (SELECT COUNT(*) FROM audit_siem_outbox WHERE status = 'dead_letter')`).Scan(&pending, &dead); err != nil {
		return 0, 0, err
	}
	return pending, dead, nil
}

func (p *PostgresRepository) CountAuditSIEMEvents(ctx context.Context) (int64, int64, error) {
	return p.GetAuditSIEMOutboxDepths(ctx)
}

func (p *PostgresRepository) PruneDeliveredAuditSIEMOutbox(ctx context.Context, before time.Time, limit int) (int64, error) {
	if p.pool == nil {
		return p.mem.PruneDeliveredAuditSIEMOutbox(ctx, before, limit)
	}
	if limit <= 0 {
		limit = 1000
	}
	tag, err := p.pool.Exec(ctx, `
		DELETE FROM audit_siem_outbox
		WHERE id IN (
			SELECT id FROM audit_siem_outbox
			WHERE status = 'delivered' AND delivered_at IS NOT NULL AND delivered_at < $1
			ORDER BY delivered_at ASC
			LIMIT $2
		)`, before.UTC(), limit)
	if err != nil {
		return 0, fmt.Errorf("prune audit SIEM outbox: %w", err)
	}
	return tag.RowsAffected(), nil
}

func (p *PostgresRepository) PruneAuditSIEMEvents(ctx context.Context, before time.Time, limit int) (int64, error) {
	return p.PruneDeliveredAuditSIEMOutbox(ctx, before, limit)
}
