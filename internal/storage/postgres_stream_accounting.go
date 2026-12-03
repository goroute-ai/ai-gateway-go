package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/jackc/pgx/v5"
)

const streamAccountingSelectCols = `request_id, org_id, team_id, user_id, virtual_key_id, endpoint, requested_model, winning_deployment_id, provider, candidate_deployment_ids, status, reservation_tokens, usage, cost_micros, status_code, error_code, created_at, updated_at, settled_at`

func scanStreamAccountingSession(row rowScanner) (*domain.StreamAccountingSession, error) {
	var session domain.StreamAccountingSession
	var candidatesJSON, usageJSON []byte
	if err := row.Scan(
		&session.RequestID, &session.OrgID, &session.TeamID, &session.UserID, &session.VirtualKeyID,
		&session.Endpoint, &session.RequestedModel, &session.WinningDeploymentID, &session.Provider,
		&candidatesJSON, &session.Status, &session.ReservationTokens, &usageJSON, &session.CostMicros,
		&session.StatusCode, &session.ErrorCode, &session.CreatedAt, &session.UpdatedAt, &session.SettledAt,
	); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(candidatesJSON, &session.CandidateDeploymentIDs); err != nil {
		return nil, fmt.Errorf("decode stream accounting candidates: %w", err)
	}
	if err := json.Unmarshal(usageJSON, &session.Usage); err != nil {
		return nil, fmt.Errorf("decode stream accounting usage: %w", err)
	}
	return &session, nil
}

func streamAccountingArgs(session *domain.StreamAccountingSession) ([]any, error) {
	if err := validateStreamAccountingSession(session); err != nil {
		return nil, err
	}
	candidates, err := json.Marshal(session.CandidateDeploymentIDs)
	if err != nil {
		return nil, err
	}
	usage, err := json.Marshal(session.Usage)
	if err != nil {
		return nil, err
	}
	return []any{
		session.RequestID, session.OrgID, session.TeamID, session.UserID, session.VirtualKeyID, session.Endpoint,
		session.RequestedModel, session.WinningDeploymentID, session.Provider, candidates, session.Status,
		session.ReservationTokens, usage, session.CostMicros, session.StatusCode, session.ErrorCode, session.SettledAt,
	}, nil
}

// StartStreamAccounting inserts a new request_started stream accounting session row.
func (p *PostgresRepository) StartStreamAccounting(ctx context.Context, session *domain.StreamAccountingSession) error {
	if p.pool == nil {
		return p.mem.StartStreamAccounting(ctx, session)
	}
	cp := cloneStreamAccountingSession(session)
	if cp == nil {
		return errors.New("stream accounting session is required")
	}
	cp.Status = domain.StreamAccountingStarted
	args, err := streamAccountingArgs(cp)
	if err != nil {
		return err
	}
	_, err = p.pool.Exec(ctx, `
		INSERT INTO stream_accounting_sessions (
			request_id, org_id, team_id, user_id, virtual_key_id, endpoint, requested_model,
			winning_deployment_id, provider, candidate_deployment_ids, status, reservation_tokens,
			usage, cost_micros, status_code, error_code, settled_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`, args...)
	if err != nil {
		return fmt.Errorf("start stream accounting: %w", err)
	}
	return nil
}

// UpdateStreamAccounting updates an active request_started stream accounting session.
func (p *PostgresRepository) UpdateStreamAccounting(ctx context.Context, session *domain.StreamAccountingSession) error {
	if p.pool == nil {
		return p.mem.UpdateStreamAccounting(ctx, session)
	}
	cp := cloneStreamAccountingSession(session)
	if cp == nil {
		return errors.New("stream accounting session is required")
	}
	cp.Status = domain.StreamAccountingStarted
	args, err := streamAccountingArgs(cp)
	if err != nil {
		return err
	}
	tag, err := p.pool.Exec(ctx, `
		UPDATE stream_accounting_sessions SET
			org_id=$2, team_id=$3, user_id=$4, virtual_key_id=$5, endpoint=$6, requested_model=$7,
			winning_deployment_id=$8, provider=$9, candidate_deployment_ids=$10, status=$11, reservation_tokens=$12,
			usage=$13, cost_micros=$14, status_code=$15, error_code=$16, settled_at=$17, updated_at=NOW()
		WHERE request_id=$1 AND status='request_started'`, args...)
	if err != nil {
		return fmt.Errorf("update stream accounting: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("stream accounting session %q is missing or terminal", session.RequestID)
	}
	return nil
}

// SettleStreamAccounting transitions an active stream accounting session to a terminal status.
func (p *PostgresRepository) SettleStreamAccounting(ctx context.Context, session *domain.StreamAccountingSession) error {
	if session == nil || (session.Status != domain.StreamAccountingSettled && session.Status != domain.StreamAccountingAbandoned) {
		return errors.New("invalid terminal stream accounting status")
	}
	if p.pool == nil {
		return p.mem.SettleStreamAccounting(ctx, session)
	}
	cp := cloneStreamAccountingSession(session)
	now := time.Now().UTC()
	cp.SettledAt = &now
	args, err := streamAccountingArgs(cp)
	if err != nil {
		return err
	}
	tag, err := p.pool.Exec(ctx, `
		UPDATE stream_accounting_sessions SET
			org_id=$2, team_id=$3, user_id=$4, virtual_key_id=$5, endpoint=$6, requested_model=$7,
			winning_deployment_id=$8, provider=$9, candidate_deployment_ids=$10, status=$11,
			reservation_tokens=$12, usage=$13, cost_micros=$14, status_code=$15, error_code=$16,
			settled_at=$17, updated_at=NOW()
		WHERE request_id=$1 AND status='request_started'`, args...)
	if err != nil {
		return fmt.Errorf("settle stream accounting: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("stream accounting session %q is missing or already terminal", session.RequestID)
	}
	return nil
}

// GetStreamAccounting loads a persisted stream accounting session by request ID.
func (p *PostgresRepository) GetStreamAccounting(ctx context.Context, requestID string) (*domain.StreamAccountingSession, error) {
	if p.pool == nil {
		return p.mem.GetStreamAccounting(ctx, requestID)
	}
	session, err := scanStreamAccountingSession(p.pool.QueryRow(ctx, `SELECT `+streamAccountingSelectCols+` FROM stream_accounting_sessions WHERE request_id=$1`, strings.TrimSpace(requestID)))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("stream accounting session %q: %w", requestID, ErrNotFound)
	}
	return session, err
}

// ClaimStaleStreamAccountingSessions leases stale request_started sessions by advancing updated_at
// under FOR UPDATE SKIP LOCKED while keeping status='request_started' until spend recovery persists.
func (p *PostgresRepository) ClaimStaleStreamAccountingSessions(ctx context.Context, olderThan time.Time, limit int) ([]*domain.StreamAccountingSession, error) {
	if p.pool == nil {
		return p.mem.ClaimStaleStreamAccountingSessions(ctx, olderThan, limit)
	}
	if limit <= 0 {
		limit = 100
	}
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT `+streamAccountingSelectCols+` FROM stream_accounting_sessions
		WHERE status='request_started' AND updated_at <= $1 ORDER BY updated_at ASC LIMIT $2 FOR UPDATE SKIP LOCKED`, olderThan.UTC(), limit)
	if err != nil {
		return nil, err
	}
	var sessions []*domain.StreamAccountingSession
	for rows.Next() {
		session, scanErr := scanStreamAccountingSession(rows)
		if scanErr != nil {
			rows.Close()
			return nil, scanErr
		}
		sessions = append(sessions, session)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	now := time.Now().UTC()
	for _, session := range sessions {
		session.UpdatedAt = now
		if _, err := tx.Exec(ctx, `UPDATE stream_accounting_sessions SET updated_at=$2 WHERE request_id=$1 AND status='request_started'`, session.RequestID, now); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return sessions, nil
}

// RecoverAbandonedStreamAccounting claims stale request_started sessions and marks them abandoned.
func (p *PostgresRepository) RecoverAbandonedStreamAccounting(ctx context.Context, olderThan time.Time, limit int) ([]*domain.StreamAccountingSession, error) {
	if p.pool == nil {
		return p.mem.RecoverAbandonedStreamAccounting(ctx, olderThan, limit)
	}
	if limit <= 0 {
		limit = 100
	}
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT `+streamAccountingSelectCols+` FROM stream_accounting_sessions
		WHERE status='request_started' AND updated_at <= $1 ORDER BY updated_at ASC LIMIT $2 FOR UPDATE SKIP LOCKED`, olderThan.UTC(), limit)
	if err != nil {
		return nil, err
	}
	var sessions []*domain.StreamAccountingSession
	for rows.Next() {
		session, scanErr := scanStreamAccountingSession(rows)
		if scanErr != nil {
			rows.Close()
			return nil, scanErr
		}
		sessions = append(sessions, session)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	now := time.Now().UTC()
	for _, session := range sessions {
		session.Status = domain.StreamAccountingAbandoned
		session.ErrorCode = "stream_accounting_abandoned"
		session.UpdatedAt = now
		session.SettledAt = &now
		if _, err := tx.Exec(ctx, `UPDATE stream_accounting_sessions SET status='abandoned', error_code='stream_accounting_abandoned', updated_at=$2, settled_at=$2 WHERE request_id=$1 AND status='request_started'`, session.RequestID, now); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return sessions, nil
}

// PruneTerminalStreamAccountingSessionsBefore deletes settled or abandoned sessions older than before.
func (p *PostgresRepository) PruneTerminalStreamAccountingSessionsBefore(ctx context.Context, before time.Time) (int64, error) {
	if p.pool == nil {
		return p.mem.PruneTerminalStreamAccountingSessionsBefore(ctx, before)
	}
	tag, err := p.pool.Exec(ctx, `
		DELETE FROM stream_accounting_sessions
		WHERE status IN ('request_settled', 'abandoned')
		  AND COALESCE(settled_at, updated_at) < $1`, before.UTC())
	if err != nil {
		return 0, fmt.Errorf("prune stream accounting sessions: %w", err)
	}
	return tag.RowsAffected(), nil
}
