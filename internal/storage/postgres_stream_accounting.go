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

const streamAccountingSelectCols = `request_id, org_id, team_id, user_id, virtual_key_id, endpoint, requested_model, winning_deployment_id, provider, candidate_deployment_ids, status, reservation_tokens, usage, cost_micros, settlement_id, recovered_estimated_micros, status_code, error_code, created_at, updated_at, settled_at`

func scanStreamAccountingSession(row rowScanner) (*domain.StreamAccountingSession, error) {
	var session domain.StreamAccountingSession
	var candidatesJSON, usageJSON []byte
	if err := row.Scan(
		&session.RequestID, &session.OrgID, &session.TeamID, &session.UserID, &session.VirtualKeyID,
		&session.Endpoint, &session.RequestedModel, &session.WinningDeploymentID, &session.Provider,
		&candidatesJSON, &session.Status, &session.ReservationTokens, &usageJSON, &session.CostMicros,
		&session.SettlementID, &session.RecoveredEstimatedMicros,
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
		session.ReservationTokens, usage, session.CostMicros, session.SettlementID, session.RecoveredEstimatedMicros,
		session.StatusCode, session.ErrorCode, session.SettledAt,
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
			usage, cost_micros, settlement_id, recovered_estimated_micros, status_code, error_code, settled_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`, args...)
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
			usage=$13, cost_micros=$14, settlement_id=$15, recovered_estimated_micros=$16,
			status_code=$17, error_code=$18, settled_at=$19, updated_at=NOW()
		WHERE request_id=$1 AND status='request_started'`, args...)
	if err != nil {
		return fmt.Errorf("update stream accounting: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("stream accounting session %q is missing or terminal", session.RequestID)
	}
	return nil
}

// SettleStreamAccounting atomically transitions a stream accounting session and returns the
// exactly-once billing decision. Recovery callers pass Status=abandoned; live stream handlers
// pass Status=request_settled and receive an adjustment when the sweeper already billed the
// conservative reservation.
func (p *PostgresRepository) SettleStreamAccounting(ctx context.Context, session *domain.StreamAccountingSession) (domain.StreamSettlement, error) {
	if session == nil || (session.Status != domain.StreamAccountingSettled && session.Status != domain.StreamAccountingAbandoned) {
		return domain.StreamSettlement{}, errors.New("invalid terminal stream accounting status")
	}
	if p.pool == nil {
		return p.mem.SettleStreamAccounting(ctx, session)
	}
	if err := validateStreamAccountingSession(session); err != nil {
		return domain.StreamSettlement{}, err
	}
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return domain.StreamSettlement{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var existingStatus, existingSettlementID string
	var recovered int64
	if err := tx.QueryRow(ctx, `SELECT status, settlement_id, recovered_estimated_micros FROM stream_accounting_sessions WHERE request_id=$1 FOR UPDATE`, session.RequestID).
		Scan(&existingStatus, &existingSettlementID, &recovered); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.StreamSettlement{}, fmt.Errorf("stream accounting session %q: %w", session.RequestID, ErrNotFound)
		}
		return domain.StreamSettlement{}, err
	}

	settlementID := strings.TrimSpace(session.SettlementID)
	if settlementID == "" {
		settlementID = existingSettlementID
	}
	if settlementID == "" {
		settlementID = session.RequestID
	}
	now := time.Now().UTC()
	usageJSON, err := json.Marshal(session.Usage)
	if err != nil {
		return domain.StreamSettlement{}, err
	}
	candidatesJSON, err := json.Marshal(session.CandidateDeploymentIDs)
	if err != nil {
		return domain.StreamSettlement{}, err
	}

	if session.Status == domain.StreamAccountingAbandoned {
		if existingStatus == domain.StreamAccountingAbandoned {
			return domain.StreamSettlement{Action: domain.StreamSettlementAlreadySettled}, nil
		}
		if existingStatus != domain.StreamAccountingStarted {
			return domain.StreamSettlement{Action: domain.StreamSettlementAlreadySettled}, nil
		}
		tag, err := tx.Exec(ctx, `
			UPDATE stream_accounting_sessions SET
				org_id=$2, team_id=$3, user_id=$4, virtual_key_id=$5, endpoint=$6, requested_model=$7,
				winning_deployment_id=$8, provider=$9, candidate_deployment_ids=$10, status=$11,
				reservation_tokens=$12, usage=$13, cost_micros=$14, settlement_id=$15,
				recovered_estimated_micros=$16, status_code=$17, error_code=$18, settled_at=$19, updated_at=NOW()
			WHERE request_id=$1 AND status='request_started'`,
			session.RequestID, session.OrgID, session.TeamID, session.UserID, session.VirtualKeyID, session.Endpoint,
			session.RequestedModel, session.WinningDeploymentID, session.Provider, candidatesJSON,
			domain.StreamAccountingAbandoned, session.ReservationTokens, usageJSON, session.CostMicros,
			settlementID, session.CostMicros, session.StatusCode, session.ErrorCode, now)
		if err != nil {
			return domain.StreamSettlement{}, fmt.Errorf("settle abandoned stream accounting: %w", err)
		}
		if tag.RowsAffected() != 1 {
			return domain.StreamSettlement{Action: domain.StreamSettlementAlreadySettled}, nil
		}
		if err := tx.Commit(ctx); err != nil {
			return domain.StreamSettlement{}, err
		}
		return domain.StreamSettlement{
			Action:          domain.StreamSettlementFullCharge,
			SettlementID:    settlementID,
			DeltaMicros:     session.CostMicros,
			RecoveredMicros: session.CostMicros,
		}, nil
	}

	switch existingStatus {
	case domain.StreamAccountingStarted:
		tag, err := tx.Exec(ctx, `
			UPDATE stream_accounting_sessions SET
				org_id=$2, team_id=$3, user_id=$4, virtual_key_id=$5, endpoint=$6, requested_model=$7,
				winning_deployment_id=$8, provider=$9, candidate_deployment_ids=$10, status=$11,
				reservation_tokens=$12, usage=$13, cost_micros=$14, settlement_id=$15,
				status_code=$16, error_code=$17, settled_at=$18, updated_at=NOW()
			WHERE request_id=$1 AND status='request_started'`,
			session.RequestID, session.OrgID, session.TeamID, session.UserID, session.VirtualKeyID, session.Endpoint,
			session.RequestedModel, session.WinningDeploymentID, session.Provider, candidatesJSON,
			domain.StreamAccountingSettled, session.ReservationTokens, usageJSON, session.CostMicros,
			settlementID, session.StatusCode, session.ErrorCode, now)
		if err != nil {
			return domain.StreamSettlement{}, fmt.Errorf("settle stream accounting: %w", err)
		}
		if tag.RowsAffected() != 1 {
			return domain.StreamSettlement{Action: domain.StreamSettlementAlreadySettled}, nil
		}
		if err := tx.Commit(ctx); err != nil {
			return domain.StreamSettlement{}, err
		}
		return domain.StreamSettlement{
			Action:       domain.StreamSettlementFullCharge,
			SettlementID: settlementID,
			DeltaMicros:  session.CostMicros,
		}, nil
	case domain.StreamAccountingAbandoned:
		delta := session.CostMicros - recovered
		adjustmentID := settlementID + ":adj"
		tag, err := tx.Exec(ctx, `
			UPDATE stream_accounting_sessions SET
				org_id=$2, team_id=$3, user_id=$4, virtual_key_id=$5, endpoint=$6, requested_model=$7,
				winning_deployment_id=$8, provider=$9, candidate_deployment_ids=$10, status=$11,
				reservation_tokens=$12, usage=$13, cost_micros=$14, settlement_id=$15,
				status_code=$16, error_code=$17, settled_at=$18, updated_at=NOW()
			WHERE request_id=$1 AND status='abandoned'`,
			session.RequestID, session.OrgID, session.TeamID, session.UserID, session.VirtualKeyID, session.Endpoint,
			session.RequestedModel, session.WinningDeploymentID, session.Provider, candidatesJSON,
			domain.StreamAccountingSettledAdjusted, session.ReservationTokens, usageJSON, session.CostMicros,
			adjustmentID, session.StatusCode, session.ErrorCode, now)
		if err != nil {
			return domain.StreamSettlement{}, fmt.Errorf("settle adjusted stream accounting: %w", err)
		}
		if tag.RowsAffected() != 1 {
			return domain.StreamSettlement{Action: domain.StreamSettlementAlreadySettled}, nil
		}
		if err := tx.Commit(ctx); err != nil {
			return domain.StreamSettlement{}, err
		}
		return domain.StreamSettlement{
			Action:          domain.StreamSettlementAdjustment,
			SettlementID:    adjustmentID,
			DeltaMicros:     delta,
			RecoveredMicros: recovered,
		}, nil
	default:
		return domain.StreamSettlement{Action: domain.StreamSettlementAlreadySettled}, nil
	}
}

// TouchStreamAccountingSession refreshes the heartbeat of an active stream accounting session.
func (p *PostgresRepository) TouchStreamAccountingSession(ctx context.Context, requestID string, now time.Time) error {
	if p.pool == nil {
		return p.mem.TouchStreamAccountingSession(ctx, requestID, now)
	}
	_, err := p.pool.Exec(ctx, `UPDATE stream_accounting_sessions SET updated_at=$2 WHERE request_id=$1 AND status='request_started'`, requestID, now.UTC())
	if err != nil {
		return fmt.Errorf("touch stream accounting: %w", err)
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

// PruneTerminalStreamAccountingSessionsBefore deletes settled, adjusted, or abandoned sessions older than before.
func (p *PostgresRepository) PruneTerminalStreamAccountingSessionsBefore(ctx context.Context, before time.Time) (int64, error) {
	if p.pool == nil {
		return p.mem.PruneTerminalStreamAccountingSessionsBefore(ctx, before)
	}
	tag, err := p.pool.Exec(ctx, `
		DELETE FROM stream_accounting_sessions
		WHERE status IN ('request_settled', 'settled_adjusted', 'abandoned')
		  AND COALESCE(settled_at, updated_at) < $1`, before.UTC())
	if err != nil {
		return 0, fmt.Errorf("prune stream accounting sessions: %w", err)
	}
	return tag.RowsAffected(), nil
}
