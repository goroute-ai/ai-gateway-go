package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func appendAuthInvalidationEventTx(ctx context.Context, tx pgx.Tx, ev AuthInvalidationRecord) (int64, error) {
	if tx == nil {
		return 0, errors.New("transaction is required")
	}
	evType := strings.TrimSpace(ev.EventType)
	entityID := strings.TrimSpace(ev.EntityID)
	if evType == "" || entityID == "" {
		return 0, errors.New("auth invalidation event_type and entity_id are required")
	}
	var seq int64
	err := tx.QueryRow(ctx, `
		INSERT INTO auth_invalidation_events (event_type, entity_id, key_hash, org_id, team_id, created_at)
		VALUES ($1, $2, $3, $4, $5, NOW())
		RETURNING seq`,
		evType, entityID, strings.TrimSpace(ev.KeyHash), strings.TrimSpace(ev.OrgID), strings.TrimSpace(ev.TeamID),
	).Scan(&seq)
	if err != nil {
		return 0, fmt.Errorf("append auth invalidation event: %w", err)
	}
	return seq, nil
}

// AppendAuthInvalidationEvent appends a durable invalidation event row to PostgreSQL.
func (p *PostgresRepository) AppendAuthInvalidationEvent(ctx context.Context, ev AuthInvalidationRecord) (int64, error) {
	if p.pool == nil {
		return p.mem.AppendAuthInvalidationEvent(ctx, ev)
	}
	evType := strings.TrimSpace(ev.EventType)
	entityID := strings.TrimSpace(ev.EntityID)
	if evType == "" || entityID == "" {
		return 0, errors.New("auth invalidation event_type and entity_id are required")
	}
	var seq int64
	err := p.pool.QueryRow(ctx, `
		INSERT INTO auth_invalidation_events (event_type, entity_id, key_hash, org_id, team_id, created_at)
		VALUES ($1, $2, $3, $4, $5, NOW())
		RETURNING seq`,
		evType, entityID, strings.TrimSpace(ev.KeyHash), strings.TrimSpace(ev.OrgID), strings.TrimSpace(ev.TeamID),
	).Scan(&seq)
	if err != nil {
		return 0, fmt.Errorf("append auth invalidation event: %w", err)
	}
	if p.mem != nil {
		_, _ = p.mem.AppendAuthInvalidationEvent(ctx, ev)
	}
	return seq, nil
}

// ListAuthInvalidationEventsAfter returns ordered invalidation events with seq > afterSeq
// along with the earliest retained sequence and latest sequence so replicas detect retention gaps.
func (p *PostgresRepository) ListAuthInvalidationEventsAfter(ctx context.Context, afterSeq int64, limit int) ([]AuthInvalidationRecord, int64, int64, error) {
	if p.pool == nil {
		return p.mem.ListAuthInvalidationEventsAfter(ctx, afterSeq, limit)
	}
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}

	var minSeq, maxSeq int64
	if err := p.pool.QueryRow(ctx, `
		SELECT COALESCE(MIN(seq), 0),
		       GREATEST(
		           COALESCE(MAX(seq), 0),
		           COALESCE((SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM auth_invalidation_events_seq_seq), 0)
		       )
		FROM auth_invalidation_events`).Scan(&minSeq, &maxSeq); err != nil {
		return nil, 0, 0, fmt.Errorf("query auth invalidation bounds: %w", err)
	}

	rows, err := p.pool.Query(ctx, `
		SELECT seq, event_type, entity_id, key_hash, org_id, team_id, created_at
		FROM auth_invalidation_events
		WHERE seq > $1
		ORDER BY seq ASC
		LIMIT $2`,
		afterSeq, limit,
	)
	if err != nil {
		return nil, minSeq, maxSeq, fmt.Errorf("list auth invalidation events: %w", err)
	}
	defer rows.Close()

	var events []AuthInvalidationRecord
	for rows.Next() {
		var rec AuthInvalidationRecord
		if scanErr := rows.Scan(
			&rec.Seq, &rec.EventType, &rec.EntityID, &rec.KeyHash, &rec.OrgID, &rec.TeamID, &rec.CreatedAt,
		); scanErr != nil {
			return nil, minSeq, maxSeq, scanErr
		}
		events = append(events, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, minSeq, maxSeq, err
	}
	return events, minSeq, maxSeq, nil
}

// GetAuthInvalidationCursor loads the last replayed sequence for replicaID.
func (p *PostgresRepository) GetAuthInvalidationCursor(ctx context.Context, replicaID string) (int64, bool, error) {
	replicaID = strings.TrimSpace(replicaID)
	if replicaID == "" {
		return 0, false, errors.New("replica_id is required")
	}
	if p.pool == nil {
		return p.mem.GetAuthInvalidationCursor(ctx, replicaID)
	}
	var lastSeq int64
	err := p.pool.QueryRow(ctx, `
		SELECT last_seq FROM auth_invalidation_cursors WHERE replica_id = $1`,
		replicaID,
	).Scan(&lastSeq)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("get auth invalidation cursor: %w", err)
	}
	return lastSeq, true, nil
}

// UpsertAuthInvalidationCursor persists the monotonic replay cursor for replicaID.
func (p *PostgresRepository) UpsertAuthInvalidationCursor(ctx context.Context, replicaID string, lastSeq int64) error {
	replicaID = strings.TrimSpace(replicaID)
	if replicaID == "" {
		return errors.New("replica_id is required")
	}
	if p.pool == nil {
		return p.mem.UpsertAuthInvalidationCursor(ctx, replicaID, lastSeq)
	}
	_, err := p.pool.Exec(ctx, `
		INSERT INTO auth_invalidation_cursors (replica_id, last_seq, updated_at)
		VALUES ($1, $2, NOW())
		ON CONFLICT (replica_id) DO UPDATE SET
			last_seq = GREATEST(auth_invalidation_cursors.last_seq, EXCLUDED.last_seq),
			updated_at = NOW()`,
		replicaID, lastSeq,
	)
	if err != nil {
		return fmt.Errorf("upsert auth invalidation cursor: %w", err)
	}
	if p.mem != nil {
		_ = p.mem.UpsertAuthInvalidationCursor(ctx, replicaID, lastSeq)
	}
	return nil
}

// PruneStaleAuthInvalidationCursorsBefore deletes inactive replica cursors not updated since before.
func (p *PostgresRepository) PruneStaleAuthInvalidationCursorsBefore(ctx context.Context, before time.Time) (int64, error) {
	if p.pool == nil {
		return p.mem.PruneStaleAuthInvalidationCursorsBefore(ctx, before)
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM auth_invalidation_cursors WHERE updated_at < $1`, before.UTC())
	if err != nil {
		return 0, fmt.Errorf("prune stale auth invalidation cursors: %w", err)
	}
	return tag.RowsAffected(), nil
}

// PruneAuthInvalidationEventsBefore deletes retained invalidation log rows older than before
// while preserving events still needed by active replay cursors.
func (p *PostgresRepository) PruneAuthInvalidationEventsBefore(ctx context.Context, before time.Time) (int64, error) {
	if p.pool == nil {
		return p.mem.PruneAuthInvalidationEventsBefore(ctx, before)
	}
	tag, err := p.pool.Exec(ctx, `
		DELETE FROM auth_invalidation_events
		WHERE created_at < $1
		  AND (
			NOT EXISTS (SELECT 1 FROM auth_invalidation_cursors)
			OR seq <= (SELECT MIN(last_seq) FROM auth_invalidation_cursors)
		  )`, before.UTC())
	if err != nil {
		return 0, fmt.Errorf("prune auth invalidation events: %w", err)
	}
	return tag.RowsAffected(), nil
}
