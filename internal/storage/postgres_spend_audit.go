package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/redaction"
	"github.com/jackc/pgx/v5"
)

const outboxCapacityShards = 16

// outboxShardForEvent deterministically maps an event identifier to one of the
// 16 outbox_capacity_gauges shards. Small positive limits (< 16) pin to shard 0
// so strict low-capacity bounds serialize on a single gauge row with zero overshoot.
func outboxShardForEvent(id string, limit int64) int16 {
	if limit > 0 && limit < outboxCapacityShards {
		return 0
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	shards := [outboxCapacityShards]int16{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	return shards[h.Sum32()%outboxCapacityShards]
}

const reserveSpendOutboxCapacitySQL = `
	UPDATE outbox_capacity_gauges
	SET pending_count = pending_count + 1,
	    updated_at = NOW()
	WHERE outbox_name = 'spend'
	  AND shard_id = $1
	  AND pending_count + COALESCE(
	      (SELECT SUM(other.pending_count)
	       FROM outbox_capacity_gauges other
	       WHERE other.outbox_name = 'spend'
	         AND other.shard_id <> outbox_capacity_gauges.shard_id),
	      0
	  ) < $2
	RETURNING pending_count`

const incrementSpendOutboxCapacitySQL = `
	UPDATE outbox_capacity_gauges
	SET pending_count = pending_count + 1,
	    updated_at = NOW()
	WHERE outbox_name = 'spend'
	  AND shard_id = $1`

const releaseSpendOutboxShardCapacitySQL = `
	UPDATE outbox_capacity_gauges
	SET pending_count = GREATEST(pending_count - $2, 0),
	    updated_at = NOW()
	WHERE outbox_name = 'spend'
	  AND shard_id = $1`

// SetSpendOutboxPoisonObserver registers a callback invoked whenever the
// repository quarantines a permanently undecodable spend outbox row.
func (p *PostgresRepository) SetSpendOutboxPoisonObserver(fn func()) {
	if p == nil {
		return
	}
	p.poisonObserverMu.Lock()
	p.poisonObserver = fn
	p.poisonObserverMu.Unlock()
}

func (p *PostgresRepository) notifySpendOutboxPoison() {
	p.poisonObserverMu.RLock()
	observer := p.poisonObserver
	p.poisonObserverMu.RUnlock()
	if observer != nil {
		observer()
	}
}

func (p *PostgresRepository) EnqueueSpendEvent(ctx context.Context, ev domain.SpendEvent) error {
	if ev.ID == "" {
		ev.ID = uuid.NewString()
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	if ev.PricingStatus == "" {
		ev.PricingStatus = domain.PricingStatusUnrecorded
	}
	payload, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal spend event: %w", err)
	}
	shard := outboxShardForEvent(ev.ID, 0)
	tag, err := p.pool.Exec(ctx, `INSERT INTO spend_event_outbox (id, payload_json, gauge_shard) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`, ev.ID, payload, shard)
	if err != nil {
		return fmt.Errorf("persist spend event outbox: %w", err)
	}
	if tag.RowsAffected() > 0 {
		// The gauge is best-effort on the unbounded path; reconciliation repairs drift.
		_, _ = p.pool.Exec(ctx, incrementSpendOutboxCapacitySQL, shard)
	}
	return nil
}

// EnqueueSpendEventBounded atomically reserves one unit of cluster-wide outbox
// capacity before inserting the event, so concurrent replicas cannot exceed limit.
func (p *PostgresRepository) EnqueueSpendEventBounded(ctx context.Context, ev domain.SpendEvent, limit int64) error {
	if p.pool == nil {
		return errPostgresPoolUninitialized
	}
	if limit <= 0 {
		return p.EnqueueSpendEvent(ctx, ev)
	}
	if ev.ID == "" {
		ev.ID = uuid.NewString()
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	if ev.PricingStatus == "" {
		ev.PricingStatus = domain.PricingStatusUnrecorded
	}
	payload, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal spend event: %w", err)
	}
	shard := outboxShardForEvent(ev.ID, limit)
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Insert first so an already-durable duplicate succeeds even at capacity; the
	// row and the reservation are committed together or rolled back together.
	tag, err := tx.Exec(ctx, `INSERT INTO spend_event_outbox (id, payload_json, gauge_shard) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`, ev.ID, payload, shard)
	if err != nil {
		return fmt.Errorf("persist bounded spend event: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	var pending int64
	if err := tx.QueryRow(ctx, reserveSpendOutboxCapacitySQL, shard, limit).Scan(&pending); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Rolling back removes the just-inserted row, preserving the bound.
			return ErrSpendOutboxCapacity
		}
		return fmt.Errorf("reserve spend outbox capacity: %w", err)
	}
	return tx.Commit(ctx)
}

func (p *PostgresRepository) ClaimSpendEvents(ctx context.Context, limit int, lease time.Duration) ([]domain.SpendEvent, error) {
	if limit <= 0 {
		limit = 100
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
			SELECT id FROM spend_event_outbox
			WHERE (status = 'pending' AND next_attempt_at <= NOW())
			   OR (status = 'processing' AND locked_at < NOW() - ($2 * INTERVAL '1 second'))
			ORDER BY created_at
			LIMIT $1 FOR UPDATE SKIP LOCKED
		)
		UPDATE spend_event_outbox o SET status='processing', locked_at=NOW(), attempt_count=o.attempt_count+1, updated_at=NOW()
		FROM candidates c WHERE o.id=c.id RETURNING o.id, o.payload_json, o.attempt_count`, limit, lease.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []domain.SpendEvent
	type poisonedRow struct {
		id  string
		err error
	}
	var poisoned []poisonedRow
	for rows.Next() {
		var id string
		var raw []byte
		var attempt int
		if err := rows.Scan(&id, &raw, &attempt); err != nil {
			return nil, err
		}
		var ev domain.SpendEvent
		if err := json.Unmarshal(raw, &ev); err != nil {
			// Quarantine only the corrupt row; healthy co-claimed rows must still drain.
			poisoned = append(poisoned, poisonedRow{id: id, err: err})
			continue
		}
		ev.OutboxAttempt = attempt
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for _, row := range poisoned {
		message := "corrupt payload_json: " + row.err.Error()
		if _, err := tx.Exec(ctx, `
			WITH released AS (
				UPDATE spend_event_outbox
				SET status = 'dead_letter', locked_at = NULL, last_error = $2, updated_at = NOW()
				WHERE id = $1 AND status IN ('pending', 'processing')
				RETURNING gauge_shard
			),
			agg AS (
				SELECT gauge_shard, COUNT(*) AS cnt
				FROM released
				GROUP BY gauge_shard
				ORDER BY gauge_shard
			)
			UPDATE outbox_capacity_gauges g
			SET pending_count = GREATEST(g.pending_count - agg.cnt, 0),
			    updated_at = NOW()
			FROM agg
			WHERE g.outbox_name = 'spend'
			  AND g.shard_id = agg.gauge_shard`, row.id, message); err != nil {
			return nil, fmt.Errorf("quarantine corrupt spend outbox row: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	for range poisoned {
		p.notifySpendOutboxPoison()
	}
	return events, nil
}

func (p *PostgresRepository) MarkSpendEventDelivered(ctx context.Context, id string) error {
	return p.MarkSpendEventsDelivered(ctx, []string{id})
}

func (p *PostgresRepository) MarkSpendEventsDelivered(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	if _, err := p.pool.Exec(ctx, `
		WITH released AS (
			UPDATE spend_event_outbox
			SET status = 'delivered', locked_at = NULL, last_error = NULL, updated_at = NOW()
			WHERE id = ANY($1) AND status IN ('pending', 'processing')
			RETURNING gauge_shard
		),
		agg AS (
			SELECT gauge_shard, COUNT(*) AS cnt
			FROM released
			GROUP BY gauge_shard
			ORDER BY gauge_shard
		)
		UPDATE outbox_capacity_gauges g
		SET pending_count = GREATEST(g.pending_count - agg.cnt, 0),
		    updated_at = NOW()
		FROM agg
		WHERE g.outbox_name = 'spend'
		  AND g.shard_id = agg.gauge_shard`, ids); err != nil {
		return fmt.Errorf("mark spend events delivered: %w", err)
	}
	return nil
}

func (p *PostgresRepository) CountPendingSpendEvents(ctx context.Context) (int64, error) {
	var count int64
	if err := p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM spend_event_outbox WHERE status IN ('pending', 'processing')`).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// ReconcileSpendOutboxCapacity rewrites all 16 durable gauge shards from the
// authoritative outbox row counts so restart/drift cannot leave admission skewed.
func (p *PostgresRepository) ReconcileSpendOutboxCapacity(ctx context.Context) (int64, error) {
	if p.pool == nil {
		return 0, errPostgresPoolUninitialized
	}
	var total int64
	if err := p.pool.QueryRow(ctx, `
		WITH counts AS (
			SELECT gauge_shard AS shard_id, COUNT(*)::BIGINT AS cnt
			FROM spend_event_outbox
			WHERE status IN ('pending', 'processing')
			GROUP BY gauge_shard
		),
		upserted AS (
			INSERT INTO outbox_capacity_gauges (outbox_name, shard_id, pending_count, updated_at)
			SELECT 'spend', s.shard_id::SMALLINT, COALESCE(c.cnt, 0), NOW()
			FROM generate_series(0, 15) AS s(shard_id)
			LEFT JOIN counts c ON c.shard_id = s.shard_id
			ORDER BY s.shard_id
			ON CONFLICT (outbox_name, shard_id) DO UPDATE
			SET pending_count = EXCLUDED.pending_count,
			    updated_at = NOW()
			RETURNING pending_count
		)
		SELECT COALESCE(SUM(pending_count), 0) FROM upserted`).Scan(&total); err != nil {
		return 0, fmt.Errorf("reconcile spend outbox capacity: %w", err)
	}
	return total, nil
}

func (p *PostgresRepository) PruneDeliveredSpendEvents(ctx context.Context, olderThan time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 1000
	}
	tag, err := p.pool.Exec(ctx, `
		DELETE FROM spend_event_outbox
		WHERE id IN (
			SELECT id FROM spend_event_outbox
			WHERE status = 'delivered' AND updated_at < $1
			ORDER BY updated_at ASC
			LIMIT $2
		)`, olderThan.UTC(), limit)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (p *PostgresRepository) RetrySpendEvent(ctx context.Context, id string, cause error, retryAt time.Time, maxAttempts int) error {
	message := ""
	if cause != nil {
		message = cause.Error()
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var status string
	var shard int16
	err = tx.QueryRow(ctx, `UPDATE spend_event_outbox
		SET status=CASE WHEN attempt_count >= $4 THEN 'dead_letter' ELSE 'pending' END,
		    next_attempt_at=$3, locked_at=NULL, last_error=$2, updated_at=NOW()
		WHERE id=$1 AND status IN ('pending', 'processing')
		RETURNING status, gauge_shard`, id, message, retryAt, maxAttempts).Scan(&status, &shard)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if status == "dead_letter" {
		if _, err := tx.Exec(ctx, releaseSpendOutboxShardCapacitySQL, shard, int64(1)); err != nil {
			return fmt.Errorf("release dead-lettered spend outbox capacity: %w", err)
		}
	}
	return tx.Commit(ctx)
}

type spendDelta struct {
	id         string
	costMicros int64
}

func sortedSpendDeltas(m map[string]int64) []spendDelta {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k, v := range m {
		if k != "" && v > 0 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]spendDelta, 0, len(keys))
	for _, k := range keys {
		out = append(out, spendDelta{id: k, costMicros: m[k]})
	}
	return out
}

const spendLogInsertSQL = `
	INSERT INTO spend_logs (
		id, request_id, trace_id, org_id, team_id, user_id, virtual_key_id,
		project_id, end_user_id, tags, session_id, model_access_group_ids, matched_quota_policy_ids,
		endpoint, modality, modality_units, requested_model, resolved_model, provider, deployment_id,
		prompt_tokens, completion_tokens, cached_tokens, reasoning_tokens, total_tokens,
		cost_micros, pricing_version, pricing_status, pricing_provenance_source,
		latency_ms, ttft_ms, status_code, is_stream, cache_hit, fallback_attempted, retry_count, created_at
	) VALUES (
		$1,$2,$3,$4,NULLIF($5,''),NULLIF($6,''),NULLIF($7,''),
		COALESCE(NULLIF($8,''), (SELECT project_id FROM virtual_keys WHERE id = NULLIF($7,''))),
		NULLIF($9,''),$10,NULLIF($11,''),$12,$13,
		$14,$15,$16,$17,$18,$19,NULLIF($20,''),
		$21,$22,$23,$24,$25,
		$26,$27,$28,$29,
		$30,$31,$32,$33,$34,$35,$36,$37
	)
	ON CONFLICT (id) DO NOTHING
	RETURNING org_id, COALESCE(team_id, ''), COALESCE(user_id, ''), COALESCE(virtual_key_id, ''),
		COALESCE(project_id, ''), model_access_group_ids, matched_quota_policy_ids, cost_micros`

func spendLogInsertArgs(ev domain.SpendEvent, nowFallback time.Time) []any {
	id := ev.ID
	if id == "" {
		id = uuid.NewString()
	}
	pv := ev.PricingVersion
	if pv <= 0 {
		pv = 1
	}
	pricingStatus := string(ev.PricingStatus)
	if pricingStatus == "" {
		pricingStatus = string(domain.PricingStatusUnrecorded)
	}
	orgID := ev.OrgID
	if orgID == "" {
		orgID = "00000000-0000-0000-0000-000000000000"
	}
	modality := string(ev.Modality)
	if modality == "" {
		modality = string(domain.ModalityChat)
	}
	modUnitsJSON, _ := json.Marshal(ev.ModalityUnits)
	if len(ev.ModalityUnits) == 0 {
		modUnitsJSON = []byte("{}")
	}
	evTags := ev.Tags
	if evTags == nil {
		evTags = []string{}
	}
	evMAGs := ev.ModelAccessGroupIDs
	if evMAGs == nil {
		evMAGs = []string{}
	}
	evPolicyIDs := ev.MatchedQuotaPolicyIDs
	if evPolicyIDs == nil {
		evPolicyIDs = []string{}
	}
	createdAt := ev.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = nowFallback
	}
	return []any{
		id, ev.RequestID, ev.TraceID, orgID, ev.TeamID, ev.UserID, ev.VirtualKeyID,
		ev.ProjectID, ev.EndUserID, evTags, ev.SessionID, evMAGs, evPolicyIDs,
		ev.Endpoint, modality, modUnitsJSON, ev.RequestedModel, ev.ResolvedModel, string(ev.Provider), ev.DeploymentID,
		ev.Usage.PromptTokens, ev.Usage.CompletionTokens, ev.Usage.CachedPromptTokens, ev.Usage.ReasoningTokens, ev.Usage.TotalTokens,
		ev.CostMicros, pv, pricingStatus, ev.PricingProvenanceSource,
		ev.LatencyMs, ev.TTFTMs, ev.StatusCode, ev.IsStream, ev.CacheHit, ev.FallbackAttempted, ev.RetryCount, createdAt,
	}
}

type teamMemberSpendKey struct {
	teamID string
	userID string
}

type orgTupleSpendKey struct {
	orgID string
	id    string
}

type budgetWindowSpendKey struct {
	orgID     string
	scopeType domain.QuotaScopeType
	scopeID   string
}

type spendBatchAggregates struct {
	orgTotals     map[string]int64
	teamTotals    map[string]int64
	userTotals    map[string]int64
	keyTotals     map[string]int64
	projectTotals map[string]int64
	memberTotals  map[teamMemberSpendKey]int64
	endUserTotals map[orgTupleSpendKey]int64
	tagTotals     map[orgTupleSpendKey]int64
	magTotals     map[string]int64
	policyTotals  map[string]int64
	bwTotals      map[budgetWindowSpendKey]int64
}

func newSpendBatchAggregates() *spendBatchAggregates {
	return &spendBatchAggregates{
		orgTotals:     make(map[string]int64),
		teamTotals:    make(map[string]int64),
		userTotals:    make(map[string]int64),
		keyTotals:     make(map[string]int64),
		projectTotals: make(map[string]int64),
		memberTotals:  make(map[teamMemberSpendKey]int64),
		endUserTotals: make(map[orgTupleSpendKey]int64),
		tagTotals:     make(map[orgTupleSpendKey]int64),
		magTotals:     make(map[string]int64),
		policyTotals:  make(map[string]int64),
		bwTotals:      make(map[budgetWindowSpendKey]int64),
	}
}

func (a *spendBatchAggregates) add(ev domain.SpendEvent, orgID, teamID, userID, keyID, projectID string, magIDs, policyIDs []string, costMicros int64) {
	if costMicros <= 0 {
		return
	}
	if orgID != "" {
		a.orgTotals[orgID] += costMicros
		a.bwTotals[budgetWindowSpendKey{orgID: orgID, scopeType: domain.QuotaScopeOrg, scopeID: orgID}] += costMicros
	}
	if teamID != "" {
		a.teamTotals[teamID] += costMicros
		if orgID != "" {
			a.bwTotals[budgetWindowSpendKey{orgID: orgID, scopeType: domain.QuotaScopeTeam, scopeID: teamID}] += costMicros
		}
	}
	if userID != "" {
		a.userTotals[userID] += costMicros
		if orgID != "" {
			a.bwTotals[budgetWindowSpendKey{orgID: orgID, scopeType: domain.QuotaScopeUser, scopeID: userID}] += costMicros
		}
	}
	if keyID != "" {
		a.keyTotals[keyID] += costMicros
		if orgID != "" {
			a.bwTotals[budgetWindowSpendKey{orgID: orgID, scopeType: domain.QuotaScopeKey, scopeID: keyID}] += costMicros
		}
	}
	if projectID != "" {
		a.projectTotals[projectID] += costMicros
		if orgID != "" {
			a.bwTotals[budgetWindowSpendKey{orgID: orgID, scopeType: domain.QuotaScopeProject, scopeID: projectID}] += costMicros
		}
	}
	if teamID != "" && userID != "" {
		a.memberTotals[teamMemberSpendKey{teamID: teamID, userID: userID}] += costMicros
		if orgID != "" {
			a.bwTotals[budgetWindowSpendKey{orgID: orgID, scopeType: domain.QuotaScopeTeamMember, scopeID: teamID + ":" + userID}] += costMicros
		}
	}
	if orgID != "" && ev.EndUserID != "" {
		a.endUserTotals[orgTupleSpendKey{orgID: orgID, id: ev.EndUserID}] += costMicros
		a.bwTotals[budgetWindowSpendKey{orgID: orgID, scopeType: domain.QuotaScopeEndUser, scopeID: ev.EndUserID}] += costMicros
	}
	for _, tagName := range ev.Tags {
		tagName = strings.TrimSpace(tagName)
		if tagName == "" || orgID == "" {
			continue
		}
		a.tagTotals[orgTupleSpendKey{orgID: orgID, id: tagName}] += costMicros
		a.bwTotals[budgetWindowSpendKey{orgID: orgID, scopeType: domain.QuotaScopeTag, scopeID: tagName}] += costMicros
	}
	seenMAGs := make(map[string]struct{}, len(magIDs))
	for _, magID := range magIDs {
		magID = strings.TrimSpace(magID)
		if magID == "" {
			continue
		}
		if _, dup := seenMAGs[magID]; dup {
			continue
		}
		seenMAGs[magID] = struct{}{}
		a.magTotals[magID] += costMicros
		if orgID != "" {
			a.bwTotals[budgetWindowSpendKey{orgID: orgID, scopeType: domain.QuotaScopeModelAccessGroup, scopeID: magID}] += costMicros
		}
	}
	seenPolicies := make(map[string]struct{}, len(policyIDs))
	for _, qpID := range policyIDs {
		qpID = strings.TrimSpace(qpID)
		if qpID == "" {
			continue
		}
		if _, dup := seenPolicies[qpID]; dup {
			continue
		}
		seenPolicies[qpID] = struct{}{}
		a.policyTotals[qpID] += costMicros
	}
}

func (p *PostgresRepository) RecordSpendBatch(ctx context.Context, events []domain.SpendEvent) error {
	if len(events) == 0 {
		return nil
	}
	if p.pool == nil {
		return errPostgresPoolUninitialized
	}
	nowFallback := time.Now().UTC()

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin spend batch tx: %w", err)
	}
	agg, fastErr := p.insertSpendEventsBulk(ctx, tx, events, nowFallback)
	if fastErr == nil {
		fastErr = p.applySpendAggregates(ctx, tx, agg)
	}
	if fastErr == nil {
		if err := tx.Commit(ctx); err == nil {
			return nil
		}
	}
	_ = tx.Rollback(ctx)

	// The bulk insert is all-or-nothing. Replay event-by-event so one malformed
	// row cannot dead-letter healthy co-batched spend events.
	fallbackTx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin spend fallback tx: %w", err)
	}
	defer func() { _ = fallbackTx.Rollback(ctx) }()
	agg, quarantined, err := p.insertSpendEventsIsolated(ctx, fallbackTx, events, nowFallback)
	if err != nil {
		return err
	}
	if err := p.applySpendAggregates(ctx, fallbackTx, agg); err != nil {
		return err
	}
	if err := fallbackTx.Commit(ctx); err != nil {
		return fmt.Errorf("commit spend fallback batch: %w", err)
	}
	for i := 0; i < quarantined; i++ {
		p.notifySpendOutboxPoison()
	}
	return nil
}

func (p *PostgresRepository) insertSpendEventsBulk(ctx context.Context, tx pgx.Tx, events []domain.SpendEvent, nowFallback time.Time) (*spendBatchAggregates, error) {
	agg := newSpendBatchAggregates()
	batch := &pgx.Batch{}
	for _, ev := range events {
		batch.Queue(spendLogInsertSQL, spendLogInsertArgs(ev, nowFallback)...)
	}
	br := tx.SendBatch(ctx, batch)
	for i := range events {
		var orgID, teamID, userID, keyID, projectID string
		var magIDs, policyIDs []string
		var costMicros int64
		err := br.QueryRow().Scan(&orgID, &teamID, &userID, &keyID, &projectID, &magIDs, &policyIDs, &costMicros)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			_ = br.Close()
			return nil, fmt.Errorf("execute spend batch: %w", err)
		}
		agg.add(events[i], orgID, teamID, userID, keyID, projectID, magIDs, policyIDs, costMicros)
	}
	if err := br.Close(); err != nil {
		return nil, fmt.Errorf("close spend batch: %w", err)
	}
	return agg, nil
}

func (p *PostgresRepository) insertSpendEventsIsolated(ctx context.Context, tx pgx.Tx, events []domain.SpendEvent, nowFallback time.Time) (*spendBatchAggregates, int, error) {
	agg := newSpendBatchAggregates()
	quarantined := 0
	for i, ev := range events {
		savepoint := fmt.Sprintf("sp_spend_%d", i)
		if _, err := tx.Exec(ctx, "SAVEPOINT "+savepoint); err != nil {
			return nil, 0, fmt.Errorf("begin spend savepoint: %w", err)
		}
		var orgID, teamID, userID, keyID, projectID string
		var magIDs, policyIDs []string
		var costMicros int64
		err := tx.QueryRow(ctx, spendLogInsertSQL, spendLogInsertArgs(ev, nowFallback)...).Scan(
			&orgID, &teamID, &userID, &keyID, &projectID, &magIDs, &policyIDs, &costMicros,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			if _, releaseErr := tx.Exec(ctx, "RELEASE SAVEPOINT "+savepoint); releaseErr != nil {
				return nil, 0, fmt.Errorf("release spend savepoint: %w", releaseErr)
			}
			continue
		}
		if err != nil {
			if _, rollbackErr := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT "+savepoint); rollbackErr != nil {
				return nil, 0, fmt.Errorf("roll back spend savepoint: %w", rollbackErr)
			}
			if quarantineErr := p.quarantineSpendEvent(ctx, tx, ev, err); quarantineErr != nil {
				return nil, 0, quarantineErr
			}
			quarantined++
			continue
		}
		if _, err := tx.Exec(ctx, "RELEASE SAVEPOINT "+savepoint); err != nil {
			return nil, 0, fmt.Errorf("release spend savepoint: %w", err)
		}
		agg.add(ev, orgID, teamID, userID, keyID, projectID, magIDs, policyIDs, costMicros)
	}
	return agg, quarantined, nil
}

func (p *PostgresRepository) quarantineSpendEvent(ctx context.Context, tx pgx.Tx, ev domain.SpendEvent, cause error) error {
	if strings.TrimSpace(ev.ID) == "" {
		return nil
	}
	message := "quarantine spend event: " + cause.Error()
	if _, err := tx.Exec(ctx, `
		WITH released AS (
			UPDATE spend_event_outbox
			SET status = 'dead_letter', locked_at = NULL, last_error = $2, updated_at = NOW()
			WHERE id = $1 AND status IN ('pending', 'processing')
			RETURNING gauge_shard
		),
		agg AS (
			SELECT gauge_shard, COUNT(*) AS cnt
			FROM released
			GROUP BY gauge_shard
			ORDER BY gauge_shard
		)
		UPDATE outbox_capacity_gauges g
		SET pending_count = GREATEST(g.pending_count - agg.cnt, 0),
		    updated_at = NOW()
		FROM agg
		WHERE g.outbox_name = 'spend'
		  AND g.shard_id = agg.gauge_shard`, ev.ID, message); err != nil {
		return fmt.Errorf("quarantine spend event %s: %w", ev.ID, err)
	}
	return nil
}

func (p *PostgresRepository) applySpendAggregates(ctx context.Context, tx pgx.Tx, a *spendBatchAggregates) error {
	// Pre-aggregated updates in deterministic ID order prevent row-lock contention and deadlocks.
	updateBatch := &pgx.Batch{}
	updateCount := 0
	for _, d := range sortedSpendDeltas(a.orgTotals) {
		updateBatch.Queue(`UPDATE organizations SET spent_micros = spent_micros + $2, updated_at = NOW() WHERE id = $1`, d.id, d.costMicros)
		updateCount++
	}
	for _, d := range sortedSpendDeltas(a.teamTotals) {
		updateBatch.Queue(`UPDATE teams SET spent_micros = spent_micros + $2, updated_at = NOW() WHERE id = $1`, d.id, d.costMicros)
		updateCount++
	}
	for _, d := range sortedSpendDeltas(a.userTotals) {
		updateBatch.Queue(`UPDATE users SET spent_micros = spent_micros + $2, updated_at = NOW() WHERE id = $1`, d.id, d.costMicros)
		updateCount++
	}
	for _, d := range sortedSpendDeltas(a.keyTotals) {
		updateBatch.Queue(`UPDATE virtual_keys SET spent_micros = spent_micros + $2, updated_at = NOW() WHERE id = $1`, d.id, d.costMicros)
		updateCount++
	}
	for _, d := range sortedSpendDeltas(a.projectTotals) {
		updateBatch.Queue(`UPDATE projects SET spent_micros = spent_micros + $2, updated_at = NOW() WHERE id = $1`, d.id, d.costMicros)
		updateCount++
	}
	if len(a.memberTotals) > 0 {
		mKeys := make([]teamMemberSpendKey, 0, len(a.memberTotals))
		for k := range a.memberTotals {
			mKeys = append(mKeys, k)
		}
		sort.Slice(mKeys, func(i, j int) bool {
			if mKeys[i].teamID != mKeys[j].teamID {
				return mKeys[i].teamID < mKeys[j].teamID
			}
			return mKeys[i].userID < mKeys[j].userID
		})
		for _, k := range mKeys {
			updateBatch.Queue(
				`UPDATE team_memberships SET spent_micros = spent_micros + $3, updated_at = NOW() WHERE team_id = $1 AND user_id = $2`,
				k.teamID, k.userID, a.memberTotals[k],
			)
			updateCount++
		}
	}
	if len(a.endUserTotals) > 0 {
		euKeys := make([]orgTupleSpendKey, 0, len(a.endUserTotals))
		for k := range a.endUserTotals {
			euKeys = append(euKeys, k)
		}
		sort.Slice(euKeys, func(i, j int) bool {
			if euKeys[i].orgID != euKeys[j].orgID {
				return euKeys[i].orgID < euKeys[j].orgID
			}
			return euKeys[i].id < euKeys[j].id
		})
		for _, k := range euKeys {
			updateBatch.Queue(
				`UPDATE end_users SET spent_micros = spent_micros + $3, updated_at = NOW() WHERE org_id = $1 AND end_user_id = $2`,
				k.orgID, k.id, a.endUserTotals[k],
			)
			updateCount++
		}
	}
	if len(a.tagTotals) > 0 {
		tKeys := make([]orgTupleSpendKey, 0, len(a.tagTotals))
		for k := range a.tagTotals {
			tKeys = append(tKeys, k)
		}
		sort.Slice(tKeys, func(i, j int) bool {
			if tKeys[i].orgID != tKeys[j].orgID {
				return tKeys[i].orgID < tKeys[j].orgID
			}
			return tKeys[i].id < tKeys[j].id
		})
		for _, k := range tKeys {
			updateBatch.Queue(
				`UPDATE tags SET spent_micros = spent_micros + $3, updated_at = NOW() WHERE org_id = $1 AND tag = $2`,
				k.orgID, k.id, a.tagTotals[k],
			)
			updateCount++
		}
	}
	for _, d := range sortedSpendDeltas(a.magTotals) {
		updateBatch.Queue(`UPDATE model_access_groups SET spent_micros = spent_micros + $2, updated_at = NOW() WHERE id = $1`, d.id, d.costMicros)
		updateCount++
	}
	for _, d := range sortedSpendDeltas(a.policyTotals) {
		updateBatch.Queue(`UPDATE quota_policies SET spent_micros = spent_micros + $2, updated_at = NOW() WHERE id = $1`, d.id, d.costMicros)
		updateCount++
	}
	if len(a.bwTotals) > 0 {
		bwKeys := make([]budgetWindowSpendKey, 0, len(a.bwTotals))
		for k := range a.bwTotals {
			bwKeys = append(bwKeys, k)
		}
		sort.Slice(bwKeys, func(i, j int) bool {
			if bwKeys[i].orgID != bwKeys[j].orgID {
				return bwKeys[i].orgID < bwKeys[j].orgID
			}
			if bwKeys[i].scopeType != bwKeys[j].scopeType {
				return bwKeys[i].scopeType < bwKeys[j].scopeType
			}
			return bwKeys[i].scopeID < bwKeys[j].scopeID
		})
		for _, k := range bwKeys {
			updateBatch.Queue(
				`UPDATE budget_window_limits SET spent_micros = spent_micros + $4, updated_at = NOW() WHERE org_id = $1 AND scope_type = $2 AND scope_id = $3 AND window_type <> 'rolling_24h'`,
				k.orgID, string(k.scopeType), k.scopeID, a.bwTotals[k],
			)
			updateCount++
		}
	}
	if updateCount > 0 {
		ubr := tx.SendBatch(ctx, updateBatch)
		for i := 0; i < updateCount; i++ {
			if _, err := ubr.Exec(); err != nil {
				_ = ubr.Close()
				return fmt.Errorf("update aggregated spend: %w", err)
			}
		}
		if err := ubr.Close(); err != nil {
			return fmt.Errorf("close aggregated spend batch: %w", err)
		}
	}
	return nil
}

// spendSummaryWhereClause builds the parameterized org/team/time predicate for
// bounded spend summaries.
func spendSummaryWhereClause(orgID, teamID string, window SpendSummaryWindow) (string, []any) {
	parts := make([]string, 0, 4)
	args := make([]any, 0, 4)
	if orgID != "" {
		parts = append(parts, fmt.Sprintf("org_id = $%d", len(args)+1))
		args = append(args, orgID)
	}
	if teamID != "" {
		parts = append(parts, fmt.Sprintf("team_id = $%d", len(args)+1))
		args = append(args, teamID)
	}
	parts = append(parts, fmt.Sprintf("created_at >= $%d", len(args)+1))
	args = append(args, window.Start)
	parts = append(parts, fmt.Sprintf("created_at <= $%d", len(args)+1))
	args = append(args, window.End)
	return "WHERE " + strings.Join(parts, " AND "), args
}

// applySpendBreakdownRows folds grouped spend rows into the summary maps.
func applySpendBreakdownRows(rows pgx.Rows, sum *SpendSummary) error {
	for rows.Next() {
		var prov, model, teamID, vkID, userID string
		var grp int
		var cost int64
		if err := rows.Scan(&prov, &model, &teamID, &vkID, &userID, &grp, &cost); err != nil {
			return err
		}
		switch grp {
		case 15: // 0b01111 -> provider
			sum.SpendByProvider[prov] = cost
		case 23: // 0b10111 -> resolved_model
			sum.SpendByModel[model] = cost
		case 27: // 0b11011 -> team_id
			if teamID != "" {
				sum.SpendByTeam[teamID] = cost
			}
		case 29: // 0b11101 -> virtual_key_id
			if vkID != "" {
				sum.SpendByVirtualKey[vkID] = cost
			}
		case 30: // 0b11110 -> user_id
			if userID != "" {
				sum.SpendByUser[userID] = cost
			}
		}
	}
	return rows.Err()
}

func (p *PostgresRepository) GetSpendSummary(ctx context.Context, orgID string, windows ...SpendSummaryWindow) (*SpendSummary, error) {
	if p.pool == nil {
		return nil, errPostgresPoolUninitialized
	}
	now := time.Now().UTC()
	window, err := NormalizeSpendSummaryWindow(firstSpendSummaryWindow(windows), DefaultMaxSpendSummaryWindowDays, now)
	if err != nil {
		return nil, err
	}
	sum := &SpendSummary{
		SpendByProvider:   make(map[string]int64),
		SpendByModel:      make(map[string]int64),
		SpendByTeam:       make(map[string]int64),
		SpendByUser:       make(map[string]int64),
		SpendByVirtualKey: make(map[string]int64),
	}
	whereClause, args := spendSummaryWhereClause(orgID, "", window)

	qTotals := `SELECT COUNT(*), COALESCE(SUM(total_tokens), 0), COALESCE(SUM(cost_micros), 0),
		COUNT(*) FILTER (WHERE NOT cache_hit AND pricing_status IN ('unknown', 'unrecorded')),
		COALESCE(SUM(total_tokens) FILTER (WHERE NOT cache_hit AND pricing_status IN ('unknown', 'unrecorded')), 0),
		COUNT(*) FILTER (WHERE NOT cache_hit AND pricing_status = 'unknown'),
		COUNT(*) FILTER (WHERE NOT cache_hit AND pricing_status = 'unrecorded')
		FROM spend_logs ` + whereClause
	var unpricedUnknown, unpricedUnrecorded int64
	if err := p.pool.QueryRow(ctx, qTotals, args...).Scan(
		&sum.TotalRequests, &sum.TotalTokens, &sum.TotalCostMicros,
		&sum.UnpricedRequests, &sum.UnpricedTokens,
		&unpricedUnknown, &unpricedUnrecorded,
	); err != nil {
		return nil, fmt.Errorf("spend summary totals: %w", err)
	}
	if unpricedUnknown > 0 || unpricedUnrecorded > 0 {
		sum.UnpricedByReason = make(map[string]int64)
		if unpricedUnknown > 0 {
			sum.UnpricedByReason["unverified_pricing"] = unpricedUnknown
		}
		if unpricedUnrecorded > 0 {
			sum.UnpricedByReason["no_catalog_match"] = unpricedUnrecorded
		}
	}
	sum.TotalCostUSD = float64(sum.TotalCostMicros) / 1_000_000.0

	qBreakdown := `
		SELECT
			COALESCE(provider, ''),
			COALESCE(resolved_model, ''),
			COALESCE(team_id, ''),
			COALESCE(virtual_key_id, ''),
			COALESCE(user_id, ''),
			GROUPING(provider, resolved_model, team_id, virtual_key_id, user_id),
			COALESCE(SUM(cost_micros), 0)
		FROM spend_logs ` + whereClause + `
		GROUP BY GROUPING SETS (
			(provider),
			(resolved_model),
			(team_id),
			(virtual_key_id),
			(user_id)
		)`
	rows, err := p.pool.Query(ctx, qBreakdown, args...)
	if err != nil {
		return nil, fmt.Errorf("spend summary breakdown: %w", err)
	}
	defer rows.Close()
	if err := applySpendBreakdownRows(rows, sum); err != nil {
		return nil, fmt.Errorf("spend summary breakdown iteration: %w", err)
	}
	return sum, nil
}

func (p *PostgresRepository) ListSpendLogs(ctx context.Context, orgID string, limit int) ([]domain.SpendEvent, error) {
	if p.pool == nil {
		return nil, errPostgresPoolUninitialized
	}
	if limit <= 0 {
		limit = 100
	}
	var q string
	var args []any
	if orgID != "" {
		q = `
			SELECT id, request_id, trace_id, org_id, COALESCE(team_id, ''), COALESCE(user_id, ''), COALESCE(virtual_key_id, ''),
				COALESCE(project_id, ''), COALESCE(end_user_id, ''), tags, COALESCE(session_id, ''),
				model_access_group_ids, matched_quota_policy_ids,
				endpoint, requested_model, resolved_model, provider,
				prompt_tokens, completion_tokens, cached_tokens, reasoning_tokens, total_tokens,
				cost_micros, pricing_version, latency_ms, ttft_ms, status_code, is_stream, cache_hit, fallback_attempted, retry_count, created_at
			FROM spend_logs WHERE org_id = $1 ORDER BY created_at DESC LIMIT $2`
		args = []any{orgID, limit}
	} else {
		q = `
			SELECT id, request_id, trace_id, org_id, COALESCE(team_id, ''), COALESCE(user_id, ''), COALESCE(virtual_key_id, ''),
				COALESCE(project_id, ''), COALESCE(end_user_id, ''), tags, COALESCE(session_id, ''),
				model_access_group_ids, matched_quota_policy_ids,
				endpoint, requested_model, resolved_model, provider,
				prompt_tokens, completion_tokens, cached_tokens, reasoning_tokens, total_tokens,
				cost_micros, pricing_version, latency_ms, ttft_ms, status_code, is_stream, cache_hit, fallback_attempted, retry_count, created_at
			FROM spend_logs ORDER BY created_at DESC LIMIT $1`
		args = []any{limit}
	}

	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list spend logs: %w", err)
	}
	defer rows.Close()

	var out []domain.SpendEvent
	for rows.Next() {
		var ev domain.SpendEvent
		var prov string
		if err := rows.Scan(
			&ev.ID, &ev.RequestID, &ev.TraceID, &ev.OrgID, &ev.TeamID, &ev.UserID, &ev.VirtualKeyID,
			&ev.ProjectID, &ev.EndUserID, &ev.Tags, &ev.SessionID,
			&ev.ModelAccessGroupIDs, &ev.MatchedQuotaPolicyIDs,
			&ev.Endpoint, &ev.RequestedModel, &ev.ResolvedModel, &prov,
			&ev.Usage.PromptTokens, &ev.Usage.CompletionTokens, &ev.Usage.CachedPromptTokens, &ev.Usage.ReasoningTokens, &ev.Usage.TotalTokens,
			&ev.CostMicros, &ev.PricingVersion, &ev.LatencyMs, &ev.TTFTMs, &ev.StatusCode, &ev.IsStream, &ev.CacheHit, &ev.FallbackAttempted, &ev.RetryCount, &ev.CreatedAt,
		); err != nil {
			return nil, err
		}
		ev.Provider = domain.ProviderType(prov)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (p *PostgresRepository) GetTeamSpendSummary(ctx context.Context, orgID, teamID string, windows ...SpendSummaryWindow) (*SpendSummary, error) {
	if p.pool == nil {
		return nil, errPostgresPoolUninitialized
	}
	now := time.Now().UTC()
	window, err := NormalizeSpendSummaryWindow(firstSpendSummaryWindow(windows), DefaultMaxSpendSummaryWindowDays, now)
	if err != nil {
		return nil, err
	}
	sum := &SpendSummary{
		SpendByProvider:   make(map[string]int64),
		SpendByModel:      make(map[string]int64),
		SpendByTeam:       make(map[string]int64),
		SpendByUser:       make(map[string]int64),
		SpendByVirtualKey: make(map[string]int64),
	}
	whereClause, args := spendSummaryWhereClause(orgID, teamID, window)

	qTotals := `SELECT COUNT(*), COALESCE(SUM(total_tokens), 0), COALESCE(SUM(cost_micros), 0),
		COUNT(*) FILTER (WHERE NOT cache_hit AND pricing_status IN ('unknown', 'unrecorded')),
		COALESCE(SUM(total_tokens) FILTER (WHERE NOT cache_hit AND pricing_status IN ('unknown', 'unrecorded')), 0),
		COUNT(*) FILTER (WHERE NOT cache_hit AND pricing_status = 'unknown'),
		COUNT(*) FILTER (WHERE NOT cache_hit AND pricing_status = 'unrecorded')
		FROM spend_logs ` + whereClause
	var unpricedUnknown, unpricedUnrecorded int64
	if err := p.pool.QueryRow(ctx, qTotals, args...).Scan(
		&sum.TotalRequests, &sum.TotalTokens, &sum.TotalCostMicros,
		&sum.UnpricedRequests, &sum.UnpricedTokens,
		&unpricedUnknown, &unpricedUnrecorded,
	); err != nil {
		return nil, fmt.Errorf("team spend summary totals: %w", err)
	}
	if unpricedUnknown > 0 || unpricedUnrecorded > 0 {
		sum.UnpricedByReason = make(map[string]int64)
		if unpricedUnknown > 0 {
			sum.UnpricedByReason["unverified_pricing"] = unpricedUnknown
		}
		if unpricedUnrecorded > 0 {
			sum.UnpricedByReason["no_catalog_match"] = unpricedUnrecorded
		}
	}
	sum.TotalCostUSD = float64(sum.TotalCostMicros) / 1_000_000.0

	qBreakdown := `
		SELECT
			COALESCE(provider, ''),
			COALESCE(resolved_model, ''),
			COALESCE(team_id, ''),
			COALESCE(virtual_key_id, ''),
			COALESCE(user_id, ''),
			GROUPING(provider, resolved_model, team_id, virtual_key_id, user_id),
			COALESCE(SUM(cost_micros), 0)
		FROM spend_logs ` + whereClause + `
		GROUP BY GROUPING SETS (
			(provider),
			(resolved_model),
			(team_id),
			(virtual_key_id),
			(user_id)
		)`
	rows, err := p.pool.Query(ctx, qBreakdown, args...)
	if err != nil {
		return nil, fmt.Errorf("team spend summary breakdown: %w", err)
	}
	defer rows.Close()
	if err := applySpendBreakdownRows(rows, sum); err != nil {
		return nil, fmt.Errorf("team spend summary breakdown iteration: %w", err)
	}
	return sum, nil
}

func (p *PostgresRepository) ListTeamSpendLogs(ctx context.Context, orgID, teamID string, limit int) ([]domain.SpendEvent, error) {
	if p.pool == nil {
		return nil, errPostgresPoolUninitialized
	}
	if limit <= 0 {
		limit = 100
	}
	var q string
	var args []any
	if orgID != "" {
		q = `
			SELECT id, request_id, trace_id, org_id, COALESCE(team_id, ''), COALESCE(user_id, ''), COALESCE(virtual_key_id, ''), endpoint, requested_model, resolved_model, provider,
				prompt_tokens, completion_tokens, cached_tokens, reasoning_tokens, total_tokens,
				cost_micros, pricing_version, latency_ms, ttft_ms, status_code, is_stream, cache_hit, fallback_attempted, retry_count, created_at
			FROM spend_logs WHERE org_id = $1 AND team_id = $2 ORDER BY created_at DESC LIMIT $3`
		args = []any{orgID, teamID, limit}
	} else {
		q = `
			SELECT id, request_id, trace_id, org_id, COALESCE(team_id, ''), COALESCE(user_id, ''), COALESCE(virtual_key_id, ''), endpoint, requested_model, resolved_model, provider,
				prompt_tokens, completion_tokens, cached_tokens, reasoning_tokens, total_tokens,
				cost_micros, pricing_version, latency_ms, ttft_ms, status_code, is_stream, cache_hit, fallback_attempted, retry_count, created_at
			FROM spend_logs WHERE team_id = $1 ORDER BY created_at DESC LIMIT $2`
		args = []any{teamID, limit}
	}

	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list team spend logs: %w", err)
	}
	defer rows.Close()

	out := make([]domain.SpendEvent, 0)
	for rows.Next() {
		var ev domain.SpendEvent
		var prov string
		if err := rows.Scan(
			&ev.ID, &ev.RequestID, &ev.TraceID, &ev.OrgID, &ev.TeamID, &ev.UserID, &ev.VirtualKeyID, &ev.Endpoint, &ev.RequestedModel, &ev.ResolvedModel, &prov,
			&ev.Usage.PromptTokens, &ev.Usage.CompletionTokens, &ev.Usage.CachedPromptTokens, &ev.Usage.ReasoningTokens, &ev.Usage.TotalTokens,
			&ev.CostMicros, &ev.PricingVersion, &ev.LatencyMs, &ev.TTFTMs, &ev.StatusCode, &ev.IsStream, &ev.CacheHit, &ev.FallbackAttempted, &ev.RetryCount, &ev.CreatedAt,
		); err != nil {
			return nil, err
		}
		ev.Provider = domain.ProviderType(prov)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (p *PostgresRepository) ResetExpiredBudgets(ctx context.Context, now time.Time) (int, error) {
	res, err := p.ResetExpiredBudgetsWithIDs(ctx, now)
	return res.Total(), err
}

func (p *PostgresRepository) ResetExpiredBudgetsWithIDs(ctx context.Context, now time.Time) (BudgetResetResult, error) {
	if p.pool == nil {
		return BudgetResetResult{}, errPostgresPoolUninitialized
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return BudgetResetResult{}, fmt.Errorf("begin reset budgets tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var res BudgetResetResult
	queries := []struct {
		sql   string
		scope string
		dest  *[]string
	}{
		{
			sql: `UPDATE organizations
				SET spent_micros = 0,
				    budget_reset_at = CASE
				        WHEN budget_reset_period = 'daily' THEN budget_reset_at + INTERVAL '1 day'
				        WHEN budget_reset_period = 'monthly' THEN budget_reset_at + INTERVAL '1 month'
				        ELSE NULL
				    END,
				    updated_at = NOW()
				WHERE budget_reset_at IS NOT NULL AND budget_reset_at <= $1 AND budget_reset_period IN ('daily', 'monthly')
				RETURNING id, id`,
			scope: "org",
			dest:  &res.OrgIDs,
		},
		{
			sql: `UPDATE teams
				SET spent_micros = 0,
				    budget_reset_at = CASE
				        WHEN budget_reset_period = 'daily' THEN budget_reset_at + INTERVAL '1 day'
				        WHEN budget_reset_period = 'monthly' THEN budget_reset_at + INTERVAL '1 month'
				        ELSE NULL
				    END,
				    updated_at = NOW()
				WHERE budget_reset_at IS NOT NULL AND budget_reset_at <= $1 AND budget_reset_period IN ('daily', 'monthly')
				RETURNING id, org_id`,
			scope: "team",
			dest:  &res.TeamIDs,
		},
		{
			sql: `UPDATE users
				SET spent_micros = 0,
				    budget_reset_at = CASE
				        WHEN budget_reset_period = 'daily' THEN budget_reset_at + INTERVAL '1 day'
				        WHEN budget_reset_period = 'monthly' THEN budget_reset_at + INTERVAL '1 month'
				        ELSE NULL
				    END,
				    updated_at = NOW()
				WHERE budget_reset_at IS NOT NULL AND budget_reset_at <= $1 AND budget_reset_period IN ('daily', 'monthly')
				RETURNING id, org_id`,
			scope: "user",
			dest:  &res.UserIDs,
		},
		{
			sql: `UPDATE virtual_keys
				SET spent_micros = 0,
				    budget_reset_at = CASE
				        WHEN budget_reset_period = 'daily' THEN budget_reset_at + INTERVAL '1 day'
				        WHEN budget_reset_period = 'monthly' THEN budget_reset_at + INTERVAL '1 month'
				        ELSE NULL
				    END,
				    updated_at = NOW()
				WHERE budget_reset_at IS NOT NULL AND budget_reset_at <= $1 AND budget_reset_period IN ('daily', 'monthly')
				RETURNING id, org_id`,
			scope: "key",
			dest:  &res.VirtualKeyIDs,
		},
	}

	outboxBatch := &pgx.Batch{}
	outboxCount := 0
	for _, q := range queries {
		rows, err := tx.Query(ctx, q.sql, now)
		if err != nil {
			return BudgetResetResult{}, fmt.Errorf("reset expired budgets: %w", err)
		}
		for rows.Next() {
			var id, orgID string
			if err := rows.Scan(&id, &orgID); err != nil {
				rows.Close()
				return BudgetResetResult{}, fmt.Errorf("scan reset budget id: %w", err)
			}
			*q.dest = append(*q.dest, id)
			event := BudgetResetEvent{ID: uuid.NewString(), Scope: q.scope, EntityID: id, OrgID: orgID, ResetAt: now.UTC()}
			res.Events = append(res.Events, event)
			outboxBatch.Queue(`INSERT INTO budget_reset_outbox (id, scope, entity_id, org_id, reset_at) VALUES ($1,$2,$3,$4,$5)`, event.ID, event.Scope, event.EntityID, event.OrgID, event.ResetAt)
			outboxCount++
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return BudgetResetResult{}, fmt.Errorf("iterate reset budget ids: %w", err)
		}
		rows.Close()
	}

	if outboxCount > 0 {
		br := tx.SendBatch(ctx, outboxBatch)
		for i := 0; i < outboxCount; i++ {
			if _, err := br.Exec(); err != nil {
				_ = br.Close()
				return BudgetResetResult{}, fmt.Errorf("enqueue Redis budget reset: %w", err)
			}
		}
		if err := br.Close(); err != nil {
			return BudgetResetResult{}, fmt.Errorf("close budget reset outbox batch: %w", err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return BudgetResetResult{}, fmt.Errorf("commit reset budgets tx: %w", err)
	}

	return res, nil
}

// GetBudgetSpendEpochs returns the last committed reset for each requested scope.
func (p *PostgresRepository) GetBudgetSpendEpochs(ctx context.Context, orgID, keyID, teamID, userID string) (BudgetSpendEpochs, error) {
	if p.pool == nil {
		return BudgetSpendEpochs{}, errPostgresPoolUninitialized
	}
	const query = `
		SELECT COALESCE(MAX(epoch) FILTER (WHERE requested.scope = 'key'), 0),
		       COALESCE(MAX(epoch) FILTER (WHERE requested.scope = 'team'), 0),
		       COALESCE(MAX(epoch) FILTER (WHERE requested.scope = 'user'), 0),
		       COALESCE(MAX(epoch) FILTER (WHERE requested.scope = 'org'), 0)
		FROM (VALUES ('key', $2::text), ('team', $3::text), ('user', $4::text), ('org', $1::text)) AS requested(scope, entity_id)
		LEFT JOIN LATERAL (
		    SELECT FLOOR(EXTRACT(EPOCH FROM reset_at))::bigint AS epoch
		    FROM budget_reset_outbox
		    WHERE org_id = $1 AND scope = requested.scope AND entity_id = requested.entity_id
		    ORDER BY reset_at DESC LIMIT 1
		) AS latest ON true`
	var epochs BudgetSpendEpochs
	if err := p.pool.QueryRow(ctx, query, orgID, keyID, teamID, userID).Scan(&epochs.Key, &epochs.Team, &epochs.User, &epochs.Org); err != nil {
		return BudgetSpendEpochs{}, fmt.Errorf("read budget spend epochs: %w", err)
	}
	return epochs, nil
}

func (p *PostgresRepository) ListPendingBudgetResets(ctx context.Context, limit int) ([]BudgetResetEvent, error) {
	if limit <= 0 {
		limit = 250
	}
	rows, err := p.pool.Query(ctx, `SELECT id::text, scope, entity_id, org_id, reset_at FROM budget_reset_outbox WHERE delivered_at IS NULL ORDER BY created_at LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("list pending budget resets: %w", err)
	}
	defer rows.Close()
	var out []BudgetResetEvent
	for rows.Next() {
		var ev BudgetResetEvent
		if err := rows.Scan(&ev.ID, &ev.Scope, &ev.EntityID, &ev.OrgID, &ev.ResetAt); err != nil {
			return nil, fmt.Errorf("scan pending budget reset: %w", err)
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (p *PostgresRepository) MarkBudgetResetsDelivered(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := p.pool.Exec(ctx, `UPDATE budget_reset_outbox SET delivered_at = NOW() WHERE id::text = ANY($1) AND delivered_at IS NULL`, ids)
	if err != nil {
		return fmt.Errorf("mark budget resets delivered: %w", err)
	}
	return nil
}

// SetAuditLogObserver forwards audit log events recorded through PostgresRepository to fn.
func (p *PostgresRepository) SetAuditLogObserver(fn func(*domain.AuditLog) error) {
	p.auditObserverMu.Lock()
	p.auditObserver = fn
	p.auditObserverMu.Unlock()
}

func (p *PostgresRepository) RecordAuditLog(ctx context.Context, log *domain.AuditLog) error {
	if log.ID == "" {
		log.ID = uuid.NewString()
	}
	if p.pool == nil {
		return errPostgresPoolUninitialized
	}
	cp := *log
	cp.Details = redaction.Map(log.Details)
	cp.BeforeValue = redaction.Map(log.BeforeValue)
	cp.AfterValue = redaction.Map(log.AfterValue)
	detailsJSON, _ := json.Marshal(cp.Details)
	if len(detailsJSON) == 0 || string(detailsJSON) == "null" {
		detailsJSON = []byte("{}")
	}
	var beforeJSON, afterJSON []byte
	if cp.BeforeValue != nil {
		beforeJSON, _ = json.Marshal(cp.BeforeValue)
	}
	if cp.AfterValue != nil {
		afterJSON, _ = json.Marshal(cp.AfterValue)
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin audit log tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := tx.QueryRow(ctx, `INSERT INTO audit_logs (id, org_id, actor_id, action, resource, resource_id, details, before_value, after_value) VALUES ($1, NULLIF($2, ''), $3, $4, $5, $6, $7, $8, $9) RETURNING created_at`,
		cp.ID, cp.OrgID, cp.ActorID, cp.Action, cp.Resource, cp.ResourceID, detailsJSON, beforeJSON, afterJSON,
	).Scan(&cp.CreatedAt); err != nil {
		return fmt.Errorf("insert audit log: %w", err)
	}
	durable, limit := p.auditSIEMOutboxConfig()
	var outboxErr error
	if durable {
		if _, err := tx.Exec(ctx, "SAVEPOINT audit_siem_outbox"); err != nil {
			return fmt.Errorf("begin audit SIEM outbox savepoint: %w", err)
		}
		outboxErr = p.enqueueAuditSIEMOutboxTx(ctx, tx, &cp, limit)
		if outboxErr != nil {
			if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT audit_siem_outbox"); err != nil {
				return fmt.Errorf("roll back audit SIEM outbox savepoint: %w", err)
			}
		} else if _, err := tx.Exec(ctx, "RELEASE SAVEPOINT audit_siem_outbox"); err != nil {
			return fmt.Errorf("release audit SIEM outbox savepoint: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit audit log: %w", err)
	}
	log.CreatedAt = cp.CreatedAt
	p.auditObserverMu.RLock()
	observer := p.auditObserver
	p.auditObserverMu.RUnlock()
	if outboxErr != nil {
		return outboxErr
	}
	if observer != nil && !durable {
		return observer(&cp)
	}
	return nil
}

func (p *PostgresRepository) ListAuditLogs(ctx context.Context, orgID string, limit int) ([]*domain.AuditLog, error) {
	logs, _, err := p.ListAuditLogsFiltered(ctx, domain.AuditLogFilter{
		OrgID: orgID,
		Limit: limit,
	})
	return logs, err
}

func (p *PostgresRepository) ListAuditLogsFiltered(ctx context.Context, filter domain.AuditLogFilter) ([]*domain.AuditLog, string, error) {
	if p.pool == nil {
		return nil, "", errPostgresPoolUninitialized
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	var conds []string
	var args []any
	addCond := func(clause string, vals ...any) {
		args = append(args, vals...)
		conds = append(conds, clause)
	}

	if v := strings.TrimSpace(filter.OrgID); v != "" {
		addCond(fmt.Sprintf("org_id = $%d", len(args)+1), v)
	}
	if v := strings.TrimSpace(filter.ActorID); v != "" {
		addCond(fmt.Sprintf("actor_id = $%d", len(args)+1), v)
	}
	if v := strings.TrimSpace(filter.Action); v != "" {
		addCond(fmt.Sprintf("action = $%d", len(args)+1), v)
	}
	if v := strings.TrimSpace(filter.Resource); v != "" {
		addCond(fmt.Sprintf("resource = $%d", len(args)+1), v)
	}
	if v := strings.TrimSpace(filter.ResourceID); v != "" {
		addCond(fmt.Sprintf("resource_id = $%d", len(args)+1), v)
	}
	if filter.Since != nil {
		addCond(fmt.Sprintf("created_at >= $%d", len(args)+1), filter.Since.UTC())
	}
	if filter.Until != nil {
		addCond(fmt.Sprintf("created_at <= $%d", len(args)+1), filter.Until.UTC())
	}
	if strings.TrimSpace(filter.Cursor) != "" {
		ct, cid, err := decodeAuditLogCursor(filter.Cursor)
		if err != nil {
			return nil, "", fmt.Errorf("invalid audit log cursor: %w", err)
		}
		pTime := len(args) + 1
		pID := len(args) + 2
		addCond(fmt.Sprintf("(created_at, id) < ($%d, $%d)", pTime, pID), ct.UTC(), cid)
	}

	q := `SELECT id, COALESCE(org_id, ''), actor_id, action, resource, resource_id, details, before_value, after_value, created_at FROM audit_logs`
	if len(conds) > 0 {
		q += ` WHERE ` + strings.Join(conds, " AND ")
	}
	args = append(args, limit+1)
	q += fmt.Sprintf(` ORDER BY created_at DESC, id DESC LIMIT $%d`, len(args))

	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, "", fmt.Errorf("list audit logs: %w", err)
	}
	defer rows.Close()

	var logs []*domain.AuditLog
	for rows.Next() {
		var a domain.AuditLog
		var detailsJSON, beforeJSON, afterJSON []byte
		if err := rows.Scan(&a.ID, &a.OrgID, &a.ActorID, &a.Action, &a.Resource, &a.ResourceID, &detailsJSON, &beforeJSON, &afterJSON, &a.CreatedAt); err != nil {
			return nil, "", err
		}
		if len(detailsJSON) > 0 {
			_ = json.Unmarshal(detailsJSON, &a.Details)
		}
		if len(beforeJSON) > 0 {
			_ = json.Unmarshal(beforeJSON, &a.BeforeValue)
		}
		if len(afterJSON) > 0 {
			_ = json.Unmarshal(afterJSON, &a.AfterValue)
		}
		logs = append(logs, &a)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	var nextCursor string
	if len(logs) > limit {
		logs = logs[:limit]
		last := logs[len(logs)-1]
		nextCursor = encodeAuditLogCursor(last.CreatedAt, last.ID)
	}
	return logs, nextCursor, nil
}

// ledgerRetentionAdvisoryLockKey serializes bounded retention pruning across
// gateway replicas without blocking normal ledger appends.
const ledgerRetentionAdvisoryLockKey int64 = 684201125

// PruneSpendLogsBefore deletes at most limit spend-log rows older than before.
// A transaction-scoped advisory lock ensures only one replica prunes at a time;
// replicas that lose the race return (0, nil) without deleting anything.
func (p *PostgresRepository) PruneSpendLogsBefore(ctx context.Context, before time.Time, limit int) (int64, error) {
	if p.pool == nil {
		return 0, errPostgresPoolUninitialized
	}
	return p.pruneLedgerRowsBefore(ctx, "spend_logs", before, limit)
}

// PruneAuditLogsBefore deletes at most limit audit-log rows older than before.
func (p *PostgresRepository) PruneAuditLogsBefore(ctx context.Context, before time.Time, limit int) (int64, error) {
	if p.pool == nil {
		return 0, errPostgresPoolUninitialized
	}
	return p.pruneLedgerRowsBefore(ctx, "audit_logs", before, limit)
}

func (p *PostgresRepository) pruneLedgerRowsBefore(ctx context.Context, table string, before time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 5000
	}
	if table != "spend_logs" && table != "audit_logs" {
		return 0, fmt.Errorf("unsupported ledger table %q", table)
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin retention prune tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1)`, ledgerRetentionAdvisoryLockKey).Scan(&locked); err != nil {
		return 0, fmt.Errorf("acquire retention advisory lock: %w", err)
	}
	if !locked {
		return 0, nil
	}
	q := fmt.Sprintf(`
		DELETE FROM %s
		WHERE id IN (
			SELECT id FROM %s
			WHERE created_at < $1
			ORDER BY created_at ASC
			LIMIT $2
		)`, table, table)
	tag, err := tx.Exec(ctx, q, before.UTC(), limit)
	if err != nil {
		return 0, fmt.Errorf("prune %s: %w", table, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit retention prune %s: %w", table, err)
	}
	return tag.RowsAffected(), nil
}
