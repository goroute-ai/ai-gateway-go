-- Durable recovery plans for interrupted quota admission and compensation.
CREATE TABLE IF NOT EXISTS quota_recovery_operations (
    operation_id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL DEFAULT '',
    org_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('pending', 'completed')),
    compensations JSONB NOT NULL,
    lease_until TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_quota_recovery_pending_lease
    ON quota_recovery_operations (lease_until)
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS idx_budget_reset_outbox_scope_epoch
    ON budget_reset_outbox (org_id, scope, entity_id, reset_at DESC);
