-- FinOps integrity: bounded ledger identifiers and exactly-once stream settlement.
-- Widen spend ledger identifiers (metadata-only VARCHAR -> TEXT, no table rewrite)
-- and add idempotent recovery/adjustment bookkeeping for streaming settlement.
ALTER TABLE spend_logs
    ALTER COLUMN id TYPE TEXT,
    ALTER COLUMN request_id TYPE TEXT;

ALTER TABLE spend_event_outbox
    ALTER COLUMN id TYPE TEXT;

ALTER TABLE stream_accounting_sessions
    ADD COLUMN IF NOT EXISTS settlement_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS recovered_estimated_micros BIGINT NOT NULL DEFAULT 0;

ALTER TABLE stream_accounting_sessions
    DROP CONSTRAINT IF EXISTS stream_accounting_sessions_status_check;
ALTER TABLE stream_accounting_sessions
    ADD CONSTRAINT stream_accounting_sessions_status_check
    CHECK (status IN ('request_started', 'request_settled', 'settled_adjusted', 'abandoned'));

CREATE INDEX IF NOT EXISTS idx_stream_accounting_active_updated
    ON stream_accounting_sessions (status, updated_at)
    WHERE status = 'request_started';

CREATE INDEX IF NOT EXISTS idx_spend_logs_org_dep_created
    ON spend_logs (org_id, deployment_id, created_at DESC)
    WHERE deployment_id IS NOT NULL;
