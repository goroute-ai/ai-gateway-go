BEGIN;
DROP INDEX IF EXISTS idx_spend_logs_org_dep_created;
DROP INDEX IF EXISTS idx_stream_accounting_active_updated;
ALTER TABLE stream_accounting_sessions
    DROP COLUMN IF EXISTS recovered_estimated_micros,
    DROP COLUMN IF EXISTS settlement_id;
ALTER TABLE stream_accounting_sessions
    DROP CONSTRAINT IF EXISTS stream_accounting_sessions_status_check;
ALTER TABLE stream_accounting_sessions
    ADD CONSTRAINT stream_accounting_sessions_status_check
    CHECK (status IN ('request_started', 'request_settled', 'abandoned'));
ALTER TABLE spend_event_outbox
    ALTER COLUMN id TYPE VARCHAR(64) USING LEFT(id, 64);
ALTER TABLE spend_logs
    ALTER COLUMN request_id TYPE VARCHAR(64) USING LEFT(request_id, 64),
    ALTER COLUMN id TYPE VARCHAR(64) USING LEFT(id, 64);
COMMIT;
