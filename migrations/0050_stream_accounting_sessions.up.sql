-- Durable streaming request accounting lifecycle and crash recovery.
CREATE TABLE IF NOT EXISTS stream_accounting_sessions (
    request_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    team_id TEXT NOT NULL DEFAULT '',
    user_id TEXT NOT NULL DEFAULT '',
    virtual_key_id TEXT NOT NULL DEFAULT '',
    endpoint TEXT NOT NULL,
    requested_model TEXT NOT NULL,
    winning_deployment_id TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    candidate_deployment_ids JSONB NOT NULL DEFAULT '[]',
    status TEXT NOT NULL CHECK (status IN ('request_started', 'request_settled', 'abandoned')),
    reservation_tokens BIGINT NOT NULL DEFAULT 0,
    usage JSONB NOT NULL DEFAULT '{}',
    cost_micros BIGINT NOT NULL DEFAULT 0,
    status_code INTEGER NOT NULL DEFAULT 0,
    error_code TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    settled_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_stream_accounting_started_updated
    ON stream_accounting_sessions (updated_at)
    WHERE status = 'request_started';
