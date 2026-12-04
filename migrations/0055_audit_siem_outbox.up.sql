-- Durable, leased SIEM audit outbox. Local audit_logs remain authoritative; this
-- table is the crash-safe delivery queue for the external SIEM webhook.
CREATE TABLE IF NOT EXISTS audit_siem_outbox (
    id VARCHAR(64) PRIMARY KEY,
    audit_log_id VARCHAR(64),
    idempotency_key VARCHAR(128) NOT NULL UNIQUE,
    payload_json JSONB NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'pending',
    lease_owner VARCHAR(128),
    lease_until TIMESTAMPTZ,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error TEXT NOT NULL DEFAULT '',
    delivered_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_siem_outbox_claimable
    ON audit_siem_outbox (status, next_attempt_at, created_at)
    WHERE status IN ('pending', 'processing');

CREATE INDEX IF NOT EXISTS idx_audit_siem_outbox_delivered_prune
    ON audit_siem_outbox (delivered_at)
    WHERE status = 'delivered';
