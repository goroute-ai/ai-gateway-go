-- O(1) durable spend-outbox capacity gauges shared by every gateway replica.
-- Capacity admission updates this single row instead of scanning the outbox.
CREATE TABLE IF NOT EXISTS outbox_capacity_gauges (
    outbox_name VARCHAR(64) PRIMARY KEY,
    pending_count BIGINT NOT NULL DEFAULT 0 CHECK (pending_count >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO outbox_capacity_gauges (outbox_name, pending_count)
VALUES (
    'spend',
    COALESCE((SELECT COUNT(*) FROM spend_event_outbox WHERE status IN ('pending', 'processing')), 0)
)
ON CONFLICT (outbox_name) DO NOTHING;

INSERT INTO outbox_capacity_gauges (outbox_name, pending_count)
VALUES ('audit_siem', 0)
ON CONFLICT (outbox_name) DO NOTHING;
