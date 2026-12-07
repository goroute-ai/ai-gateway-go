-- Migration 0058: Shard outbox_capacity_gauges across 16 rows per outbox to
-- eliminate single-row write-lock contention under high-concurrency traffic,
-- and record each enqueued event's gauge_shard on spend_event_outbox and
-- audit_siem_outbox so delivery, quarantine, and reconciliation release the
-- exact shard incremented at enqueue time with zero drift.

ALTER TABLE outbox_capacity_gauges
    ADD COLUMN IF NOT EXISTS shard_id SMALLINT NOT NULL DEFAULT 0
    CHECK (shard_id >= 0 AND shard_id < 16);

ALTER TABLE outbox_capacity_gauges
    DROP CONSTRAINT IF EXISTS outbox_capacity_gauges_pkey;

ALTER TABLE outbox_capacity_gauges
    ADD PRIMARY KEY (outbox_name, shard_id);

INSERT INTO outbox_capacity_gauges (outbox_name, shard_id, pending_count)
SELECT o.name, s, 0
FROM (VALUES ('spend'), ('audit_siem')) AS o(name)
CROSS JOIN generate_series(0, 15) AS s
ON CONFLICT (outbox_name, shard_id) DO NOTHING;

ALTER TABLE spend_event_outbox
    ADD COLUMN IF NOT EXISTS gauge_shard SMALLINT NOT NULL DEFAULT 0
    CHECK (gauge_shard >= 0 AND gauge_shard < 16);

ALTER TABLE audit_siem_outbox
    ADD COLUMN IF NOT EXISTS gauge_shard SMALLINT NOT NULL DEFAULT 0
    CHECK (gauge_shard >= 0 AND gauge_shard < 16);
