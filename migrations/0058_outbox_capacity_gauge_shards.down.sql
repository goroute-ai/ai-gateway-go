-- Roll back 16-shard outbox_capacity_gauges to single-row per outbox_name,
-- collapsing per-shard counts into shard_id = 0 before dropping shard_id and
-- per-event gauge_shard columns.

WITH totals AS (
    SELECT outbox_name, COALESCE(SUM(pending_count), 0) AS total_pending
    FROM outbox_capacity_gauges
    GROUP BY outbox_name
)
INSERT INTO outbox_capacity_gauges (outbox_name, shard_id, pending_count, updated_at)
SELECT outbox_name, 0, total_pending, NOW()
FROM totals
ON CONFLICT (outbox_name, shard_id) DO UPDATE
SET pending_count = EXCLUDED.pending_count,
    updated_at = NOW();

DELETE FROM outbox_capacity_gauges
WHERE shard_id > 0;

ALTER TABLE outbox_capacity_gauges
    DROP CONSTRAINT IF EXISTS outbox_capacity_gauges_pkey;

ALTER TABLE outbox_capacity_gauges
    DROP COLUMN IF EXISTS shard_id;

ALTER TABLE outbox_capacity_gauges
    ADD PRIMARY KEY (outbox_name);

ALTER TABLE spend_event_outbox
    DROP COLUMN IF EXISTS gauge_shard;

ALTER TABLE audit_siem_outbox
    DROP COLUMN IF EXISTS gauge_shard;
