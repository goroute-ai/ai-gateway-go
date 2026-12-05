-- Reconcile settled spend for one organization.
-- Usage: psql -v org_id='org_...' -f reconcile_spend.sql
SELECT
    COUNT(*)                                                              AS events,
    COALESCE(SUM(cost_micros), 0)                                         AS total_micros,
    COALESCE(SUM(CASE WHEN cache_hit THEN 1 ELSE 0 END), 0)               AS cache_hits,
    COALESCE(SUM(CASE WHEN cache_hit THEN cost_micros ELSE 0 END), 0)     AS cache_hit_micros,
    COALESCE(SUM(CASE WHEN pricing_status = 'unrecorded' THEN 1 ELSE 0 END), 0) AS unrecorded_pricing_events
FROM spend_logs
WHERE org_id = :'org_id';

-- Outbox health for the same organization.
SELECT
    status,
    COUNT(*) AS events,
    COALESCE(SUM(NULLIF(payload_json->>'cost_micros', '')::bigint), 0) AS total_micros
FROM spend_event_outbox
WHERE payload_json->>'org_id' = :'org_id'
GROUP BY status
ORDER BY status;
