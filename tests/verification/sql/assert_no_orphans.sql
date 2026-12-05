-- Assert no obviously orphaned, leased, or stuck queue rows.
SELECT 'spend_event_outbox_dead_letter' AS check_name, COUNT(*) AS failures
FROM spend_event_outbox WHERE status = 'dead_letter'
UNION ALL
SELECT 'audit_siem_outbox_dead_letter', COUNT(*)
FROM audit_siem_outbox WHERE status = 'dead_letter'
UNION ALL
SELECT 'stale_stream_accounting_sessions', COUNT(*)
FROM stream_accounting_sessions
WHERE status = 'request_started' AND created_at < now() - interval '1 hour'
UNION ALL
SELECT 'expired_batch_leases', COUNT(*)
FROM batches
WHERE lease_until IS NOT NULL AND lease_until < now() - interval '10 minutes';
