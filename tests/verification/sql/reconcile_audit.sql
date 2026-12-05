-- Reconcile audit delivery for one organization.
-- Usage: psql -v org_id='org_...' -f reconcile_audit.sql
SELECT
    COUNT(*) AS audit_rows,
    MIN(created_at) AS oldest,
    MAX(created_at) AS newest
FROM audit_logs
WHERE org_id = :'org_id';

SELECT
    status,
    COUNT(*) AS events
FROM audit_siem_outbox
WHERE payload_json->>'org_id' = :'org_id'
GROUP BY status
ORDER BY status;
