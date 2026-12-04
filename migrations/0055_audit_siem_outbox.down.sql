BEGIN;
DROP INDEX IF EXISTS idx_audit_siem_outbox_delivered_prune;
DROP INDEX IF EXISTS idx_audit_siem_outbox_claimable;
DROP TABLE IF EXISTS audit_siem_outbox;
COMMIT;
