BEGIN;
DROP INDEX IF EXISTS idx_spend_logs_org_created_summary;
DROP INDEX IF EXISTS idx_audit_logs_created_at_retention;
DROP INDEX IF EXISTS idx_spend_logs_created_at_retention;
ALTER TABLE model_pricing_history
    DROP CONSTRAINT IF EXISTS uq_model_pricing_history_model_version;
COMMIT;
