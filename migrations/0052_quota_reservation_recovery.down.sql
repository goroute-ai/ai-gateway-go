BEGIN;
DROP INDEX IF EXISTS idx_budget_reset_outbox_scope_epoch;
DROP TABLE IF EXISTS quota_recovery_operations;
COMMIT;
