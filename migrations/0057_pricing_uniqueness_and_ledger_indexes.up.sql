-- Migration 0057: Enforce pricing-version uniqueness and add retention/summary
-- indexes for the FinOps spend ledger and governance audit log.
--
-- The deduplication preflight removes historical duplicate pricing versions that
-- may have been produced by pre-row-lock concurrent writers, keeping the newest
-- row for each (global_model_id, pricing_version) pair before the unique
-- constraint is created. It is deterministic and safe to re-run.

WITH ranked AS (
    SELECT ctid,
           ROW_NUMBER() OVER (
               PARTITION BY global_model_id, pricing_version
               ORDER BY effective_from DESC, id DESC
           ) AS rn
    FROM model_pricing_history
)
DELETE FROM model_pricing_history
WHERE ctid IN (SELECT ctid FROM ranked WHERE rn > 1);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'uq_model_pricing_history_model_version'
          AND conrelid = 'model_pricing_history'::regclass
    ) THEN
        ALTER TABLE model_pricing_history
            ADD CONSTRAINT uq_model_pricing_history_model_version
            UNIQUE (global_model_id, pricing_version);
    END IF;
END
$$;

CREATE INDEX IF NOT EXISTS idx_spend_logs_created_at_retention
    ON spend_logs (created_at);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at_retention
    ON audit_logs (created_at);

CREATE INDEX IF NOT EXISTS idx_spend_logs_org_created_summary
    ON spend_logs (org_id, created_at DESC);
