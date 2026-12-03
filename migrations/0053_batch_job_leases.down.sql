DROP INDEX IF EXISTS idx_batches_job_pending;

ALTER TABLE batches
    DROP COLUMN IF EXISTS job_updated_at,
    DROP COLUMN IF EXISTS job_cancel_requested,
    DROP COLUMN IF EXISTS job_next_attempt_at,
    DROP COLUMN IF EXISTS job_attempt_count,
    DROP COLUMN IF EXISTS job_lease_expires_at,
    DROP COLUMN IF EXISTS job_owner,
    DROP COLUMN IF EXISTS routing_headers_json,
    DROP COLUMN IF EXISTS request_identity_json;
