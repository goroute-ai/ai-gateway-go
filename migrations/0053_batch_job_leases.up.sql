ALTER TABLE batches
    ADD COLUMN IF NOT EXISTS request_identity_json JSONB,
    ADD COLUMN IF NOT EXISTS routing_headers_json JSONB,
    ADD COLUMN IF NOT EXISTS job_owner TEXT,
    ADD COLUMN IF NOT EXISTS job_lease_expires_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS job_attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (job_attempt_count >= 0),
    ADD COLUMN IF NOT EXISTS job_next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS job_cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS job_updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

CREATE INDEX IF NOT EXISTS idx_batches_job_pending
    ON batches (job_next_attempt_at, created_at)
    WHERE status IN ('validating', 'in_progress');
