BEGIN;
DROP INDEX IF EXISTS idx_batches_claimable;
ALTER TABLE batches
    DROP COLUMN IF EXISTS user_id,
    DROP COLUMN IF EXISTS virtual_key_id,
    DROP COLUMN IF EXISTS last_error,
    DROP COLUMN IF EXISTS checkpoint_line,
    DROP COLUMN IF EXISTS attempt_count,
    DROP COLUMN IF EXISTS lease_until,
    DROP COLUMN IF EXISTS lease_owner;
COMMIT;
