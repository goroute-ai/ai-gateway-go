-- Tenant-scope user email uniqueness and JWT key mapping tuples, and add
-- explicit per-server MCP client header allowlists.

DO $$
DECLARE
    dup RECORD;
BEGIN
    -- Lock concurrent user writes for the remainder of the migration transaction so no
    -- case-insensitive duplicate (org_id, LOWER(email)) row can slip in after preflight.
    LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE;

    SELECT org_id, LOWER(email) AS lower_email, COUNT(*) AS user_count
    INTO dup
    FROM users
    GROUP BY org_id, LOWER(email)
    HAVING COUNT(*) > 1
    ORDER BY org_id ASC, LOWER(email) ASC
    LIMIT 1;

    IF FOUND THEN
        RAISE EXCEPTION
            'cannot apply migration 0051: duplicate case-insensitive (org_id, LOWER(email)) users exist (first conflict: org_id=%, email=%, count=%); resolve duplicate emails within the organization before retrying',
            dup.org_id, dup.lower_email, dup.user_count;
    END IF;
END $$;

ALTER TABLE users DROP CONSTRAINT IF EXISTS users_email_key;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_org_lower_email
    ON users (org_id, LOWER(email));

DO $$
BEGIN
    LOCK TABLE jwt_key_mappings IN SHARE ROW EXCLUSIVE MODE;

    ALTER TABLE jwt_key_mappings
        DROP CONSTRAINT IF EXISTS jwt_key_mappings_issuer_claim_name_claim_value_key;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'jwt_key_mappings_org_id_issuer_claim_name_claim_value_key'
          AND conrelid = 'jwt_key_mappings'::regclass
    ) THEN
        ALTER TABLE jwt_key_mappings
            ADD CONSTRAINT jwt_key_mappings_org_id_issuer_claim_name_claim_value_key
            UNIQUE (org_id, issuer, claim_name, claim_value);
    END IF;
END $$;

ALTER TABLE mcp_servers
    ADD COLUMN IF NOT EXISTS allowed_client_headers TEXT[] NOT NULL DEFAULT '{}';
