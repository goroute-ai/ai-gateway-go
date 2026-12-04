BEGIN;

DO $$
DECLARE
    dup RECORD;
BEGIN
    LOCK TABLE jwt_key_mappings IN SHARE ROW EXCLUSIVE MODE;

    SELECT issuer, claim_name, claim_value, COUNT(*) AS mapping_count
    INTO dup
    FROM jwt_key_mappings
    GROUP BY issuer, claim_name, claim_value
    HAVING COUNT(*) > 1
    ORDER BY issuer ASC, claim_name ASC, claim_value ASC
    LIMIT 1;

    IF FOUND THEN
        RAISE EXCEPTION
            'cannot rollback migration 0051: duplicate cross-org jwt_key_mappings (issuer, claim_name, claim_value) exist (first conflict: issuer=%, claim_name=%, claim_value=%, count=%); resolve conflicting mappings explicitly before retrying rollback',
            dup.issuer, dup.claim_name, dup.claim_value, dup.mapping_count;
    END IF;
END $$;

DO $$
DECLARE
    dup RECORD;
BEGIN
    LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE;

    SELECT email, COUNT(*) AS user_count
    INTO dup
    FROM users
    GROUP BY email
    HAVING COUNT(*) > 1
    ORDER BY email ASC
    LIMIT 1;

    IF FOUND THEN
        RAISE EXCEPTION
            'cannot rollback migration 0051: duplicate cross-org users.email values exist (first conflict: email=%, count=%); constraint users_email_key cannot be restored without resolving duplicate emails explicitly before retrying rollback',
            dup.email, dup.user_count;
    END IF;
END $$;

ALTER TABLE mcp_servers DROP COLUMN IF EXISTS allowed_client_headers;

ALTER TABLE jwt_key_mappings
    DROP CONSTRAINT IF EXISTS jwt_key_mappings_org_id_issuer_claim_name_claim_value_key;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'jwt_key_mappings_issuer_claim_name_claim_value_key'
          AND conrelid = 'jwt_key_mappings'::regclass
    ) THEN
        ALTER TABLE jwt_key_mappings
            ADD CONSTRAINT jwt_key_mappings_issuer_claim_name_claim_value_key
            UNIQUE (issuer, claim_name, claim_value);
    END IF;
END $$;

DROP INDEX IF EXISTS idx_users_org_lower_email;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'users_email_key'
          AND conrelid = 'users'::regclass
    ) THEN
        ALTER TABLE users
            ADD CONSTRAINT users_email_key UNIQUE (email);
    END IF;
END $$;

COMMIT;
