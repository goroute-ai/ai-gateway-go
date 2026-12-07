-- =============================================================================
-- GoRoute AI Gateway — Consolidated Initial PostgreSQL Schema (Baseline 0001)
-- =============================================================================
-- Consolidates historical migrations 0001..0058 into a single reversible
-- baseline. All financial columns use exact 64-bit integer micro-dollars
-- ($1.00 = 1,000,000 micros). Executed inside a transaction managed by the
-- migration runner; do not add BEGIN or COMMIT statements here.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- =============================================================================
-- 1. Tenants, Identity & Access Control
-- =============================================================================

CREATE TABLE IF NOT EXISTS organizations (
    id                            VARCHAR(64)  PRIMARY KEY DEFAULT gen_random_uuid()::text,
    name                          VARCHAR(255) NOT NULL,
    slug                          VARCHAR(128) NOT NULL UNIQUE,
    max_budget_micros             BIGINT       NOT NULL DEFAULT 0,
    spent_micros                  BIGINT       NOT NULL DEFAULT 0,
    budget_reset_period           VARCHAR(32)  NOT NULL DEFAULT 'monthly',
    budget_reset_at               TIMESTAMPTZ,
    rpm_limit                     INTEGER      NOT NULL DEFAULT 0,
    tpm_limit                     INTEGER      NOT NULL DEFAULT 0,
    is_active                     BOOLEAN      NOT NULL DEFAULT TRUE,
    metadata                      JSONB        NOT NULL DEFAULT '{}'::jsonb,
    created_at                    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at                    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    max_concurrent_requests       INTEGER      NOT NULL DEFAULT 0,
    batch_enqueued_token_limit    BIGINT       NOT NULL DEFAULT 0,
    soft_budget_micros            BIGINT       NOT NULL DEFAULT 0,
    throttle_on_budget_exceeded   BOOLEAN      NOT NULL DEFAULT FALSE,
    budget_fallbacks              JSONB        NOT NULL DEFAULT '{}'::jsonb,
    temp_budget_increase_micros   BIGINT       NOT NULL DEFAULT 0,
    temp_budget_expires_at        TIMESTAMPTZ,
    self_serve_budget_policy      VARCHAR(32)  NOT NULL DEFAULT 'disabled',
    max_iterations                INTEGER      NOT NULL DEFAULT 0,
    max_budget_per_session_micros BIGINT       NOT NULL DEFAULT 0,
    enforce_guaranteed_throughput BOOLEAN      NOT NULL DEFAULT FALSE,
    developer_self_serve_keys     BOOLEAN      NOT NULL DEFAULT FALSE,
    key_expiry_alert_days         INTEGER[]    NOT NULL DEFAULT '{7,1}'::integer[],
    lifecycle_webhook_url         TEXT         NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS teams (
    id                               VARCHAR(64)  PRIMARY KEY DEFAULT gen_random_uuid()::text,
    org_id                           VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                             VARCHAR(255) NOT NULL,
    max_budget_micros                BIGINT       NOT NULL DEFAULT 0,
    spent_micros                     BIGINT       NOT NULL DEFAULT 0,
    budget_reset_period              VARCHAR(32)  NOT NULL DEFAULT 'monthly',
    budget_reset_at                  TIMESTAMPTZ,
    rpm_limit                        INTEGER      NOT NULL DEFAULT 0,
    tpm_limit                        INTEGER      NOT NULL DEFAULT 0,
    allowed_models                   TEXT[]       NOT NULL DEFAULT '{}'::text[],
    is_active                        BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at                       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at                       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    allowed_mcp_servers              TEXT[],
    allowed_a2a_agents               TEXT[],
    allowed_client_apps              TEXT[],
    max_concurrent_requests          INTEGER      NOT NULL DEFAULT 0,
    batch_enqueued_token_limit       BIGINT       NOT NULL DEFAULT 0,
    soft_budget_micros               BIGINT       NOT NULL DEFAULT 0,
    throttle_on_budget_exceeded      BOOLEAN      NOT NULL DEFAULT FALSE,
    budget_fallbacks                 JSONB        NOT NULL DEFAULT '{}'::jsonb,
    temp_budget_increase_micros      BIGINT       NOT NULL DEFAULT 0,
    temp_budget_expires_at           TIMESTAMPTZ,
    mcp_rpm_limit                    INTEGER      NOT NULL DEFAULT 0,
    max_iterations                   INTEGER      NOT NULL DEFAULT 0,
    max_budget_per_session_micros    BIGINT       NOT NULL DEFAULT 0,
    enforce_guaranteed_throughput    BOOLEAN      NOT NULL DEFAULT FALSE,
    default_member_max_budget_micros BIGINT       NOT NULL DEFAULT 0,
    default_member_rpm_limit         INTEGER      NOT NULL DEFAULT 0,
    default_member_tpm_limit         INTEGER      NOT NULL DEFAULT 0,
    default_member_allowed_models    TEXT[]       NOT NULL DEFAULT '{}'::text[],
    team_member_permissions          TEXT[]       NOT NULL DEFAULT '{}'::text[],
    min_priority_rank                INTEGER      NOT NULL DEFAULT 0,
    allowed_routing_tags             TEXT[]       NOT NULL DEFAULT '{}'::text[],
    allowed_deployments              TEXT[]       NOT NULL DEFAULT '{}'::text[],
    allowed_mcp_tools                TEXT[],
    allowed_mcp_toolsets             TEXT[],
    UNIQUE (org_id, name)
);

CREATE INDEX IF NOT EXISTS idx_teams_org_id ON teams (org_id);

CREATE TABLE IF NOT EXISTS users (
    id                          VARCHAR(64)  PRIMARY KEY DEFAULT gen_random_uuid()::text,
    org_id                      VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    team_id                     VARCHAR(64)  REFERENCES teams(id) ON DELETE SET NULL,
    email                       VARCHAR(255) NOT NULL,
    name                        VARCHAR(255) NOT NULL,
    role                        VARCHAR(32)  NOT NULL DEFAULT 'developer',
    oidc_subject                VARCHAR(255),
    is_active                   BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at                  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at                  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    rpm_limit                   INTEGER      NOT NULL DEFAULT 0,
    tpm_limit                   INTEGER      NOT NULL DEFAULT 0,
    max_concurrent_requests     INTEGER      NOT NULL DEFAULT 0,
    max_budget_micros           BIGINT       NOT NULL DEFAULT 0,
    spent_micros                BIGINT       NOT NULL DEFAULT 0,
    budget_reset_period         VARCHAR(32)  NOT NULL DEFAULT 'monthly',
    budget_reset_at             TIMESTAMPTZ,
    batch_enqueued_token_limit  BIGINT       NOT NULL DEFAULT 0,
    soft_budget_micros          BIGINT       NOT NULL DEFAULT 0,
    throttle_on_budget_exceeded BOOLEAN      NOT NULL DEFAULT FALSE,
    budget_fallbacks            JSONB        NOT NULL DEFAULT '{}'::jsonb,
    scim_external_id            VARCHAR(255),
    scim_active                 BOOLEAN      NOT NULL DEFAULT TRUE,
    temp_budget_increase_micros BIGINT       NOT NULL DEFAULT 0,
    temp_budget_expires_at      TIMESTAMPTZ,
    oidc_issuer                 VARCHAR(512) NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_org_issuer_subject
    ON users (org_id, oidc_issuer, oidc_subject)
    WHERE oidc_subject IS NOT NULL AND oidc_subject <> '';
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_org_lower_email
    ON users (org_id, LOWER(email));
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_org_scim_external_id
    ON users (org_id, scim_external_id)
    WHERE scim_external_id IS NOT NULL AND scim_external_id <> '';
CREATE INDEX IF NOT EXISTS idx_users_org_team ON users (org_id, team_id);

CREATE TABLE IF NOT EXISTS projects (
    id                          VARCHAR(64)  PRIMARY KEY,
    org_id                      VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    team_id                     VARCHAR(64)  NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    name                        VARCHAR(255) NOT NULL,
    description                 TEXT         NOT NULL DEFAULT '',
    max_budget_micros           BIGINT       NOT NULL DEFAULT 0,
    spent_micros                BIGINT       NOT NULL DEFAULT 0,
    rpm_limit                   INTEGER      NOT NULL DEFAULT 0,
    tpm_limit                   INTEGER      NOT NULL DEFAULT 0,
    allowed_models              TEXT[]       NOT NULL DEFAULT '{}'::text[],
    enforce_project_model_quota BOOLEAN      NOT NULL DEFAULT FALSE,
    is_active                   BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at                  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at                  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    allowed_deployments         TEXT[]       NOT NULL DEFAULT '{}'::text[],
    allowed_routing_tags        TEXT[]       NOT NULL DEFAULT '{}'::text[],
    allowed_mcp_servers         TEXT[],
    allowed_mcp_tools           TEXT[],
    allowed_mcp_toolsets        TEXT[],
    allowed_a2a_agents          TEXT[],
    UNIQUE (team_id, name)
);

CREATE INDEX IF NOT EXISTS idx_projects_org_team ON projects (org_id, team_id);

CREATE TABLE IF NOT EXISTS team_memberships (
    id                VARCHAR(64) PRIMARY KEY,
    org_id            VARCHAR(64) NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    team_id           VARCHAR(64) NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id           VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role              VARCHAR(32) NOT NULL DEFAULT 'developer',
    max_budget_micros BIGINT      NOT NULL DEFAULT 0,
    spent_micros      BIGINT      NOT NULL DEFAULT 0,
    rpm_limit         INTEGER     NOT NULL DEFAULT 0,
    tpm_limit         INTEGER     NOT NULL DEFAULT 0,
    allowed_models    TEXT[]      NOT NULL DEFAULT '{}'::text[],
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (team_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_team_memberships_org_user ON team_memberships (org_id, user_id);
CREATE INDEX IF NOT EXISTS idx_team_memberships_team ON team_memberships (team_id);

CREATE TABLE IF NOT EXISTS virtual_keys (
    id                            VARCHAR(64)  PRIMARY KEY DEFAULT gen_random_uuid()::text,
    key_prefix                    VARCHAR(24)  NOT NULL,
    key_hash                      CHAR(64)     NOT NULL UNIQUE,
    name                          VARCHAR(255) NOT NULL,
    org_id                        VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    team_id                       VARCHAR(64)  REFERENCES teams(id) ON DELETE SET NULL,
    user_id                       VARCHAR(64)  REFERENCES users(id) ON DELETE SET NULL,
    role                          VARCHAR(32)  NOT NULL DEFAULT 'service_account',
    allowed_models                TEXT[]       NOT NULL DEFAULT '{}'::text[],
    allowed_endpoints             TEXT[]       NOT NULL DEFAULT '{/v1/chat/completions,/v1/embeddings,/v1/models}'::text[],
    max_budget_micros             BIGINT       NOT NULL DEFAULT 0,
    spent_micros                  BIGINT       NOT NULL DEFAULT 0,
    budget_reset_period           VARCHAR(32)  NOT NULL DEFAULT 'monthly',
    budget_reset_at               TIMESTAMPTZ,
    rpm_limit                     INTEGER      NOT NULL DEFAULT 0,
    tpm_limit                     INTEGER      NOT NULL DEFAULT 0,
    max_concurrent_requests       INTEGER      NOT NULL DEFAULT 0,
    expires_at                    TIMESTAMPTZ,
    is_active                     BOOLEAN      NOT NULL DEFAULT TRUE,
    metadata                      JSONB        NOT NULL DEFAULT '{}'::jsonb,
    created_at                    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at                    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    allowed_mcp_servers           TEXT[]       DEFAULT '{}'::text[],
    allowed_a2a_agents            TEXT[]       DEFAULT '{}'::text[],
    allowed_client_apps           TEXT[]       DEFAULT '{}'::text[],
    batch_enqueued_token_limit    BIGINT       NOT NULL DEFAULT 0,
    soft_budget_micros            BIGINT       NOT NULL DEFAULT 0,
    throttle_on_budget_exceeded   BOOLEAN      NOT NULL DEFAULT FALSE,
    budget_fallbacks              JSONB        NOT NULL DEFAULT '{}'::jsonb,
    rotation_interval_sec         BIGINT       NOT NULL DEFAULT 0,
    key_rotation_at               TIMESTAMPTZ,
    key_type                      VARCHAR(32)  NOT NULL DEFAULT 'default',
    project_id                    VARCHAR(64)  REFERENCES projects(id) ON DELETE SET NULL,
    can_impersonate               BOOLEAN      NOT NULL DEFAULT FALSE,
    temp_budget_increase_micros   BIGINT       NOT NULL DEFAULT 0,
    temp_budget_expires_at        TIMESTAMPTZ,
    tags                          TEXT[]       NOT NULL DEFAULT '{}'::text[],
    mcp_rpm_limit                 INTEGER      NOT NULL DEFAULT 0,
    max_iterations                INTEGER      NOT NULL DEFAULT 0,
    max_budget_per_session_micros BIGINT       NOT NULL DEFAULT 0,
    staged_key_hash               VARCHAR(128),
    staged_key_prefix             VARCHAR(32),
    staged_encrypted_raw_key      TEXT,
    staged_key_dek                TEXT,
    staged_created_at             TIMESTAMPTZ,
    last_rotated_at               TIMESTAMPTZ,
    rotation_count                INTEGER      NOT NULL DEFAULT 0,
    revoked_at                    TIMESTAMPTZ,
    revoked_by                    VARCHAR(128) NOT NULL DEFAULT '',
    expiry_alert_sent_days        INTEGER[]    NOT NULL DEFAULT '{}'::integer[],
    min_priority_rank             INTEGER      NOT NULL DEFAULT 0,
    allowed_routing_tags          TEXT[]       NOT NULL DEFAULT '{}'::text[],
    allowed_deployments           TEXT[]       NOT NULL DEFAULT '{}'::text[],
    allowed_mcp_tools             TEXT[],
    allowed_mcp_toolsets          TEXT[]
);

CREATE INDEX IF NOT EXISTS idx_virtual_keys_active_expires
    ON virtual_keys (expires_at)
    WHERE is_active = TRUE AND expires_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_virtual_keys_hash ON virtual_keys (key_hash);
CREATE INDEX IF NOT EXISTS idx_virtual_keys_key_rotation_at
    ON virtual_keys (key_rotation_at)
    WHERE is_active = TRUE AND key_rotation_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_virtual_keys_org_status ON virtual_keys (org_id, is_active, expires_at);
CREATE INDEX IF NOT EXISTS idx_virtual_keys_org_team ON virtual_keys (org_id, team_id);
CREATE INDEX IF NOT EXISTS idx_virtual_keys_project_id ON virtual_keys (project_id);

CREATE TABLE IF NOT EXISTS virtual_key_deprecated_hashes (
    key_hash       CHAR(64)    PRIMARY KEY,
    virtual_key_id VARCHAR(64) NOT NULL REFERENCES virtual_keys(id) ON DELETE CASCADE,
    revoke_at      TIMESTAMPTZ NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_virtual_key_deprecated_hashes_revoke_at
    ON virtual_key_deprecated_hashes (revoke_at);
CREATE INDEX IF NOT EXISTS idx_virtual_key_deprecated_hashes_virtual_key_id
    ON virtual_key_deprecated_hashes (virtual_key_id);

CREATE TABLE IF NOT EXISTS jwt_key_mappings (
    id             VARCHAR(64)  PRIMARY KEY,
    org_id         VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    issuer         VARCHAR(512) NOT NULL,
    claim_name     VARCHAR(128) NOT NULL,
    claim_value    VARCHAR(512) NOT NULL,
    virtual_key_id VARCHAR(64)  NOT NULL REFERENCES virtual_keys(id) ON DELETE CASCADE,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, issuer, claim_name, claim_value)
);

CREATE INDEX IF NOT EXISTS idx_jwt_key_mappings_org_id ON jwt_key_mappings (org_id);

CREATE TABLE IF NOT EXISTS access_group_rules (
    id                  VARCHAR(64)  PRIMARY KEY,
    org_id              VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                VARCHAR(255) NOT NULL,
    attribute           VARCHAR(128) NOT NULL,
    operator            VARCHAR(32)  NOT NULL,
    value               TEXT         NOT NULL,
    allowed_models      TEXT[]       NOT NULL DEFAULT '{}'::text[],
    access_group_id     VARCHAR(128) NOT NULL DEFAULT '',
    priority            INTEGER      NOT NULL DEFAULT 0,
    is_active           BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    allowed_mcp_servers TEXT[]       NOT NULL DEFAULT '{}'::text[],
    allowed_mcp_tools   TEXT[]       NOT NULL DEFAULT '{}'::text[],
    allowed_a2a_agents  TEXT[]       NOT NULL DEFAULT '{}'::text[]
);

CREATE INDEX IF NOT EXISTS idx_access_group_rules_org_active ON access_group_rules (org_id, is_active);

CREATE TABLE IF NOT EXISTS end_users (
    id                  VARCHAR(64)  PRIMARY KEY,
    org_id              VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    end_user_id         VARCHAR(255) NOT NULL,
    alias               VARCHAR(255) NOT NULL DEFAULT '',
    max_budget_micros   BIGINT       NOT NULL DEFAULT 0,
    spent_micros        BIGINT       NOT NULL DEFAULT 0,
    budget_reset_period VARCHAR(32)  NOT NULL DEFAULT 'monthly',
    budget_reset_at     TIMESTAMPTZ,
    rpm_limit           INTEGER      NOT NULL DEFAULT 0,
    tpm_limit           INTEGER      NOT NULL DEFAULT 0,
    itpm_limit          INTEGER      NOT NULL DEFAULT 0,
    otpm_limit          INTEGER      NOT NULL DEFAULT 0,
    tpd_limit           BIGINT       NOT NULL DEFAULT 0,
    max_concurrent      INTEGER      NOT NULL DEFAULT 0,
    allowed_models      TEXT[]       NOT NULL DEFAULT '{}'::text[],
    is_active           BOOLEAN      NOT NULL DEFAULT TRUE,
    metadata            JSONB        NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, end_user_id)
);

CREATE INDEX IF NOT EXISTS idx_end_users_org_active ON end_users (org_id, is_active);

CREATE TABLE IF NOT EXISTS tags (
    id                  VARCHAR(64)  PRIMARY KEY,
    org_id              VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    tag                 VARCHAR(255) NOT NULL,
    description         TEXT         NOT NULL DEFAULT '',
    max_budget_micros   BIGINT       NOT NULL DEFAULT 0,
    spent_micros        BIGINT       NOT NULL DEFAULT 0,
    budget_reset_period VARCHAR(32)  NOT NULL DEFAULT 'monthly',
    budget_reset_at     TIMESTAMPTZ,
    rpm_limit           INTEGER      NOT NULL DEFAULT 0,
    tpm_limit           INTEGER      NOT NULL DEFAULT 0,
    itpm_limit          INTEGER      NOT NULL DEFAULT 0,
    otpm_limit          INTEGER      NOT NULL DEFAULT 0,
    tpd_limit           BIGINT       NOT NULL DEFAULT 0,
    max_concurrent      INTEGER      NOT NULL DEFAULT 0,
    allowed_models      TEXT[]       NOT NULL DEFAULT '{}'::text[],
    is_active           BOOLEAN      NOT NULL DEFAULT TRUE,
    metadata            JSONB        NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, tag)
);

CREATE INDEX IF NOT EXISTS idx_tags_org_active ON tags (org_id, is_active);

CREATE TABLE IF NOT EXISTS operator_sessions (
    id                     VARCHAR(64)  PRIMARY KEY,
    user_id                VARCHAR(64)  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    org_id                 VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    role                   VARCHAR(32)  NOT NULL,
    csrf_token             VARCHAR(128) NOT NULL,
    expires_at             TIMESTAMPTZ  NOT NULL,
    revoked_at             TIMESTAMPTZ,
    created_at             TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    provider_id            VARCHAR(128) NOT NULL DEFAULT '',
    encrypted_id_token     TEXT         NOT NULL DEFAULT '',
    encrypted_id_token_dek TEXT         NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_operator_sessions_user_expires ON operator_sessions (user_id, expires_at);

CREATE TABLE IF NOT EXISTS auth_invalidation_events (
    seq        BIGSERIAL   PRIMARY KEY,
    event_type TEXT        NOT NULL,
    entity_id  TEXT        NOT NULL,
    key_hash   TEXT        NOT NULL DEFAULT '',
    org_id     TEXT        NOT NULL DEFAULT '',
    team_id    TEXT        NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_auth_invalidation_events_created_at
    ON auth_invalidation_events (created_at);

CREATE TABLE IF NOT EXISTS auth_invalidation_cursors (
    replica_id TEXT        PRIMARY KEY,
    last_seq   BIGINT      NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS kek_state (
    id                 INTEGER      PRIMARY KEY CHECK (id = 1),
    active_fingerprint VARCHAR(64)  NOT NULL,
    version            INTEGER      NOT NULL DEFAULT 1,
    rotated_at         TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    rotated_by         VARCHAR(255) NOT NULL DEFAULT 'system'
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id           VARCHAR(64)  PRIMARY KEY DEFAULT gen_random_uuid()::text,
    org_id       VARCHAR(64),
    actor_id     VARCHAR(128) NOT NULL,
    action       VARCHAR(128) NOT NULL,
    resource     VARCHAR(128) NOT NULL,
    resource_id  VARCHAR(128) NOT NULL,
    details      JSONB        NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    before_value JSONB,
    after_value  JSONB
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at_retention ON audit_logs (created_at);
CREATE INDEX IF NOT EXISTS idx_audit_logs_org_action_resource ON audit_logs (org_id, action, resource, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_org_actor_created ON audit_logs (org_id, actor_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_org_created ON audit_logs (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_org_created_id ON audit_logs (org_id, created_at DESC, id DESC);

-- =============================================================================
-- 2. Model Catalogue, Routing & Provider Credentials
-- =============================================================================

CREATE TABLE IF NOT EXISTS global_models (
    id                               VARCHAR(128) PRIMARY KEY,
    provider                         VARCHAR(32)  NOT NULL,
    model_name                       VARCHAR(128) NOT NULL,
    display_name                     VARCHAR(255) NOT NULL,
    max_input_tokens                 INTEGER      NOT NULL DEFAULT 128000,
    max_output_tokens                INTEGER      NOT NULL DEFAULT 16384,
    supports_streaming               BOOLEAN      NOT NULL DEFAULT TRUE,
    supports_tools                   BOOLEAN      NOT NULL DEFAULT TRUE,
    supports_vision                  BOOLEAN      NOT NULL DEFAULT FALSE,
    supports_reasoning               BOOLEAN      NOT NULL DEFAULT FALSE,
    supports_embeddings              BOOLEAN      NOT NULL DEFAULT FALSE,
    input_cost_micros_per_1m         BIGINT       NOT NULL DEFAULT 0,
    output_cost_micros_per_1m        BIGINT       NOT NULL DEFAULT 0,
    cached_input_cost_micros_per_1m  BIGINT       NOT NULL DEFAULT 0,
    reasoning_cost_micros_per_1m     BIGINT       NOT NULL DEFAULT 0,
    lifecycle_status                 VARCHAR(32)  NOT NULL DEFAULT 'active',
    deprecation_date                 TIMESTAMPTZ,
    metadata                         JSONB        NOT NULL DEFAULT '{}'::jsonb,
    discovered_at                    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at                       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    pricing_version                  INTEGER      NOT NULL DEFAULT 1,
    pricing_status                   VARCHAR(32)  NOT NULL DEFAULT 'unknown',
    pricing_provenance_source        VARCHAR(255),
    pricing_effective_date           VARCHAR(64),
    capabilities                     JSONB        NOT NULL DEFAULT '{}'::jsonb,
    supports_inference               BOOLEAN      NOT NULL DEFAULT TRUE,
    image_cost_micros_base           BIGINT       DEFAULT 0,
    image_cost_micros_hd             BIGINT       DEFAULT 0,
    audio_stt_cost_micros_per_second BIGINT       DEFAULT 0,
    audio_tts_cost_micros_per_1k_chars BIGINT     DEFAULT 0,
    modality_pricing_json            JSONB        DEFAULT '{}'::jsonb,
    cache_write_cost_micros_per_1m   BIGINT       NOT NULL DEFAULT 0,
    supported_operations             JSONB        NOT NULL DEFAULT '[]'::jsonb,
    quality_tier                     INTEGER      NOT NULL DEFAULT 0,
    UNIQUE (provider, model_name)
);

CREATE INDEX IF NOT EXISTS idx_global_models_pricing_status ON global_models (pricing_status);
CREATE INDEX IF NOT EXISTS idx_global_models_provider ON global_models (provider);
CREATE INDEX IF NOT EXISTS idx_global_models_status ON global_models (lifecycle_status);

CREATE TABLE IF NOT EXISTS model_pricing_history (
    id                                 VARCHAR(64)  PRIMARY KEY DEFAULT gen_random_uuid()::text,
    global_model_id                    VARCHAR(128) NOT NULL REFERENCES global_models(id) ON DELETE CASCADE,
    pricing_version                    INTEGER      NOT NULL,
    input_cost_micros_per_1m           BIGINT       NOT NULL DEFAULT 0,
    output_cost_micros_per_1m          BIGINT       NOT NULL DEFAULT 0,
    cached_input_cost_micros_per_1m    BIGINT       NOT NULL DEFAULT 0,
    reasoning_cost_micros_per_1m       BIGINT       NOT NULL DEFAULT 0,
    changed_by                         VARCHAR(255) NOT NULL DEFAULT 'system',
    effective_from                     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    pricing_status                     VARCHAR(32)  NOT NULL DEFAULT 'unknown',
    pricing_provenance_source          VARCHAR(255),
    image_cost_micros_base             BIGINT       NOT NULL DEFAULT 0,
    image_cost_micros_hd               BIGINT       NOT NULL DEFAULT 0,
    audio_stt_cost_micros_per_second   BIGINT       NOT NULL DEFAULT 0,
    audio_tts_cost_micros_per_1k_chars BIGINT       NOT NULL DEFAULT 0,
    CONSTRAINT uq_model_pricing_history_model_version UNIQUE (global_model_id, pricing_version)
);

CREATE INDEX IF NOT EXISTS idx_model_pricing_hist_model
    ON model_pricing_history (global_model_id, pricing_version DESC);

CREATE TABLE IF NOT EXISTS org_provider_subscriptions (
    org_id          VARCHAR(64) NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider        VARCHAR(32) NOT NULL,
    is_enabled      BOOLEAN     NOT NULL DEFAULT TRUE,
    auto_enable_new BOOLEAN     NOT NULL DEFAULT FALSE,
    subscribed_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (org_id, provider)
);

CREATE TABLE IF NOT EXISTS org_model_policies (
    org_id          VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    global_model_id VARCHAR(128) NOT NULL REFERENCES global_models(id) ON DELETE CASCADE,
    is_enabled      BOOLEAN      NOT NULL DEFAULT TRUE,
    approved_by     VARCHAR(255) NOT NULL DEFAULT 'system',
    approved_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    PRIMARY KEY (org_id, global_model_id)
);

CREATE TABLE IF NOT EXISTS provider_credentials (
    id                VARCHAR(64)  PRIMARY KEY DEFAULT gen_random_uuid()::text,
    org_id            VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider          VARCHAR(32)  NOT NULL,
    name              VARCHAR(255) NOT NULL,
    base_url          VARCHAR(512) NOT NULL,
    encrypted_api_key BYTEA,
    data_nonce        BYTEA,
    encrypted_dek     BYTEA,
    dek_nonce         BYTEA,
    headers           JSONB        NOT NULL DEFAULT '{}'::jsonb,
    is_active         BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    key_version       INTEGER      NOT NULL DEFAULT 1,
    expires_at        TIMESTAMPTZ,
    last_rotated_at   TIMESTAMPTZ,
    last_validated_at TIMESTAMPTZ,
    UNIQUE (org_id, name)
);

CREATE INDEX IF NOT EXISTS idx_provider_credentials_org ON provider_credentials (org_id, provider);

CREATE TABLE IF NOT EXISTS model_groups (
    id                       VARCHAR(64)  PRIMARY KEY DEFAULT gen_random_uuid()::text,
    org_id                   VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    alias                    VARCHAR(128) NOT NULL,
    description              TEXT         NOT NULL DEFAULT '',
    routing_strategy         VARCHAR(64)  NOT NULL DEFAULT 'weighted-shuffle',
    fallback_group_ids       TEXT[]       NOT NULL DEFAULT '{}'::text[],
    max_retries              INTEGER      NOT NULL DEFAULT 2,
    cooldown_seconds         INTEGER      NOT NULL DEFAULT 60,
    failure_threshold        INTEGER      NOT NULL DEFAULT 3,
    is_active                BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at               TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at               TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    context_window_fallbacks JSONB        NOT NULL DEFAULT '[]'::jsonb,
    content_policy_fallbacks JSONB        NOT NULL DEFAULT '[]'::jsonb,
    fallback_targets         JSONB        NOT NULL DEFAULT '[]'::jsonb,
    retry_policy             JSONB        NOT NULL DEFAULT '{}'::jsonb,
    cooldown_policy          JSONB        NOT NULL DEFAULT '{}'::jsonb,
    drop_unsupported_params  BOOLEAN      NOT NULL DEFAULT FALSE,
    disable_cooldowns        BOOLEAN      NOT NULL DEFAULT FALSE,
    saturation_fallbacks     JSONB        NOT NULL DEFAULT '[]'::jsonb,
    UNIQUE (org_id, alias)
);

CREATE INDEX IF NOT EXISTS idx_model_groups_org_alias ON model_groups (org_id, alias);

CREATE TABLE IF NOT EXISTS model_deployments (
    id                    VARCHAR(64)  PRIMARY KEY DEFAULT gen_random_uuid()::text,
    model_group_id        VARCHAR(64)  NOT NULL REFERENCES model_groups(id) ON DELETE CASCADE,
    global_model_id       VARCHAR(128) NOT NULL REFERENCES global_models(id) ON DELETE RESTRICT,
    credential_id         VARCHAR(64)  NOT NULL REFERENCES provider_credentials(id) ON DELETE RESTRICT,
    deployment_name       VARCHAR(255) NOT NULL,
    region                VARCHAR(64)  NOT NULL DEFAULT 'global',
    weight                INTEGER      NOT NULL DEFAULT 100,
    rpm_capacity          INTEGER      NOT NULL DEFAULT 1000,
    tpm_capacity          INTEGER      NOT NULL DEFAULT 1000000,
    timeout_ms            INTEGER      NOT NULL DEFAULT 60000,
    priority              INTEGER      NOT NULL DEFAULT 1,
    status                VARCHAR(32)  NOT NULL DEFAULT 'active',
    created_at            TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    tags                  TEXT[]       NOT NULL DEFAULT '{}'::text[],
    max_budget_micros     BIGINT       NOT NULL DEFAULT 0,
    budget_reset_period   TEXT         NOT NULL DEFAULT 'monthly',
    max_parallel_requests INTEGER      NOT NULL DEFAULT 0,
    itpm_capacity         INTEGER      NOT NULL DEFAULT 0,
    otpm_capacity         INTEGER      NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_model_deployments_group ON model_deployments (model_group_id);

CREATE TABLE IF NOT EXISTS model_access_groups (
    id                  VARCHAR(64)  PRIMARY KEY,
    org_id              VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                VARCHAR(255) NOT NULL,
    description         TEXT         NOT NULL DEFAULT '',
    max_budget_micros   BIGINT       NOT NULL DEFAULT 0,
    spent_micros        BIGINT       NOT NULL DEFAULT 0,
    budget_reset_period VARCHAR(32)  NOT NULL DEFAULT 'monthly',
    budget_reset_at     TIMESTAMPTZ,
    rpm_limit           INTEGER      NOT NULL DEFAULT 0,
    tpm_limit           INTEGER      NOT NULL DEFAULT 0,
    itpm_limit          INTEGER      NOT NULL DEFAULT 0,
    otpm_limit          INTEGER      NOT NULL DEFAULT 0,
    tpd_limit           BIGINT       NOT NULL DEFAULT 0,
    max_concurrent      INTEGER      NOT NULL DEFAULT 0,
    is_active           BOOLEAN      NOT NULL DEFAULT TRUE,
    metadata            JSONB        NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    allowed_mcp_servers TEXT[]       NOT NULL DEFAULT '{}'::text[],
    allowed_mcp_tools   TEXT[]       NOT NULL DEFAULT '{}'::text[],
    allowed_a2a_agents  TEXT[]       NOT NULL DEFAULT '{}'::text[],
    UNIQUE (org_id, name)
);

CREATE INDEX IF NOT EXISTS idx_model_access_groups_org_active ON model_access_groups (org_id, is_active);

CREATE TABLE IF NOT EXISTS model_access_group_members (
    id          VARCHAR(64)  PRIMARY KEY,
    org_id      VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    group_id    VARCHAR(64)  NOT NULL REFERENCES model_access_groups(id) ON DELETE CASCADE,
    member_type VARCHAR(32)  NOT NULL CHECK (member_type IN ('model', 'key', 'team', 'user', 'project', 'org')),
    member_id   VARCHAR(255) NOT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE (group_id, member_type, member_id)
);

CREATE INDEX IF NOT EXISTS idx_mag_members_group ON model_access_group_members (group_id);
CREATE INDEX IF NOT EXISTS idx_mag_members_org_type_id ON model_access_group_members (org_id, member_type, member_id);

CREATE TABLE IF NOT EXISTS deployment_ptu_shares (
    id            VARCHAR(64) PRIMARY KEY,
    org_id        VARCHAR(64) NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    deployment_id VARCHAR(64) NOT NULL REFERENCES model_deployments(id) ON DELETE CASCADE,
    team_id       VARCHAR(64) NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    reserved_rpm  INTEGER     NOT NULL DEFAULT 0,
    reserved_tpm  INTEGER     NOT NULL DEFAULT 0,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (deployment_id, team_id)
);

CREATE INDEX IF NOT EXISTS idx_deployment_ptu_shares_org_dep ON deployment_ptu_shares (org_id, deployment_id);
CREATE INDEX IF NOT EXISTS idx_deployment_ptu_shares_team ON deployment_ptu_shares (team_id);

CREATE TABLE IF NOT EXISTS priority_classes (
    id                  VARCHAR(64)      PRIMARY KEY,
    org_id              VARCHAR(64)      NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                VARCHAR(64)      NOT NULL,
    weight              DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    priority_rank       INTEGER          NOT NULL DEFAULT 0,
    max_borrow_multiple DOUBLE PRECISION NOT NULL DEFAULT 2.0,
    created_at          TIMESTAMPTZ      NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, name)
);

CREATE INDEX IF NOT EXISTS idx_priority_classes_org ON priority_classes (org_id, priority_rank);

-- =============================================================================
-- 3. Quotas & FinOps
-- =============================================================================

CREATE TABLE IF NOT EXISTS quota_policies (
    id                  VARCHAR(64)  PRIMARY KEY,
    org_id              VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    scope_type          VARCHAR(32)  NOT NULL,
    scope_id            VARCHAR(128) NOT NULL,
    model_pattern       VARCHAR(128) NOT NULL DEFAULT '*',
    rpm_limit           INTEGER      NOT NULL DEFAULT 0,
    tpm_limit           INTEGER      NOT NULL DEFAULT 0,
    itpm_limit          INTEGER      NOT NULL DEFAULT 0,
    otpm_limit          INTEGER      NOT NULL DEFAULT 0,
    tpd_limit           BIGINT       NOT NULL DEFAULT 0,
    max_concurrent      INTEGER      NOT NULL DEFAULT 0,
    max_budget_micros   BIGINT       NOT NULL DEFAULT 0,
    spent_micros        BIGINT       NOT NULL DEFAULT 0,
    budget_reset_period VARCHAR(32)  NOT NULL DEFAULT 'monthly',
    budget_reset_at     TIMESTAMPTZ,
    max_iterations      INTEGER      NOT NULL DEFAULT 0,
    window_ttl_sec      INTEGER      NOT NULL DEFAULT 0,
    is_active           BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    rpd_limit           BIGINT       NOT NULL DEFAULT 0,
    UNIQUE (org_id, scope_type, scope_id, model_pattern)
);

CREATE INDEX IF NOT EXISTS idx_quota_policies_org_scope ON quota_policies (org_id, scope_type, scope_id);

CREATE TABLE IF NOT EXISTS budget_window_limits (
    id                      VARCHAR(64)  PRIMARY KEY,
    org_id                  VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    scope_type              VARCHAR(32)  NOT NULL,
    scope_id                VARCHAR(128) NOT NULL,
    window_type             VARCHAR(32)  NOT NULL,
    max_budget_micros       BIGINT       NOT NULL DEFAULT 0,
    spent_micros            BIGINT       NOT NULL DEFAULT 0,
    window_reset_at         TIMESTAMPTZ  NOT NULL,
    created_at              TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    rolling_hold_micros     BIGINT       NOT NULL DEFAULT 0,
    rolling_hold_expires_at TIMESTAMPTZ,
    UNIQUE (org_id, scope_type, scope_id, window_type)
);

CREATE INDEX IF NOT EXISTS idx_budget_window_limits_org_scope
    ON budget_window_limits (org_id, scope_type, scope_id);
CREATE INDEX IF NOT EXISTS idx_budget_window_limits_reset_at
    ON budget_window_limits (window_reset_at);

CREATE TABLE IF NOT EXISTS spend_logs (
    id                        TEXT         PRIMARY KEY DEFAULT gen_random_uuid()::text,
    request_id                TEXT         NOT NULL,
    org_id                    VARCHAR(64)  NOT NULL,
    team_id                   VARCHAR(64),
    user_id                   VARCHAR(64),
    virtual_key_id            VARCHAR(64),
    endpoint                  VARCHAR(128) NOT NULL,
    requested_model           VARCHAR(128) NOT NULL,
    resolved_model            VARCHAR(128) NOT NULL,
    provider                  VARCHAR(32)  NOT NULL,
    deployment_id             VARCHAR(64),
    prompt_tokens             INTEGER      NOT NULL DEFAULT 0,
    completion_tokens         INTEGER      NOT NULL DEFAULT 0,
    cached_tokens             INTEGER      NOT NULL DEFAULT 0,
    reasoning_tokens          INTEGER      NOT NULL DEFAULT 0,
    total_tokens              INTEGER      NOT NULL DEFAULT 0,
    cost_micros               BIGINT       NOT NULL DEFAULT 0,
    latency_ms                BIGINT       NOT NULL DEFAULT 0,
    ttft_ms                   BIGINT       NOT NULL DEFAULT 0,
    status_code               INTEGER      NOT NULL DEFAULT 200,
    is_stream                 BOOLEAN      NOT NULL DEFAULT FALSE,
    cache_hit                 BOOLEAN      NOT NULL DEFAULT FALSE,
    fallback_attempted        BOOLEAN      NOT NULL DEFAULT FALSE,
    retry_count               INTEGER      NOT NULL DEFAULT 0,
    error_message             TEXT,
    created_at                TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    pricing_version           INTEGER      NOT NULL DEFAULT 1,
    trace_id                  VARCHAR(64),
    protocol                  VARCHAR(32)  NOT NULL DEFAULT 'inference',
    protocol_target           VARCHAR(255),
    pricing_status            VARCHAR(32)  NOT NULL DEFAULT 'unrecorded',
    pricing_provenance_source VARCHAR(255),
    modality                  VARCHAR(32)  NOT NULL DEFAULT 'chat',
    modality_units            JSONB        DEFAULT '{}'::jsonb,
    end_user_id               VARCHAR(255),
    tags                      TEXT[]       NOT NULL DEFAULT '{}'::text[],
    session_id                VARCHAR(255),
    project_id                VARCHAR(64),
    model_access_group_ids    TEXT[]       NOT NULL DEFAULT '{}'::text[],
    matched_quota_policy_ids  TEXT[]       NOT NULL DEFAULT '{}'::text[]
);

CREATE INDEX IF NOT EXISTS idx_spend_logs_created_at_retention ON spend_logs (created_at);
CREATE INDEX IF NOT EXISTS idx_spend_logs_key_created ON spend_logs (virtual_key_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_spend_logs_org_created ON spend_logs (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_spend_logs_org_created_summary ON spend_logs (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_spend_logs_org_dep_created
    ON spend_logs (org_id, deployment_id, created_at DESC)
    WHERE deployment_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_spend_logs_org_modality_created ON spend_logs (org_id, modality, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_spend_logs_org_team ON spend_logs (org_id, team_id);
CREATE INDEX IF NOT EXISTS idx_spend_logs_org_team_user_created ON spend_logs (org_id, team_id, user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_spend_logs_org_user ON spend_logs (org_id, user_id);
CREATE INDEX IF NOT EXISTS idx_spend_logs_pricing_status ON spend_logs (pricing_status);
CREATE INDEX IF NOT EXISTS idx_spend_logs_project_created ON spend_logs (org_id, project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_spend_logs_protocol ON spend_logs (protocol, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_spend_logs_provider_model ON spend_logs (provider, resolved_model);
CREATE INDEX IF NOT EXISTS idx_spend_logs_trace_id ON spend_logs (trace_id);

CREATE TABLE IF NOT EXISTS stream_accounting_sessions (
    request_id                 TEXT        PRIMARY KEY,
    org_id                     TEXT        NOT NULL,
    team_id                    TEXT        NOT NULL DEFAULT '',
    user_id                    TEXT        NOT NULL DEFAULT '',
    virtual_key_id             TEXT        NOT NULL DEFAULT '',
    endpoint                   TEXT        NOT NULL,
    requested_model            TEXT        NOT NULL,
    winning_deployment_id      TEXT        NOT NULL DEFAULT '',
    provider                   TEXT        NOT NULL DEFAULT '',
    candidate_deployment_ids   JSONB       NOT NULL DEFAULT '[]'::jsonb,
    status                     TEXT        NOT NULL CHECK (status IN ('request_started', 'request_settled', 'settled_adjusted', 'abandoned')),
    reservation_tokens         BIGINT      NOT NULL DEFAULT 0,
    usage                      JSONB       NOT NULL DEFAULT '{}'::jsonb,
    cost_micros                BIGINT      NOT NULL DEFAULT 0,
    status_code                INTEGER     NOT NULL DEFAULT 0,
    error_code                 TEXT        NOT NULL DEFAULT '',
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    settled_at                 TIMESTAMPTZ,
    settlement_id              TEXT        NOT NULL DEFAULT '',
    recovered_estimated_micros BIGINT      NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_stream_accounting_active_updated
    ON stream_accounting_sessions (status, updated_at)
    WHERE status = 'request_started';
CREATE INDEX IF NOT EXISTS idx_stream_accounting_started_updated
    ON stream_accounting_sessions (updated_at)
    WHERE status = 'request_started';

CREATE TABLE IF NOT EXISTS quota_recovery_operations (
    operation_id  TEXT        PRIMARY KEY,
    request_id    TEXT        NOT NULL DEFAULT '',
    org_id        TEXT        NOT NULL DEFAULT '',
    status        TEXT        NOT NULL CHECK (status IN ('pending', 'completed')),
    compensations JSONB       NOT NULL,
    lease_until   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error    TEXT        NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_quota_recovery_pending_lease
    ON quota_recovery_operations (lease_until)
    WHERE status = 'pending';

CREATE TABLE IF NOT EXISTS budget_reset_outbox (
    id           UUID        PRIMARY KEY,
    scope        TEXT        NOT NULL CHECK (scope IN ('org', 'team', 'user', 'key')),
    entity_id    TEXT        NOT NULL,
    org_id       TEXT        NOT NULL,
    reset_at     TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_budget_reset_outbox_pending
    ON budget_reset_outbox (created_at)
    WHERE delivered_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_budget_reset_outbox_scope_epoch
    ON budget_reset_outbox (org_id, scope, entity_id, reset_at DESC);

-- =============================================================================
-- 4. Guardrails
-- =============================================================================

CREATE TABLE IF NOT EXISTS guardrail_policies (
    org_id                     VARCHAR(64) PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    enable_prompt_injection    BOOLEAN     NOT NULL DEFAULT FALSE,
    prompt_injection_action    VARCHAR(32) NOT NULL DEFAULT 'block',
    enable_pii_detection       BOOLEAN     NOT NULL DEFAULT FALSE,
    pii_action                 VARCHAR(32) NOT NULL DEFAULT 'redact',
    enable_secret_detection    BOOLEAN     NOT NULL DEFAULT FALSE,
    secret_action              VARCHAR(32) NOT NULL DEFAULT 'redact',
    blocked_keywords           TEXT[]      NOT NULL DEFAULT '{}'::text[],
    redact_output_pii          BOOLEAN     NOT NULL DEFAULT FALSE,
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    mode                       VARCHAR(32) NOT NULL DEFAULT 'enforce',
    scan_all_roles             BOOLEAN     NOT NULL DEFAULT TRUE,
    enable_toxicity_filter     BOOLEAN     NOT NULL DEFAULT FALSE,
    toxicity_action            VARCHAR(32) NOT NULL DEFAULT 'block',
    toxicity_threshold         VARCHAR(32) NOT NULL DEFAULT 'medium',
    enabled_content_categories TEXT[]      NOT NULL DEFAULT '{}'::text[],
    content_exceptions         TEXT[]      NOT NULL DEFAULT '{}'::text[],
    blocked_patterns           TEXT[]      NOT NULL DEFAULT '{}'::text[]
);

CREATE TABLE IF NOT EXISTS guardrail_definitions (
    id                VARCHAR(64)  PRIMARY KEY DEFAULT gen_random_uuid()::text,
    org_id            VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name              VARCHAR(255) NOT NULL,
    provider          VARCHAR(64)  NOT NULL,
    hooks             JSONB        NOT NULL DEFAULT '[]'::jsonb,
    timeout_ms        INTEGER      NOT NULL DEFAULT 0,
    fail_open         BOOLEAN      NOT NULL DEFAULT FALSE,
    precedence        INTEGER      NOT NULL DEFAULT 0,
    config            JSONB        NOT NULL DEFAULT '{}'::jsonb,
    encrypted_secrets TEXT         NOT NULL DEFAULT '',
    encrypted_dek     TEXT         NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    enabled           BOOLEAN      NOT NULL DEFAULT TRUE
);

CREATE INDEX IF NOT EXISTS idx_guardrail_defs_org_enabled ON guardrail_definitions (org_id, enabled);
CREATE INDEX IF NOT EXISTS idx_guardrail_defs_org_name ON guardrail_definitions (org_id, name);
CREATE INDEX IF NOT EXISTS idx_guardrail_defs_org_precedence ON guardrail_definitions (org_id, precedence, created_at);

-- =============================================================================
-- 5. MCP & A2A Protocols
-- =============================================================================

CREATE TABLE IF NOT EXISTS mcp_runtime_settings (
    id                       VARCHAR(32)  PRIMARY KEY DEFAULT 'default',
    active_protocol_version  VARCHAR(32)  NOT NULL DEFAULT '2026-07-28',
    strict_schema_validation BOOLEAN      NOT NULL DEFAULT FALSE,
    updated_by               VARCHAR(255) NOT NULL DEFAULT 'system',
    updated_at               TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS mcp_servers (
    id                     VARCHAR(64)  PRIMARY KEY DEFAULT gen_random_uuid()::text,
    org_id                 VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                   VARCHAR(255) NOT NULL,
    slug                   VARCHAR(128) NOT NULL,
    protocol_version       VARCHAR(32)  NOT NULL DEFAULT '2026-07-28',
    transport_type         VARCHAR(32)  NOT NULL DEFAULT 'streamable_http',
    endpoint_url           TEXT         NOT NULL,
    config_version         BIGINT       NOT NULL DEFAULT 1,
    auth_type              VARCHAR(32)  NOT NULL DEFAULT 'none',
    encrypted_auth_secret  TEXT,
    encrypted_auth_dek     TEXT,
    static_headers         JSONB,
    oauth2_endpoint        TEXT,
    oauth2_client_id       VARCHAR(255),
    oauth2_scopes          TEXT[],
    pinned_tool_hash       VARCHAR(128),
    is_active              BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at             TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    rpm_limit              INTEGER      NOT NULL DEFAULT 0,
    allowed_client_headers TEXT[]       NOT NULL DEFAULT '{}'::text[]
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_mcp_servers_org_slug ON mcp_servers (org_id, slug);

CREATE TABLE IF NOT EXISTS mcp_tools (
    id                   VARCHAR(64)  PRIMARY KEY DEFAULT gen_random_uuid()::text,
    server_id            VARCHAR(64)  NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE,
    org_id               VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                 VARCHAR(255) NOT NULL,
    description          TEXT,
    input_schema         JSONB,
    tool_def_hash        VARCHAR(128) NOT NULL,
    cost_per_call_micros BIGINT       NOT NULL DEFAULT 0,
    is_active            BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at           TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_mcp_tools_server_name ON mcp_tools (server_id, name);

CREATE TABLE IF NOT EXISTS mcp_toolsets (
    id         VARCHAR(64)  PRIMARY KEY DEFAULT gen_random_uuid()::text,
    org_id     VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name       VARCHAR(255) NOT NULL,
    slug       VARCHAR(128) NOT NULL,
    tool_ids   TEXT[]       NOT NULL DEFAULT '{}'::text[],
    is_active  BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_mcp_toolsets_org_slug ON mcp_toolsets (org_id, slug);

CREATE TABLE IF NOT EXISTS mcp_user_credentials (
    id              VARCHAR(64) PRIMARY KEY DEFAULT gen_random_uuid()::text,
    server_id       VARCHAR(64) NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE,
    user_id         VARCHAR(64) NOT NULL,
    org_id          VARCHAR(64) NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    encrypted_token TEXT        NOT NULL,
    encrypted_dek   TEXT        NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_mcp_user_creds_server_user ON mcp_user_credentials (server_id, user_id);

CREATE TABLE IF NOT EXISTS a2a_agents (
    id                     VARCHAR(64)  PRIMARY KEY DEFAULT gen_random_uuid()::text,
    org_id                 VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                   VARCHAR(255) NOT NULL,
    slug                   VARCHAR(128) NOT NULL,
    endpoint_url           TEXT         NOT NULL,
    agent_card_url         TEXT,
    agent_card_json        TEXT,
    task_visibility_mode   VARCHAR(32)  NOT NULL DEFAULT 'key_strict',
    auth_type              VARCHAR(32)  NOT NULL DEFAULT 'none',
    encrypted_auth_secret  TEXT,
    encrypted_auth_dek     TEXT,
    max_task_iterations    INTEGER      NOT NULL DEFAULT 50,
    max_task_budget_micros BIGINT       NOT NULL DEFAULT 0,
    is_active              BOOLEAN      NOT NULL DEFAULT TRUE,
    is_killed              BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at             TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    is_public              BOOLEAN      NOT NULL DEFAULT FALSE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_a2a_agents_org_slug ON a2a_agents (org_id, slug);

CREATE TABLE IF NOT EXISTS a2a_tasks (
    id                  VARCHAR(64)  PRIMARY KEY DEFAULT gen_random_uuid()::text,
    agent_id            VARCHAR(64)  NOT NULL REFERENCES a2a_agents(id) ON DELETE CASCADE,
    org_id              VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    team_id             VARCHAR(64),
    virtual_key_id      VARCHAR(64)  NOT NULL,
    user_id             VARCHAR(64),
    client_task_id      VARCHAR(255),
    state               VARCHAR(32)  NOT NULL DEFAULT 'submitted',
    last_event_seq      BIGINT       NOT NULL DEFAULT 0,
    input_message_json  TEXT,
    output_message_json TEXT,
    total_cost_micros   BIGINT       NOT NULL DEFAULT 0,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    completed_at        TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_a2a_tasks_agent ON a2a_tasks (agent_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_a2a_tasks_virtual_key ON a2a_tasks (virtual_key_id, state);

CREATE TABLE IF NOT EXISTS a2a_task_events (
    id           VARCHAR(64) PRIMARY KEY DEFAULT gen_random_uuid()::text,
    task_id      VARCHAR(64) NOT NULL REFERENCES a2a_tasks(id) ON DELETE CASCADE,
    event_seq    BIGINT      NOT NULL,
    event_type   VARCHAR(64) NOT NULL,
    payload_json TEXT        NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_a2a_task_events_seq ON a2a_task_events (task_id, event_seq);

CREATE TABLE IF NOT EXISTS a2a_push_notification_configs (
    id         VARCHAR(64) PRIMARY KEY DEFAULT gen_random_uuid()::text,
    task_id    VARCHAR(64) NOT NULL REFERENCES a2a_tasks(id) ON DELETE CASCADE,
    target_url TEXT        NOT NULL,
    auth_token TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_a2a_push_configs_task ON a2a_push_notification_configs (task_id);

CREATE TABLE IF NOT EXISTS a2a_outbox_events (
    id              VARCHAR(64) PRIMARY KEY DEFAULT gen_random_uuid()::text,
    task_id         VARCHAR(64) NOT NULL REFERENCES a2a_tasks(id) ON DELETE CASCADE,
    event_type      VARCHAR(64) NOT NULL,
    target_url      TEXT        NOT NULL,
    payload_json    TEXT        NOT NULL,
    status          VARCHAR(32) NOT NULL DEFAULT 'pending',
    attempt_count   INTEGER     NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_a2a_outbox_pending
    ON a2a_outbox_events (status, next_attempt_at)
    WHERE status = 'pending';

CREATE TABLE IF NOT EXISTS a2a_stream_publications (
    id              VARCHAR(64) PRIMARY KEY DEFAULT gen_random_uuid()::text,
    task_id         VARCHAR(64) NOT NULL REFERENCES a2a_tasks(id) ON DELETE CASCADE,
    event_seq       BIGINT      NOT NULL,
    payload_json    TEXT        NOT NULL,
    published       BOOLEAN     NOT NULL DEFAULT FALSE,
    attempt_count   INTEGER     NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_a2a_stream_pub_pending
    ON a2a_stream_publications (published, next_attempt_at)
    WHERE NOT published;

-- =============================================================================
-- 6. Files, Batches & HA Outboxes
-- =============================================================================

CREATE TABLE IF NOT EXISTS files (
    id                VARCHAR(64)  PRIMARY KEY,
    org_id            VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    team_id           VARCHAR(64)  REFERENCES teams(id) ON DELETE SET NULL,
    user_id           VARCHAR(64)  REFERENCES users(id) ON DELETE SET NULL,
    bytes             BIGINT       NOT NULL,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    filename          VARCHAR(255) NOT NULL,
    purpose           VARCHAR(64)  NOT NULL,
    status            VARCHAR(32)  NOT NULL DEFAULT 'uploaded',
    content_sha256    VARCHAR(64)  NOT NULL,
    storage_path      TEXT         NOT NULL,
    upstream_provider VARCHAR(64),
    upstream_id       VARCHAR(128),
    expires_at        TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_files_org_purpose ON files (org_id, purpose);
CREATE INDEX IF NOT EXISTS idx_files_org_sha ON files (org_id, content_sha256);

CREATE TABLE IF NOT EXISTS batches (
    id                   VARCHAR(64)  PRIMARY KEY,
    org_id               VARCHAR(64)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    team_id              VARCHAR(64)  REFERENCES teams(id) ON DELETE SET NULL,
    input_file_id        VARCHAR(64)  NOT NULL REFERENCES files(id),
    output_file_id       VARCHAR(64)  REFERENCES files(id),
    error_file_id        VARCHAR(64)  REFERENCES files(id),
    endpoint             VARCHAR(128) NOT NULL,
    status               VARCHAR(32)  NOT NULL DEFAULT 'validating',
    completion_window    VARCHAR(32)  NOT NULL,
    created_at           TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    completed_at         TIMESTAMPTZ,
    metadata             JSONB        DEFAULT '{}'::jsonb,
    request_counts       JSONB        DEFAULT '{"total": 0, "failed": 0, "completed": 0}'::jsonb,
    upstream_provider    VARCHAR(64),
    upstream_id          VARCHAR(128),
    estimated_tokens     BIGINT       NOT NULL DEFAULT 0,
    reserved_cost_micros BIGINT       NOT NULL DEFAULT 0,
    lease_owner          VARCHAR(128),
    lease_until          TIMESTAMPTZ,
    attempt_count        INTEGER      NOT NULL DEFAULT 0,
    checkpoint_line      BIGINT       NOT NULL DEFAULT 0,
    last_error           TEXT         NOT NULL DEFAULT '',
    virtual_key_id       TEXT         NOT NULL DEFAULT '',
    user_id              TEXT         NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_batches_claimable
    ON batches (status, lease_until, created_at)
    WHERE status IN ('validating', 'in_progress', 'cancelling');
CREATE INDEX IF NOT EXISTS idx_batches_org_status ON batches (org_id, status);

CREATE TABLE IF NOT EXISTS outbox_capacity_gauges (
    outbox_name   VARCHAR(64) NOT NULL,
    pending_count BIGINT      NOT NULL DEFAULT 0 CHECK (pending_count >= 0),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    shard_id      SMALLINT    NOT NULL DEFAULT 0 CHECK (shard_id >= 0 AND shard_id < 16),
    PRIMARY KEY (outbox_name, shard_id)
);

CREATE TABLE IF NOT EXISTS spend_event_outbox (
    id              TEXT        PRIMARY KEY,
    payload_json    JSONB       NOT NULL,
    status          VARCHAR(16) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'delivered', 'dead_letter')),
    attempt_count   INTEGER     NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    locked_at       TIMESTAMPTZ,
    last_error      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    gauge_shard     SMALLINT    NOT NULL DEFAULT 0 CHECK (gauge_shard >= 0 AND gauge_shard < 16)
);

CREATE INDEX IF NOT EXISTS idx_spend_event_outbox_pending
    ON spend_event_outbox (next_attempt_at, created_at)
    WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_spend_event_outbox_stale
    ON spend_event_outbox (locked_at)
    WHERE status = 'processing';

CREATE TABLE IF NOT EXISTS audit_siem_outbox (
    id              VARCHAR(64)  PRIMARY KEY,
    audit_log_id    VARCHAR(64),
    idempotency_key VARCHAR(128) NOT NULL UNIQUE,
    payload_json    JSONB        NOT NULL,
    status          VARCHAR(24)  NOT NULL DEFAULT 'pending',
    lease_owner     VARCHAR(128),
    lease_until     TIMESTAMPTZ,
    attempt_count   INTEGER      NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    last_error      TEXT         NOT NULL DEFAULT '',
    delivered_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    gauge_shard     SMALLINT     NOT NULL DEFAULT 0 CHECK (gauge_shard >= 0 AND gauge_shard < 16)
);

CREATE INDEX IF NOT EXISTS idx_audit_siem_outbox_claimable
    ON audit_siem_outbox (status, next_attempt_at, created_at)
    WHERE status IN ('pending', 'processing');
CREATE INDEX IF NOT EXISTS idx_audit_siem_outbox_delivered_prune
    ON audit_siem_outbox (delivered_at)
    WHERE status = 'delivered';

-- =============================================================================
-- 7. Idempotent Baseline Seed Rows
-- =============================================================================

INSERT INTO mcp_runtime_settings (id, active_protocol_version, strict_schema_validation, updated_by)
VALUES ('default', '2026-07-28', FALSE, 'system')
ON CONFLICT (id) DO NOTHING;

INSERT INTO outbox_capacity_gauges (outbox_name, shard_id, pending_count)
SELECT o.name, s, 0
FROM (VALUES ('spend'), ('audit_siem')) AS o(name)
CROSS JOIN generate_series(0, 15) AS s
ON CONFLICT (outbox_name, shard_id) DO NOTHING;

INSERT INTO global_models (
    id, provider, model_name, display_name, max_input_tokens, max_output_tokens,
    supports_streaming, supports_tools, supports_vision, supports_reasoning, supports_embeddings,
    input_cost_micros_per_1m, output_cost_micros_per_1m, cached_input_cost_micros_per_1m, reasoning_cost_micros_per_1m,
    pricing_version, pricing_status, pricing_provenance_source, pricing_effective_date,
    lifecycle_status, capabilities, supported_operations, supports_inference
) VALUES
    (
        'groq/llama-3.1-8b-instant', 'groq', 'llama-3.1-8b-instant', 'Groq Llama 3.1 8B Instant',
        131072, 8192, TRUE, TRUE, FALSE, FALSE, FALSE,
        50000, 80000, 0, 0,
        1, 'verified', 'official-vendor-pricing-2025', '2025-05-01',
        'active', '{"streaming":"supported","tools":"supported"}'::jsonb, '["chat","completion"]'::jsonb, TRUE
    ),
    (
        'openrouter/openai/gpt-4o-mini', 'openrouter', 'openai/gpt-4o-mini', 'OpenRouter OpenAI GPT-4o Mini',
        128000, 16384, TRUE, TRUE, TRUE, FALSE, FALSE,
        150000, 600000, 0, 0,
        1, 'verified', 'official-vendor-pricing-2025', '2025-05-01',
        'active', '{"streaming":"supported","tools":"supported","vision":"supported"}'::jsonb, '["chat"]'::jsonb, TRUE
    ),
    (
        'ollama/qwen2.5:0.5b', 'ollama', 'qwen2.5:0.5b', 'Ollama Qwen 2.5 0.5B',
        32768, 8192, TRUE, TRUE, FALSE, FALSE, FALSE,
        0, 0, 0, 0,
        1, 'verified', 'self-hosted-ollama-default', '2026-11-25',
        'active', '{"streaming":"supported","tools":"supported","structured_outputs":"supported"}'::jsonb, '["chat","completion"]'::jsonb, TRUE
    ),
    (
        'ollama/all-minilm:latest', 'ollama', 'all-minilm:latest', 'Ollama All-MiniLM Embeddings',
        512, 384, FALSE, FALSE, FALSE, FALSE, TRUE,
        0, 0, 0, 0,
        1, 'verified', 'self-hosted-ollama-default', '2026-11-25',
        'active', '{"embeddings":"supported"}'::jsonb, '["embedding"]'::jsonb, TRUE
    ),
    (
        'gemini/gemini-2.5-flash', 'gemini', 'gemini-2.5-flash', 'Google Gemini 2.5 Flash',
        1048576, 65536, TRUE, TRUE, TRUE, TRUE, FALSE,
        300000, 2500000, 30000, 2500000,
        1, 'verified', 'official-vendor-pricing-2025', '2025-05-01',
        'active', '{"streaming":"supported","tools":"supported","vision":"supported","reasoning":"supported","structured_outputs":"supported"}'::jsonb, '["chat"]'::jsonb, TRUE
    ),
    (
        'gemini/gemini-2.5-pro', 'gemini', 'gemini-2.5-pro', 'Google Gemini 2.5 Pro',
        1048576, 65536, TRUE, TRUE, TRUE, TRUE, FALSE,
        1250000, 10000000, 125000, 10000000,
        1, 'verified', 'official-vendor-pricing-2025', '2025-05-01',
        'active', '{"streaming":"supported","tools":"supported","vision":"supported","reasoning":"supported","structured_outputs":"supported"}'::jsonb, '["chat"]'::jsonb, TRUE
    ),
    (
        'gemini/gemini-2.5-flash-lite', 'gemini', 'gemini-2.5-flash-lite', 'Google Gemini 2.5 Flash-Lite',
        1048576, 65536, TRUE, TRUE, TRUE, TRUE, FALSE,
        100000, 400000, 10000, 400000,
        1, 'verified', 'official-vendor-pricing-2025', '2025-05-01',
        'active', '{"streaming":"supported","tools":"supported","vision":"supported","reasoning":"supported","structured_outputs":"supported"}'::jsonb, '["chat"]'::jsonb, TRUE
    ),
    (
        'gemini/gemini-embedding-001', 'gemini', 'gemini-embedding-001', 'Google Gemini Embedding 001',
        2048, 3072, FALSE, FALSE, FALSE, FALSE, TRUE,
        150000, 0, 0, 0,
        1, 'verified', 'official-vendor-pricing-2025', '2025-05-01',
        'active', '{"embeddings":"supported"}'::jsonb, '["embedding"]'::jsonb, TRUE
    ),
    (
        'openai/omni-moderation-latest', 'openai', 'omni-moderation-latest', 'OpenAI Omni Moderation Latest',
        32768, 0, FALSE, FALSE, TRUE, FALSE, FALSE,
        0, 0, 0, 0,
        1, 'verified', 'openai-moderation-free-tier', '2026-01-01',
        'active', '{"moderation":"supported","vision":"supported"}'::jsonb, '["moderation"]'::jsonb, FALSE
    ),
    (
        'openai/text-moderation-latest', 'openai', 'text-moderation-latest', 'OpenAI Text Moderation Latest',
        32768, 0, FALSE, FALSE, FALSE, FALSE, FALSE,
        0, 0, 0, 0,
        1, 'verified', 'openai-moderation-free-tier', '2026-01-01',
        'active', '{"moderation":"supported"}'::jsonb, '["moderation"]'::jsonb, FALSE
    )
ON CONFLICT (id) DO NOTHING;
