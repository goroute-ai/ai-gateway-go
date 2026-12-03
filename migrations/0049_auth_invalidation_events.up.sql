-- Durable transactional authentication invalidation log and per-replica replay cursors.
-- Security mutations append rows in the same PostgreSQL transaction so replicas recover
-- revocations across Redis outages, Pub/Sub disconnects, and restarts without stale cache leaks.

CREATE TABLE IF NOT EXISTS auth_invalidation_events (
    seq BIGSERIAL PRIMARY KEY,
    event_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    key_hash TEXT NOT NULL DEFAULT '',
    org_id TEXT NOT NULL DEFAULT '',
    team_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_auth_invalidation_events_created_at
    ON auth_invalidation_events (created_at);

CREATE TABLE IF NOT EXISTS auth_invalidation_cursors (
    replica_id TEXT PRIMARY KEY,
    last_seq BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
