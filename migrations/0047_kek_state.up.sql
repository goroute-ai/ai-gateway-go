-- Migration 0047: Authoritative Vault KEK state tracking for multi-replica HA coordination.
-- Stores ONLY the non-secret SHA-256 fingerprint prefix of the active KEK (never key material).

CREATE TABLE IF NOT EXISTS kek_state (
    id                 INTEGER      PRIMARY KEY CHECK (id = 1),
    active_fingerprint VARCHAR(64)  NOT NULL,
    version            INTEGER      NOT NULL DEFAULT 1,
    rotated_at         TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    rotated_by         VARCHAR(255) NOT NULL DEFAULT 'system'
);
