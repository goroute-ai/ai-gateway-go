-- Rollback Migration 0047: Drop authoritative Vault KEK coordination state table.

DROP TABLE IF EXISTS kek_state;
