-- Migration 0048: Add modality pricing audit columns to model_pricing_history
-- so image and audio pricing updates via PUT /admin/v1/catalogue/models/{id}
-- and PUT /admin/v1/models/{id}/pricing retain a complete versioned audit trail.

ALTER TABLE model_pricing_history
    ADD COLUMN IF NOT EXISTS image_cost_micros_base BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS image_cost_micros_hd BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS audio_stt_cost_micros_per_second BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS audio_tts_cost_micros_per_1k_chars BIGINT NOT NULL DEFAULT 0;
