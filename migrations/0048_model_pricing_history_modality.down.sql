-- Rollback Migration 0048: Remove modality pricing columns from model_pricing_history.

ALTER TABLE model_pricing_history
    DROP COLUMN IF EXISTS audio_tts_cost_micros_per_1k_chars,
    DROP COLUMN IF EXISTS audio_stt_cost_micros_per_second,
    DROP COLUMN IF EXISTS image_cost_micros_hd,
    DROP COLUMN IF EXISTS image_cost_micros_base;
