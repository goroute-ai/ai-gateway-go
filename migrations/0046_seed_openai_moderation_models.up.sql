-- Migration 0046: Seed verified free-tier OpenAI moderation models.
-- OpenAI's moderation endpoints are zero-cost; attesting provenance enables
-- budgeted organizations to call /v1/moderations safely under fail-closed finops.

INSERT INTO global_models (
    id, provider, model_name, display_name, max_input_tokens, max_output_tokens,
    supports_streaming, supports_tools, supports_vision, supports_reasoning, supports_embeddings,
    input_cost_micros_per_1m, output_cost_micros_per_1m, pricing_version, pricing_status,
    pricing_provenance_source, pricing_effective_date, lifecycle_status, capabilities,
    supported_operations, supports_inference
) VALUES
    (
        'openai/omni-moderation-latest', 'openai', 'omni-moderation-latest', 'OpenAI Omni Moderation Latest',
        32768, 0, FALSE, FALSE, TRUE, FALSE, FALSE,
        0, 0, 1, 'verified', 'openai-moderation-free-tier', '2026-01-01', 'active',
        '{"moderation":"supported","vision":"supported"}'::jsonb, '["moderation"]'::jsonb, FALSE
    ),
    (
        'openai/text-moderation-latest', 'openai', 'text-moderation-latest', 'OpenAI Text Moderation Latest',
        32768, 0, FALSE, FALSE, FALSE, FALSE, FALSE,
        0, 0, 1, 'verified', 'openai-moderation-free-tier', '2026-01-01', 'active',
        '{"moderation":"supported"}'::jsonb, '["moderation"]'::jsonb, FALSE
    )
ON CONFLICT (id) DO NOTHING;
