-- Rollback Migration 0046: Remove seeded OpenAI moderation baseline models only if
-- they still carry the migration's provenance and have no dependent deployments.

DELETE FROM global_models gm
WHERE gm.id IN ('openai/omni-moderation-latest', 'openai/text-moderation-latest')
  AND gm.pricing_provenance_source = 'openai-moderation-free-tier'
  AND NOT EXISTS (
      SELECT 1 FROM model_deployments md WHERE md.global_model_id = gm.id
  );
