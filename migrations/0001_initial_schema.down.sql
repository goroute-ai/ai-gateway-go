-- =============================================================================
-- GoRoute AI Gateway — Consolidated Initial PostgreSQL Schema Rollback (0001)
-- =============================================================================
-- Drops all GoRoute application tables in reverse dependency order.
-- Do not wrap in BEGIN or COMMIT statements; callers control transaction boundaries.
-- =============================================================================

-- 6. Files, Batches & HA Outboxes
DROP TABLE IF EXISTS audit_siem_outbox CASCADE;
DROP TABLE IF EXISTS spend_event_outbox CASCADE;
DROP TABLE IF EXISTS outbox_capacity_gauges CASCADE;
DROP TABLE IF EXISTS batches CASCADE;
DROP TABLE IF EXISTS files CASCADE;

-- 5. MCP & A2A Protocols
DROP TABLE IF EXISTS a2a_stream_publications CASCADE;
DROP TABLE IF EXISTS a2a_outbox_events CASCADE;
DROP TABLE IF EXISTS a2a_push_notification_configs CASCADE;
DROP TABLE IF EXISTS a2a_task_events CASCADE;
DROP TABLE IF EXISTS a2a_tasks CASCADE;
DROP TABLE IF EXISTS a2a_agents CASCADE;
DROP TABLE IF EXISTS mcp_user_credentials CASCADE;
DROP TABLE IF EXISTS mcp_toolsets CASCADE;
DROP TABLE IF EXISTS mcp_tools CASCADE;
DROP TABLE IF EXISTS mcp_servers CASCADE;
DROP TABLE IF EXISTS mcp_runtime_settings CASCADE;

-- 4. Guardrails
DROP TABLE IF EXISTS guardrail_definitions CASCADE;
DROP TABLE IF EXISTS guardrail_policies CASCADE;

-- 3. Quotas & FinOps
DROP TABLE IF EXISTS budget_reset_outbox CASCADE;
DROP TABLE IF EXISTS quota_recovery_operations CASCADE;
DROP TABLE IF EXISTS stream_accounting_sessions CASCADE;
DROP TABLE IF EXISTS spend_logs CASCADE;
DROP TABLE IF EXISTS budget_window_limits CASCADE;
DROP TABLE IF EXISTS quota_policies CASCADE;

-- 2. Model Catalogue, Routing & Provider Credentials
DROP TABLE IF EXISTS priority_classes CASCADE;
DROP TABLE IF EXISTS deployment_ptu_shares CASCADE;
DROP TABLE IF EXISTS model_access_group_members CASCADE;
DROP TABLE IF EXISTS model_access_groups CASCADE;
DROP TABLE IF EXISTS model_deployments CASCADE;
DROP TABLE IF EXISTS model_groups CASCADE;
DROP TABLE IF EXISTS provider_credentials CASCADE;
DROP TABLE IF EXISTS org_model_policies CASCADE;
DROP TABLE IF EXISTS org_provider_subscriptions CASCADE;
DROP TABLE IF EXISTS model_pricing_history CASCADE;
DROP TABLE IF EXISTS global_models CASCADE;

-- 1. Tenants, Identity & Access Control
DROP TABLE IF EXISTS audit_logs CASCADE;
DROP TABLE IF EXISTS kek_state CASCADE;
DROP TABLE IF EXISTS auth_invalidation_cursors CASCADE;
DROP TABLE IF EXISTS auth_invalidation_events CASCADE;
DROP TABLE IF EXISTS operator_sessions CASCADE;
DROP TABLE IF EXISTS tags CASCADE;
DROP TABLE IF EXISTS end_users CASCADE;
DROP TABLE IF EXISTS access_group_rules CASCADE;
DROP TABLE IF EXISTS jwt_key_mappings CASCADE;
DROP TABLE IF EXISTS virtual_key_deprecated_hashes CASCADE;
DROP TABLE IF EXISTS virtual_keys CASCADE;
DROP TABLE IF EXISTS team_memberships CASCADE;
DROP TABLE IF EXISTS projects CASCADE;
DROP TABLE IF EXISTS users CASCADE;
DROP TABLE IF EXISTS teams CASCADE;
DROP TABLE IF EXISTS organizations CASCADE;
