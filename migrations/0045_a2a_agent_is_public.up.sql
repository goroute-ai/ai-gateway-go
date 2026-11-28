-- Add explicit public discovery opt-in for A2A AgentCards (fail-closed default: FALSE).
ALTER TABLE a2a_agents
    ADD COLUMN IF NOT EXISTS is_public BOOLEAN NOT NULL DEFAULT FALSE;
