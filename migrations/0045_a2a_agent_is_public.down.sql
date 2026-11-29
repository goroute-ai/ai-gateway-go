-- Roll back explicit public discovery column on A2A agents.
ALTER TABLE a2a_agents
    DROP COLUMN IF EXISTS is_public;
