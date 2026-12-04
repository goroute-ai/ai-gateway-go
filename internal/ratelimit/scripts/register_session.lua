-- Bounded per-key active session cardinality guard.
-- KEYS[1]: session zset for (org, key)
-- ARGV[1]: session_id
-- ARGV[2]: now (unix seconds)
-- ARGV[3]: session ttl seconds
-- ARGV[4]: max active sessions
--
-- Returns 1 when the session is already tracked or admitted, 0 when the cap is reached.

local session_id = ARGV[1] or ""
local now = tonumber(ARGV[2]) or 0
local ttl = tonumber(ARGV[3]) or 86400
local max_sessions = tonumber(ARGV[4]) or 0
local key = KEYS[1]
if session_id == "" then
    return 1
end

redis.call("ZREMRANGEBYSCORE", key, "-inf", now)
local expires = now + ttl
if redis.call("ZSCORE", key, session_id) then
    redis.call("ZADD", key, expires, session_id)
    redis.call("EXPIRE", key, ttl + 60)
    return 1
end
local count = tonumber(redis.call("ZCARD", key) or "0")
if max_sessions > 0 and count >= max_sessions then
    return 0
end
redis.call("ZADD", key, expires, session_id)
redis.call("EXPIRE", key, ttl + 60)
return 1
