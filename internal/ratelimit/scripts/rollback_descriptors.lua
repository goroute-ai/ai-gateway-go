-- Explicitly roll back a descriptor admission acquired for fallback preflight so
-- RPM/RPD/ITPM/OTPM/TPM/TPD/concurrency/iterations never leak and any budget
-- reservation is released without charging spend.
--
-- Per-descriptor KEYS (11 keys per descriptor idx, kbase = idx * 11):
--   KEYS[kbase + 1]: rpm_key
--   KEYS[kbase + 2]: rpd_key
--   KEYS[kbase + 3]: tpm_key
--   KEYS[kbase + 4]: itpm_key
--   KEYS[kbase + 5]: otpm_key
--   KEYS[kbase + 6]: tpd_key
--   KEYS[kbase + 7]: zconc_key
--   KEYS[kbase + 8]: iter_key
--   KEYS[kbase + 9]: res_zset_key
--   KEYS[kbase + 10]: res_sum_key
--   KEYS[kbase + 11]: res_amounts_key
--
-- ARGV[1]: count
-- ARGV[2]: est_input
-- ARGV[3]: est_output
-- ARGV[4]: request_id
-- Per-descriptor flags (9 args per descriptor idx, abase = 4 + idx * 9):
--   has_rpm, has_rpd, has_tpm, has_itpm, has_otpm, has_tpd, has_conc, has_iter, has_budget

local count = tonumber(ARGV[1]) or 0
if count <= 0 then
    return 1
end
local est_input = tonumber(ARGV[2]) or 0
local est_output = tonumber(ARGV[3]) or 0
local est_total = est_input + est_output
local request_id = ARGV[4] or ""

local function decr(key, delta)
    if key == "" or delta == 0 then
        return
    end
    local v = redis.call("DECRBY", key, delta)
    if v < 0 then
        redis.call("SET", key, 0)
    end
end

for idx = 0, count - 1 do
    local kbase = idx * 11
    local abase = 4 + idx * 9
    local has_rpm = tonumber(ARGV[abase + 1]) or 0
    local has_rpd = tonumber(ARGV[abase + 2]) or 0
    local has_tpm = tonumber(ARGV[abase + 3]) or 0
    local has_itpm = tonumber(ARGV[abase + 4]) or 0
    local has_otpm = tonumber(ARGV[abase + 5]) or 0
    local has_tpd = tonumber(ARGV[abase + 6]) or 0
    local has_conc = tonumber(ARGV[abase + 7]) or 0
    local has_iter = tonumber(ARGV[abase + 8]) or 0
    local has_budget = tonumber(ARGV[abase + 9]) or 0

    local rpm_key = KEYS[kbase + 1]
    local rpd_key = KEYS[kbase + 2]
    local tpm_key = KEYS[kbase + 3]
    local itpm_key = KEYS[kbase + 4]
    local otpm_key = KEYS[kbase + 5]
    local tpd_key = KEYS[kbase + 6]
    local zconc_key = KEYS[kbase + 7]
    local iter_key = KEYS[kbase + 8]
    local res_zset = KEYS[kbase + 9]
    local res_sum = KEYS[kbase + 10]
    local res_amounts = KEYS[kbase + 11]

    if has_rpm == 1 then decr(rpm_key, 1) end
    if has_rpd == 1 then decr(rpd_key, 1) end
    if has_tpm == 1 then decr(tpm_key, est_total) end
    if has_itpm == 1 then decr(itpm_key, est_input) end
    if has_otpm == 1 then decr(otpm_key, est_output) end
    if has_tpd == 1 then decr(tpd_key, est_total) end
    if has_conc == 1 and request_id ~= "" then redis.call("ZREM", zconc_key, request_id) end
    if has_iter == 1 then decr(iter_key, 1) end
    if has_budget == 1 and request_id ~= "" then
        local amt = tonumber(redis.call("HGET", res_amounts, request_id) or "0")
        local removed = redis.call("HDEL", res_amounts, request_id)
        redis.call("ZREM", res_zset, request_id)
        if removed > 0 and amt > 0 then
            local new_sum = redis.call("DECRBY", res_sum, string.format("%.0f", amt))
            if new_sum < 0 then
                redis.call("SET", res_sum, 0)
            end
        end
    end
end

return 1
