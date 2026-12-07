package config

import "time"

// RateLimitConfig configures Redis-backed RPM/TPM/concurrency rate limiting and agent session defaults.
type RateLimitConfig struct {
	Enabled                            bool          `yaml:"enabled" json:"enabled"`
	FallbackToLocalOnOutage            bool          `yaml:"fallback_to_local_on_outage" json:"fallback_to_local_on_outage"`
	WindowSeconds                      int           `yaml:"window_seconds" json:"window_seconds"`
	ConcurrencyTTLSec                  int           `yaml:"concurrency_ttl_sec" json:"concurrency_ttl_sec"`
	DefaultEstimatedTPM                int           `yaml:"default_estimated_tpm" json:"default_estimated_tpm"`
	QuotaRecoveryMode                  string        `yaml:"quota_recovery_mode" json:"quota_recovery_mode"`
	RedisTimeout                       time.Duration `yaml:"redis_timeout" json:"redis_timeout"`
	GlobalRPMLimit                     int           `yaml:"global_rpm_limit" json:"global_rpm_limit"`
	GlobalTPMLimit                     int           `yaml:"global_tpm_limit" json:"global_tpm_limit"`
	GlobalMaxConcurrent                int           `yaml:"global_max_concurrent" json:"global_max_concurrent"`
	DefaultAgentSessionMaxIterations   int           `yaml:"default_agent_session_max_iterations" json:"default_agent_session_max_iterations"`
	DefaultAgentSessionMaxBudgetMicros int64         `yaml:"default_agent_session_max_budget_micros" json:"default_agent_session_max_budget_micros"`
	DefaultAgentSessionTTLSec          int           `yaml:"default_agent_session_ttl_sec" json:"default_agent_session_ttl_sec"`
	DynamicOnUpstream429               bool          `yaml:"dynamic_on_upstream_429" json:"dynamic_on_upstream_429"`
}

// FinOpsConfig configures asynchronous spend-outbox batching and soft-budget webhook notifications.
type FinOpsConfig struct {
	ChannelBufferSize         int           `yaml:"channel_buffer_size"`
	BatchSize                 int           `yaml:"batch_size"`
	FlushInterval             time.Duration `yaml:"flush_interval"`
	WorkerCount               int           `yaml:"worker_count"`
	SoftBudgetWebhookURL      string        `yaml:"soft_budget_webhook_url,omitempty" redact:"url"`
	SoftBudgetCooldownSec     int           `yaml:"soft_budget_cooldown_sec,omitempty"`
	BudgetExceededThrottlePct float64       `yaml:"budget_exceeded_throttle_pct,omitempty"`
	AttestedZeroCostAdmission string        `yaml:"attested_zero_cost_admission,omitempty"` // "allow" (default) or "deny"
	SpendLogRetentionDays     int           `yaml:"spend_log_retention_days,omitempty"`     // 0 disables pruning
	MaxSummaryWindowDays      int           `yaml:"max_summary_window_days,omitempty"`
}
