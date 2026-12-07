package config

import (
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// ModelListEntry defines a declarative model list entry in config.yaml,
// allowing developers to configure models, aliases ("fast", "reasoning"), and credentials
// without imperative Control Plane HTTP setup calls.
type ModelListEntry struct {
	ModelName              string                  `yaml:"model_name" json:"model_name"`
	ModelParams            ModelParams             `yaml:"model_params" json:"model_params"`
	RoutingStrategy        string                  `yaml:"routing_strategy,omitempty" json:"routing_strategy,omitempty"`
	Fallbacks              []string                `yaml:"fallbacks,omitempty" json:"fallbacks,omitempty"`
	ContextWindowFallbacks []domain.FallbackTarget `yaml:"context_window_fallbacks,omitempty" json:"context_window_fallbacks,omitempty"`
	ContentPolicyFallbacks []domain.FallbackTarget `yaml:"content_policy_fallbacks,omitempty" json:"content_policy_fallbacks,omitempty"`
	FallbackTargets        []domain.FallbackTarget `yaml:"fallback_targets,omitempty" json:"fallback_targets,omitempty"`
	SaturationFallbacks    []domain.FallbackTarget `yaml:"saturation_fallbacks,omitempty" json:"saturation_fallbacks,omitempty"`
	DropUnsupportedParams  bool                    `yaml:"drop_unsupported_params,omitempty" json:"drop_unsupported_params,omitempty"`
	DisableCooldowns       bool                    `yaml:"disable_cooldowns,omitempty" json:"disable_cooldowns,omitempty"`
}

// ModelParams holds upstream provider and model routing parameters for a deployment entry.
type ModelParams struct {
	Model               string            `yaml:"model" json:"model"`                     // e.g. "openai/gpt-4o-mini" or "anthropic/claude-haiku-4-5-20251001"
	APIKey              string            `yaml:"api_key" json:"api_key" redact:"secret"` // literal key or "os.environ/OPENAI_API_KEY" or "${OPENAI_API_KEY}"
	APIBase             string            `yaml:"api_base" json:"api_base" redact:"url"`  // optional custom upstream base URL
	Region              string            `yaml:"region,omitempty" json:"region,omitempty"`
	Weight              int               `yaml:"weight,omitempty" json:"weight,omitempty"`
	RPM                 int               `yaml:"rpm,omitempty" json:"rpm,omitempty"`
	TPM                 int               `yaml:"tpm,omitempty" json:"tpm,omitempty"`
	ITPM                int               `yaml:"itpm,omitempty" json:"itpm,omitempty"`
	OTPM                int               `yaml:"otpm,omitempty" json:"otpm,omitempty"`
	MaxParallelRequests int               `yaml:"max_parallel_requests,omitempty" json:"max_parallel_requests,omitempty"`
	Priority            int               `yaml:"priority,omitempty" json:"priority,omitempty"`
	Tags                []string          `yaml:"tags,omitempty" json:"tags,omitempty"`
	MaxBudgetMicros     int64             `yaml:"max_budget_micros,omitempty" json:"max_budget_micros,omitempty"`
	BudgetResetPeriod   string            `yaml:"budget_reset_period,omitempty" json:"budget_reset_period,omitempty"`
	Headers             map[string]string `yaml:"headers,omitempty" json:"headers,omitempty" redact:"secret"`
}

// ProvidersConfig configures upstream HTTP client timeouts and connection pooling.
type ProvidersConfig struct {
	RequestTimeout          time.Duration `yaml:"request_timeout" json:"request_timeout"`
	ResponseHeaderTimeout   time.Duration `yaml:"response_header_timeout" json:"response_header_timeout"`
	StreamFirstTokenTimeout time.Duration `yaml:"stream_first_token_timeout" json:"stream_first_token_timeout"`
	StreamIdleTimeout       time.Duration `yaml:"stream_idle_timeout" json:"stream_idle_timeout"`
	StreamTotalTimeout      time.Duration `yaml:"stream_total_timeout" json:"stream_total_timeout"`
	RequireStreamDone       bool          `yaml:"require_stream_done" json:"require_stream_done"`
	MaxIdleConns            int           `yaml:"max_idle_conns" json:"max_idle_conns"`
	MaxIdleConnsPerHost     int           `yaml:"max_idle_conns_per_host" json:"max_idle_conns_per_host"`
	MaxConnsPerHost         int           `yaml:"max_conns_per_host" json:"max_conns_per_host"`
}

// DiscoveryConfig configures background model lifecycle and pricing discovery polling.
type DiscoveryConfig struct {
	Enabled      bool          `yaml:"enabled"`
	SyncInterval time.Duration `yaml:"sync_interval"`
	AutoApprove  bool          `yaml:"auto_approve"`
}

// RouterConfig configures intelligent model routing, retries, cooldowns, fallbacks, hedging, and scheduling.
type RouterConfig struct {
	DefaultFastAlias               string                  `yaml:"default_fast_alias" json:"default_fast_alias"`
	DefaultReasoningAlias          string                  `yaml:"default_reasoning_alias" json:"default_reasoning_alias"`
	DefaultCodingAlias             string                  `yaml:"default_coding_alias" json:"default_coding_alias"`
	ComplexityThreshold            float64                 `yaml:"complexity_threshold" json:"complexity_threshold"`
	LongContextTokens              int                     `yaml:"long_context_tokens" json:"long_context_tokens"`
	DefaultMaxRetries              int                     `yaml:"default_max_retries" json:"default_max_retries"`
	BaseRetryDelay                 time.Duration           `yaml:"base_retry_delay" json:"base_retry_delay"`
	MaxRetryDelay                  time.Duration           `yaml:"max_retry_delay" json:"max_retry_delay"`
	DefaultCooldown                time.Duration           `yaml:"default_cooldown" json:"default_cooldown"`
	FailureWindow                  time.Duration           `yaml:"failure_window" json:"failure_window"`
	FailureThreshold               int                     `yaml:"failure_threshold" json:"failure_threshold"`
	DefaultFallbacks               []domain.FallbackTarget `yaml:"default_fallbacks,omitempty" json:"default_fallbacks,omitempty"`
	MaxFallbackDepth               int                     `yaml:"max_fallback_depth" json:"max_fallback_depth"`
	RetryPolicy                    domain.RetryPolicy      `yaml:"retry_policy,omitempty" json:"retry_policy,omitzero"`
	CooldownPolicy                 domain.CooldownPolicy   `yaml:"cooldown_policy,omitempty" json:"cooldown_policy,omitzero"`
	EnableMidStreamContinuation    bool                    `yaml:"enable_mid_stream_continuation" json:"enable_mid_stream_continuation"`
	MaxStreamContinuations         int                     `yaml:"max_stream_continuations" json:"max_stream_continuations"`
	HealthStalenessThreshold       time.Duration           `yaml:"health_staleness_threshold" json:"health_staleness_threshold"`
	RoutingSnapshotTTL             time.Duration           `yaml:"routing_snapshot_ttl,omitempty" json:"routing_snapshot_ttl,omitempty"`
	StrictCapacityFiltering        bool                    `yaml:"strict_capacity_filtering" json:"strict_capacity_filtering"`
	ProviderBudgets                map[string]int64        `yaml:"provider_budgets,omitempty" json:"provider_budgets,omitempty"`
	SessionAffinityTTL             time.Duration           `yaml:"session_affinity_ttl" json:"session_affinity_ttl"`
	SessionAffinityRepinOnFailover bool                    `yaml:"session_affinity_repin_on_failover" json:"session_affinity_repin_on_failover"`
	PromptCacheAffinity            bool                    `yaml:"prompt_cache_affinity" json:"prompt_cache_affinity"`
	PreRouterMode                  string                  `yaml:"pre_router_mode,omitempty" json:"pre_router_mode,omitempty"`
	SemanticRouter                 SemanticRouterConfig    `yaml:"semantic_router,omitempty" json:"semantic_router,omitzero"`
	Bandit                         BanditConfig            `yaml:"bandit,omitempty" json:"bandit,omitzero"`
	HedgeDelayMs                   int                     `yaml:"hedge_delay_ms" json:"hedge_delay_ms"`
	MaxHedgeConcurrency            int                     `yaml:"max_hedge_concurrency" json:"max_hedge_concurrency"`
	Scheduler                      SchedulerConfig         `yaml:"scheduler,omitempty" json:"scheduler,omitzero"`
	PriorityCapacity               PriorityCapacityConfig  `yaml:"priority_capacity,omitempty" json:"priority_capacity,omitzero"`
	LatencyTolerancePct            float64                 `yaml:"latency_tolerance_pct,omitempty" json:"latency_tolerance_pct,omitempty"`
	MaxHonoredRetryAfter           time.Duration           `yaml:"max_honored_retry_after,omitempty" json:"max_honored_retry_after,omitempty"`
	DisableCooldowns               bool                    `yaml:"disable_cooldowns,omitempty" json:"disable_cooldowns,omitempty"`
	FallbackOnSaturation           bool                    `yaml:"fallback_on_saturation,omitempty" json:"fallback_on_saturation,omitempty"`
	DropUnsupportedParams          bool                    `yaml:"drop_unsupported_params,omitempty" json:"drop_unsupported_params,omitempty"`
	FallbackOnUnsupportedParams    bool                    `yaml:"fallback_on_unsupported_params,omitempty" json:"fallback_on_unsupported_params,omitempty"`
	AllowStrategyOverride          bool                    `yaml:"allow_strategy_override,omitempty" json:"allow_strategy_override,omitempty"`
	DebugRoutingHeaders            bool                    `yaml:"debug_routing_headers,omitempty" json:"debug_routing_headers,omitempty"`
	MaxModelAliases                int                     `yaml:"max_model_aliases" json:"max_model_aliases"`
	AllowClientHedgeOverride       bool                    `yaml:"allow_client_hedge_override" json:"allow_client_hedge_override"`
	MinHedgeDelayMs                int                     `yaml:"min_hedge_delay_ms" json:"min_hedge_delay_ms"`
	TimeoutRetriesOverride         *int                    `yaml:"timeout_retries,omitempty" json:"timeout_retries,omitempty"`
}

// SemanticRouterConfig configures embedding-based semantic pre-routing.
type SemanticRouterConfig struct {
	Enabled             bool                  `yaml:"enabled" json:"enabled"`
	EmbeddingModel      string                `yaml:"embedding_model,omitempty" json:"embedding_model,omitempty"`
	SimilarityThreshold float64               `yaml:"similarity_threshold,omitempty" json:"similarity_threshold,omitempty"`
	Timeout             time.Duration         `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Routes              []SemanticRouteConfig `yaml:"routes,omitempty" json:"routes,omitempty"`
}

// SemanticRouteConfig defines an intent route for semantic pre-routing.
type SemanticRouteConfig struct {
	Name        string   `yaml:"name" json:"name"`
	TargetModel string   `yaml:"target_model" json:"target_model"`
	Utterances  []string `yaml:"utterances,omitempty" json:"utterances,omitempty"`
	Description string   `yaml:"description,omitempty" json:"description,omitempty"`
}

// BanditConfig configures Thompson-sampling adaptive bandit pre-routing.
type BanditConfig struct {
	Enabled         bool          `yaml:"enabled" json:"enabled"`
	DefaultAlpha    float64       `yaml:"default_alpha,omitempty" json:"default_alpha,omitempty"`
	DefaultBeta     float64       `yaml:"default_beta,omitempty" json:"default_beta,omitempty"`
	ExplorationRate float64       `yaml:"exploration_rate,omitempty" json:"exploration_rate,omitempty"`
	DecayHalfLife   time.Duration `yaml:"decay_half_life,omitempty" json:"decay_half_life,omitempty"`
	LatencyWeight   float64       `yaml:"latency_weight,omitempty" json:"latency_weight,omitempty"`
	CostWeight      float64       `yaml:"cost_weight,omitempty" json:"cost_weight,omitempty"`
	SyncInterval    time.Duration `yaml:"sync_interval,omitempty" json:"sync_interval,omitempty"`
	CandidateModels []string      `yaml:"candidate_models,omitempty" json:"candidate_models,omitempty"`
}

// SchedulerConfig configures bounded priority-queue request scheduling.
type SchedulerConfig struct {
	Enabled           bool          `yaml:"enabled" json:"enabled"`
	MaxQueueDepth     int           `yaml:"max_queue_depth,omitempty" json:"max_queue_depth,omitempty"`
	MaxWaitTime       time.Duration `yaml:"max_wait_time,omitempty" json:"max_wait_time,omitempty"`
	DefaultPriority   int           `yaml:"default_priority,omitempty" json:"default_priority,omitempty"`
	MaxParallelWaitMs int           `yaml:"max_parallel_wait_ms,omitempty" json:"max_parallel_wait_ms,omitempty"`
}

// PriorityCapacityConfig configures saturation-aware dynamic priority capacity sharing.
type PriorityCapacityConfig struct {
	Enabled               bool          `yaml:"enabled" json:"enabled"`
	SaturationThreshold   float64       `yaml:"saturation_threshold,omitempty" json:"saturation_threshold,omitempty"`
	ActiveCallerTTL       time.Duration `yaml:"active_caller_ttl,omitempty" json:"active_caller_ttl,omitempty"`
	WindowDuration        time.Duration `yaml:"window_duration,omitempty" json:"window_duration,omitempty"`
	DefaultWeight         float64       `yaml:"default_weight,omitempty" json:"default_weight,omitempty"`
	DefaultBorrowMultiple float64       `yaml:"default_borrow_multiple,omitempty" json:"default_borrow_multiple,omitempty"`
}
