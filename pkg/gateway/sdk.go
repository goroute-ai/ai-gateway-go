package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/server"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/goroute-ai/ai-gateway-go/migrations"
	"gopkg.in/yaml.v3"
)

// ModelEntry defines a declarative model mapping item for in-code or YAML router setup.
type ModelEntry struct {
	ModelName              string           // Client-facing model name or alias (e.g. "fast", "reasoning", "gpt-4o-mini")
	Model                  string           // Upstream provider/model (e.g. "openai/gpt-4o-mini", "anthropic/claude-sonnet-4-20250514", "groq/llama-3.1-8b-instant", "ollama/qwen2.5:0.5b", "gemini/gemini-2.5-flash")
	APIKey                 string           // Literal key or "os.environ/OPENAI_API_KEY"
	APIBase                string           // Optional custom upstream endpoint
	RoutingStrategy        string           // Optional: "weighted-shuffle", "least-busy", "latency-based", "lowest-cost", "priority-tiered", "fastest-response"
	Fallbacks              []string         // Optional: ordered fallback model group aliases (e.g. []string{"backup-claude"})
	ContextWindowFallbacks []string         // Optional: ordered fallback group aliases when input exceeds context window
	ContentPolicyFallbacks []string         // Optional: ordered fallback group aliases on content policy / safety refusals
	FallbackTargets        []FallbackTarget // Optional: structured fallback targets with parameter overrides
	SaturationFallbacks    []FallbackTarget // Optional: ordered fallback group targets when primary is saturated
	DropUnsupportedParams  bool             // Optional: drop unsupported parameters when routing to less-capable models
	DisableCooldowns       bool             // Optional: disable circuit breaker cooldown tripping for this group
	Region                 string           // Optional: deployment region (e.g. "us-east-1", "eu-west-1")
	Priority               int              // Optional: priority tier (0 is highest priority; higher values are lower priority tiers)
	Tags                   []string         // Optional: deployment tags for tag-based request filtering
	MaxBudgetMicros        int64            // Optional: per-deployment spend budget cap in micro-dollars (1 USD = 1,000,000 micros)
	BudgetResetPeriod      string           // Optional: budget reset period ("hourly", "daily", "weekly", "monthly")
	Weight                 int
	RPM                    int
	TPM                    int
	ITPM                   int
	OTPM                   int
	MaxParallelRequests    int
	SimulateStatus         int // Optional fault-injection HTTP status (e.g. 503) for local failover/circuit-breaker testing
}

// ChatResult wraps the OpenAI-compatible response together with unpacked gateway telemetry headers
// and a top-level `.Content` field for 1-line developer ergonomics.
type ChatResult struct {
	Content           string       `json:"content"`
	ReasoningContent  string       `json:"reasoning_content,omitempty"`
	Provider          string       `json:"provider"`
	Model             string       `json:"model"`
	WinningDeployment string       `json:"winning_deployment,omitempty"`
	RequestID         string       `json:"request_id"`
	CostMicros        int64        `json:"cost_micros"`
	RoutingMicros     int64        `json:"routing_micros"`
	RetryCount        int          `json:"retry_count,omitempty"`
	DroppedParams     []string     `json:"dropped_params,omitempty"`
	CacheStatus       string       `json:"cache_status,omitempty"`
	CacheType         string       `json:"cache_type,omitempty"`
	CacheSimilarity   float64      `json:"cache_similarity,omitempty"`
	GuardrailAction   string       `json:"guardrail_action,omitempty"`
	GuardrailRedacted bool         `json:"guardrail_redacted,omitempty"`
	PricingStatus     string       `json:"pricing_status,omitempty"`
	RouteReason       string       `json:"route_reason,omitempty"`
	FallbackAttempted bool         `json:"fallback_attempted,omitempty"`
	FallbackReason    string       `json:"fallback_reason,omitempty"`
	TierStepdowns     int          `json:"tier_stepdowns,omitempty"`
	StreamContinued   bool         `json:"stream_continued,omitempty"`
	Usage             UsageInfo    `json:"usage"`
	Raw               ChatResponse `json:"raw"`
}

// Client provides a unified developer SDK for interacting with the Enterprise AI Gateway
// (either embedded in-process or connected to a remote gateway server).
type Client struct {
	baseURL          string
	apiKey           string
	masterKey        string
	httpClient       *http.Client
	embeddedGW       *server.GatewayServer
	embeddedTS       *httptest.Server
	repo             storage.Repository
	redisFabric      *storage.RedisFabric
	mockServers      []*httptest.Server
	closeFns         []func()
	borrowed         bool
	maxResponseBytes int64
}

// DefaultMaxResponseBytes is the default bound applied to ordinary JSON, error,
// and control-plane response bodies read by the SDK (32 MiB).
const DefaultMaxResponseBytes int64 = 32 << 20

// ErrResponseTooLarge indicates that an ordinary (non-streaming) SDK response
// exceeded the configured bound. Callers should use a streaming file helper for
// large content.
var ErrResponseTooLarge = errors.New("gateway response exceeds maximum allowed size")

// Option configures a Gateway Client or Embedded Router.
type Option func(*clientConfig)

type clientConfig struct {
	customAuthMode        CustomAuthMode
	customAuthenticator   CustomAuthenticator
	customAuthorizer      CustomAuthorizer
	configPath            string
	environment           string
	redisAddr             string
	postgresDSN           string
	localQuotaFallback    *bool
	remoteURL             string
	apiKey                string
	masterAdminKey        string
	masterEncryptionKey   string
	sessionSecret         string
	modelList             []ModelEntry
	httpClient            *http.Client
	maxResponseBytes      int64
	demoMocksFallback     bool
	allowPrivateNetworks  bool
	customLogger          *slog.Logger
	silentLogs            bool
	logLevel              string
	guardrailScanners     []guardrailScannerEntry
	routingPlugins        []routingPluginEntry
	preRouters            []preRouterEntry
	preRouterAliases      []preRouterAliasEntry
	routerMutations       []func(*config.RouterConfig)
	keyRotationSecretSink KeySecretSink
}

// WithKeyRotationSecretSink registers a KeySecretSink for scheduled virtual key rotations in embedded mode.
func WithKeyRotationSecretSink(sink KeySecretSink) Option {
	return func(c *clientConfig) {
		c.keyRotationSecretSink = sink
	}
}

// WithMasterAdminKey sets an explicit Master Admin Key for an embedded gateway instead of generating an ephemeral key.
func WithMasterAdminKey(key string) Option {
	return func(c *clientConfig) {
		c.masterAdminKey = strings.TrimSpace(key)
	}
}

// WithMasterEncryptionKey sets an explicit Master Encryption Key (at least 32 bytes; 64 hex chars recommended)
// for Vault envelope encryption in an embedded gateway. Required when using persistent storage (WithPostgres).
func WithMasterEncryptionKey(key string) Option {
	return func(c *clientConfig) {
		c.masterEncryptionKey = strings.TrimSpace(key)
	}
}

// WithSessionSecret sets an explicit Control Plane session signing secret (>= 32 bytes) for an embedded gateway.
func WithSessionSecret(secret string) Option {
	return func(c *clientConfig) {
		c.sessionSecret = strings.TrimSpace(secret)
	}
}

// WithEnvironment sets the runtime environment ("development", "test", "staging", or "production")
// for an embedded gateway. When omitted, memory-only embedded instances default to "development",
// while instances configured with WithPostgres default to "production" (fail-closed TLS and secret validation).
func WithEnvironment(env string) Option {
	return func(c *clientConfig) {
		c.environment = strings.TrimSpace(env)
	}
}

// WithLogger configures a custom slog.Logger for embedded gateway operation.
func WithLogger(l *slog.Logger) Option {
	return func(c *clientConfig) {
		c.customLogger = l
	}
}

// WithSilentLogs disables stdout logging for embedded gateway operations.
func WithSilentLogs() Option {
	return func(c *clientConfig) {
		c.silentLogs = true
	}
}

// WithLogLevel sets the minimum logging level (e.g. "debug", "info", "warn", "error") for the embedded gateway.
func WithLogLevel(level string) Option {
	return func(c *clientConfig) {
		c.logLevel = level
	}
}

// WithConfigFile loads the gateway configuration (including `model_list`) from a YAML file.
func WithConfigFile(path string) Option {
	return func(c *clientConfig) {
		c.configPath = path
	}
}

// WithRedis configures a Redis address or URL (e.g. "127.0.0.1:6379" or "redis://...")
// for distributed rate limits, budgets, and response caching in embedded mode.
func WithRedis(addr string) Option {
	return func(c *clientConfig) {
		c.redisAddr = strings.TrimSpace(addr)
	}
}

// WithPostgres configures a PostgreSQL DSN for persistent storage in embedded mode.
func WithPostgres(dsn string) Option {
	return func(c *clientConfig) {
		c.postgresDSN = strings.TrimSpace(dsn)
	}
}

// WithLocalQuotaFallback controls whether an embedded gateway falls back to in-memory
// rate-limit and quota enforcement when Redis is unavailable (default false = fail-closed HTTP 503).
func WithLocalQuotaFallback(enabled bool) Option {
	return func(c *clientConfig) {
		c.localQuotaFallback = &enabled
	}
}

// WithModelList configures the embedded gateway router declaratively.
func WithModelList(entries ...ModelEntry) Option {
	return func(c *clientConfig) {
		c.modelList = append(c.modelList, entries...)
	}
}

// WithRemote connects the SDK client to an external running gateway server instead of starting an embedded instance.
func WithRemote(baseURL, apiKey string) Option {
	return func(c *clientConfig) {
		c.remoteURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
		c.apiKey = strings.TrimSpace(apiKey)
	}
}

// WithHTTPClient configures a custom *http.Client for remote gateway and WebSocket dialer requests.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *clientConfig) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithMaxResponseBytes overrides the bound applied to ordinary (non-streaming)
// SDK response bodies. Large files should be fetched with DownloadFileToWriter
// or OpenFileContent instead of buffering them in memory.
func WithMaxResponseBytes(limit int64) Option {
	return func(c *clientConfig) {
		if limit > 0 {
			c.maxResponseBytes = limit
		}
	}
}

// WithDemoMocksIfEnvMissing enables built-in local mock providers for any `ModelEntry` whose
// environment variable API key is not set, allowing demos and local quickstarts to run with zero setup.
func WithDemoMocksIfEnvMissing() Option {
	return func(c *clientConfig) {
		c.demoMocksFallback = true
	}
}

// WithAllowPrivateNetworks permits connections to local or private network addresses (e.g. for mock testing).
func WithAllowPrivateNetworks() Option {
	return func(c *clientConfig) {
		c.allowPrivateNetworks = true
	}
}

// WithGuardrailScanner registers an in-process custom GuardrailScanner plugin on the embedded
// gateway's unified guardrail pipeline.
func WithGuardrailScanner(name string, scanner GuardrailScanner, opts ...GuardrailOption) Option {
	return func(c *clientConfig) {
		c.guardrailScanners = append(c.guardrailScanners, guardrailScannerEntry{
			name:    name,
			scanner: scanner,
			opts:    append([]GuardrailOption(nil), opts...),
		})
	}
}

// New initializes a Gateway Client.
//   - If `WithRemote(url, key)` is provided, it connects to that remote gateway.
//   - Otherwise, it starts an embedded in-memory Gateway auto-configured from `WithModelList(...)`,
//     `WithConfigFile(...)`, and/or standard environment variables (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GROQ_API_KEY`, `OPENROUTER_API_KEY`, `OLLAMA_HOST`/`OLLAMA_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`).
func New(opts ...Option) (*Client, error) {
	cc := &clientConfig{
		httpClient: defaultSDKHTTPClient,
	}
	for _, opt := range opts {
		opt(cc)
	}

	mode, err := ParseCustomAuthMode(string(cc.customAuthMode))
	if err != nil {
		return nil, err
	}
	if cc.remoteURL != "" {
		return newRemoteClient(cc, mode)
	}

	configureEmbeddedLogger(cc)

	cfg, err := loadEmbeddedConfig(cc)
	if err != nil {
		return nil, err
	}

	mockServers, cleanupMocks := setupEmbeddedModelMocksAndList(cfg, cc)
	var closeFns []func()
	cleanupOnErr := func() {
		for _, fn := range closeFns {
			fn()
		}
		cleanupMocks()
	}

	explicitRedisFromFile := applyRawConfigStorageOverrides(cfg, cc.configPath)
	if err := finalizeEmbeddedStorageConfig(cfg, cc); err != nil {
		cleanupOnErr()
		return nil, err
	}

	repo, repoCloser, err := initEmbeddedRepository(cfg)
	if err != nil {
		cleanupOnErr()
		return nil, err
	}
	if repoCloser != nil {
		closeFns = append(closeFns, repoCloser)
	}

	redisFabric, redisCloser, err := initEmbeddedRedisIfConfigured(cfg, cc, explicitRedisFromFile)
	if err != nil {
		cleanupOnErr()
		return nil, err
	}
	if redisCloser != nil {
		closeFns = append(closeFns, redisCloser)
	}

	gw, err := startEmbeddedGateway(cfg, cc, mode, repo, redisFabric)
	if err != nil {
		cleanupOnErr()
		return nil, err
	}

	ts := httptest.NewServer(gw.Handler())
	apiKey := cfg.Auth.DefaultVirtualKey
	if apiKey == "" {
		apiKey = cfg.Auth.MasterAdminKey
	}
	return &Client{
		baseURL:          ts.URL,
		apiKey:           apiKey,
		masterKey:        cfg.Auth.MasterAdminKey,
		httpClient:       cc.httpClient,
		embeddedGW:       gw,
		embeddedTS:       ts,
		repo:             repo,
		redisFabric:      redisFabric,
		mockServers:      mockServers,
		closeFns:         closeFns,
		maxResponseBytes: cc.maxResponseBytes,
	}, nil
}

func newRemoteClient(cc *clientConfig, mode CustomAuthMode) (*Client, error) {
	if err := validateRemoteClientOptions(cc, mode); err != nil {
		return nil, err
	}
	client := NewClient(cc.remoteURL, cc.apiKey)
	if cc.httpClient != nil {
		client.httpClient = cc.httpClient
	}
	if cc.maxResponseBytes > 0 {
		client.maxResponseBytes = cc.maxResponseBytes
	}
	return client, nil
}

func validateRemoteClientOptions(cc *clientConfig, mode CustomAuthMode) error {
	if mode != CustomAuthModeOff {
		return errors.New("WithCustomAuthenticator requires an embedded gateway")
	}
	checks := []struct {
		bad bool
		msg string
	}{
		{cc.customAuthorizer != nil, "WithCustomAuthorizer requires an embedded gateway and cannot be combined with WithRemote"},
		{cc.keyRotationSecretSink != nil, "WithKeyRotationSecretSink requires an embedded gateway and cannot be combined with WithRemote"},
		{cc.masterAdminKey != "", "WithMasterAdminKey requires an embedded gateway and cannot be combined with WithRemote"},
		{cc.masterEncryptionKey != "", "WithMasterEncryptionKey requires an embedded gateway and cannot be combined with WithRemote"},
		{cc.sessionSecret != "", "WithSessionSecret requires an embedded gateway and cannot be combined with WithRemote"},
		{cc.environment != "", "WithEnvironment requires an embedded gateway and cannot be combined with WithRemote"},
		{cc.redisAddr != "", "WithRedis requires an embedded gateway and cannot be combined with WithRemote"},
		{cc.postgresDSN != "", "WithPostgres requires an embedded gateway and cannot be combined with WithRemote"},
		{cc.localQuotaFallback != nil, "WithLocalQuotaFallback requires an embedded gateway and cannot be combined with WithRemote"},
		{len(cc.guardrailScanners) > 0, "WithGuardrailScanner requires an embedded gateway and cannot be combined with WithRemote"},
		{len(cc.routingPlugins) > 0, "WithRoutingPlugin requires an embedded gateway and cannot be combined with WithRemote"},
		{len(cc.preRouters) > 0 || len(cc.preRouterAliases) > 0, "WithPreRouter requires an embedded gateway and cannot be combined with WithRemote"},
	}
	for _, check := range checks {
		if check.bad {
			return errors.New(check.msg)
		}
	}
	return nil
}

func configureEmbeddedLogger(cc *clientConfig) {
	switch {
	case cc.silentLogs:
		logger.Init(logger.Config{Output: io.Discard})
	case cc.customLogger != nil:
		logger.SetGlobal(logger.NewWithHandler(cc.customLogger.Handler()))
	case cc.logLevel != "":
		logger.Init(logger.Config{Level: cc.logLevel})
	}
}

func loadEmbeddedConfig(cc *clientConfig) (*config.Config, error) {
	defaultEnv := resolveEmbeddedDefaultEnv(cc)
	cfg, err := config.LoadUnvalidated(cc.configPath, defaultEnv)
	if err != nil {
		return nil, err
	}
	if cc.environment != "" {
		cfg.Server.Environment = cc.environment
	}
	if err := applyEmbeddedAuthKeys(cfg, cc); err != nil {
		return nil, err
	}
	for _, mut := range cc.routerMutations {
		if mut != nil {
			mut(&cfg.Router)
		}
	}
	if cc.allowPrivateNetworks {
		cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
		cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true
	}
	return cfg, nil
}

func resolveEmbeddedDefaultEnv(cc *clientConfig) string {
	if cc.configPath != "" {
		return ""
	}
	switch {
	case cc.environment != "":
		return cc.environment
	case cc.postgresDSN != "" && strings.TrimSpace(os.Getenv("GATEWAY_ENV")) == "" && strings.TrimSpace(os.Getenv("ENV")) == "":
		return "production"
	default:
		return "development"
	}
}

func applyEmbeddedAuthKeys(cfg *config.Config, cc *clientConfig) error {
	if cc.masterAdminKey != "" {
		cfg.Auth.MasterAdminKey = cc.masterAdminKey
	} else if strings.TrimSpace(os.Getenv("GATEWAY_MASTER_ADMIN_KEY")) == "" &&
		strings.TrimSpace(cfg.Auth.MasterAdminKey) == "" {
		ephemeralKey, genErr := generateEphemeralAdminKey()
		if genErr != nil {
			return fmt.Errorf("generate embedded master admin key: %w", genErr)
		}
		cfg.Auth.MasterAdminKey = ephemeralKey
	}
	if cc.masterEncryptionKey != "" {
		cfg.Auth.MasterEncryptionKey = cc.masterEncryptionKey
	}
	if cc.sessionSecret != "" {
		cfg.Auth.SessionSecret = cc.sessionSecret
	}
	if cfg.Auth.DefaultVirtualKey == "" {
		cfg.Auth.DefaultVirtualKey = "sk-gw-sdk-" + uuid.NewString()
	}
	return nil
}

type demoMockURLs struct {
	groq       string
	claude     string
	openAI     string
	openRouter string
	ollama     string
	gemini     string
}

func (u demoMockURLs) urlForProvider(prov domain.ProviderType) string {
	switch prov {
	case domain.ProviderGroq:
		return u.groq
	case domain.ProviderAnthropic:
		return u.claude
	case domain.ProviderOpenRouter:
		return u.openRouter
	case domain.ProviderOllama:
		return u.ollama
	case domain.ProviderGemini:
		return u.gemini
	default:
		return u.openAI
	}
}

func setupEmbeddedModelMocksAndList(cfg *config.Config, cc *clientConfig) ([]*httptest.Server, func()) {
	allowLoopbackOrigin := func(rawURL string) {
		if origin, ok := extractLoopbackOrigin(rawURL); ok && !slices.Contains(cfg.Security.Network.OutboundSSRF.AllowedLoopbackTargets, origin) {
			cfg.Security.Network.OutboundSSRF.AllowedLoopbackTargets = append(cfg.Security.Network.OutboundSSRF.AllowedLoopbackTargets, origin)
		}
	}

	var mockServers []*httptest.Server
	var demoURLs demoMockURLs
	if cc.demoMocksFallback {
		demoURLs, mockServers = startDemoMockServers(allowLoopbackOrigin)
	}

	for _, e := range cc.modelList {
		apiKey, apiBase, faultSrv := resolveSDKModelEndpoint(e, cc.demoMocksFallback, demoURLs, allowLoopbackOrigin)
		if faultSrv != nil {
			mockServers = append(mockServers, faultSrv)
		}
		cfg.ModelList = append(cfg.ModelList, buildSDKModelListEntry(e, apiKey, apiBase))
	}

	return mockServers, func() {
		for _, ms := range mockServers {
			ms.Close()
		}
	}
}

func startDemoMockServers(allowLoopbackOrigin func(string)) (demoMockURLs, []*httptest.Server) {
	mockClaude := newDemoAnthropicServer()
	mockGemini := newDemoGeminiServer()
	mockOpenAI := newDemoOpenAICompatServer("openai", "gpt-4.1-mini", "OpenAI GPT-4.1-mini handled this request through the unified canonical gateway contract.")
	mockGroq := newDemoOpenAICompatServer("groq", "llama-3.1-8b-instant", "Groq Llama 3.1 handled this request through the unified canonical gateway contract.")
	mockOpenRouter := newDemoOpenAICompatServer("openrouter", "openai/gpt-4o-mini", "OpenRouter handled this request through the unified canonical gateway contract.")
	mockOllama := newDemoOpenAICompatServer("ollama", "qwen2.5:0.5b", "Ollama handled this request through the unified canonical gateway contract.")

	servers := []*httptest.Server{mockGroq, mockClaude, mockOpenAI, mockOpenRouter, mockOllama, mockGemini}
	for _, ms := range servers {
		allowLoopbackOrigin(ms.URL)
	}
	return demoMockURLs{
		groq:       mockGroq.URL,
		claude:     mockClaude.URL,
		openAI:     mockOpenAI.URL,
		openRouter: mockOpenRouter.URL,
		ollama:     mockOllama.URL,
		gemini:     mockGemini.URL,
	}, servers
}

func newDemoOpenAICompatServer(provLabel, modelID, reply string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/embeddings") {
			serveOpenAIDemoEmbeddings(w, r, modelID)
			return
		}
		var reqBody struct {
			Stream bool `json:"stream"`
		}
		_ = json.NewDecoder(r.Body).Decode(&reqBody)
		if reqBody.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "data: {\"id\":\"chatcmpl_%s\",\"object\":\"chat.completion.chunk\",\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"GoRoute AI Gateway \"}}]}\n\n", provLabel, modelID)
			_, _ = fmt.Fprintf(w, "data: {\"id\":\"chatcmpl_%s\",\"object\":\"chat.completion.chunk\",\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{\"content\":\"streams SSE tokens.\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":14,\"completion_tokens\":16,\"total_tokens\":30}}\n\n", provLabel, modelID)
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":"chatcmpl_%s","object":"chat.completion","created":1730000000,"model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}],"usage":{"prompt_tokens":15,"completion_tokens":19,"total_tokens":34}}`, provLabel, modelID, reply)
	}))
}

func newDemoAnthropicServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reqBody struct {
			Stream bool `json:"stream"`
		}
		_ = json.NewDecoder(r.Body).Decode(&reqBody)
		if reqBody.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_demo\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-20250514\",\"content\":[],\"usage\":{\"input_tokens\":28,\"output_tokens\":0}}}\n\n")
			_, _ = fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n")
			_, _ = fmt.Fprint(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"GoRoute AI Gateway \"}}\n\n")
			_, _ = fmt.Fprint(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"streams Anthropic SSE tokens.\"}}\n\n")
			_, _ = fmt.Fprint(w, "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n")
			_, _ = fmt.Fprint(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":16}}\n\n")
			_, _ = fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"id":"msg_demo","type":"message","role":"assistant","model":"claude-sonnet-4-20250514","content":[{"type":"text","text":"Raft guarantees election safety via monotonic term numbers and majority quorum intersection."}],"stop_reason":"end_turn","usage":{"input_tokens":28,"output_tokens":36}}`)
	}))
}

func newDemoGeminiServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ":embedContent") {
			serveGeminiDemoEmbedContent(w, r)
			return
		}
		if strings.HasSuffix(r.URL.Path, ":batchEmbedContents") {
			serveGeminiDemoBatchEmbedContents(w, r)
			return
		}
		if strings.HasSuffix(r.URL.Path, ":streamGenerateContent") {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, "data: {\"responseId\":\"resp_gem_demo\",\"modelVersion\":\"gemini-2.5-flash\",\"candidates\":[{\"index\":0,\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"GoRoute AI Gateway streams Gemini SSE tokens.\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":14,\"candidatesTokenCount\":16,\"totalTokenCount\":30}}\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"responseId":"resp_gem_demo","modelVersion":"gemini-2.5-flash","candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"Google Gemini 2.5 Flash handled this request through the unified canonical gateway contract."}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":15,"candidatesTokenCount":19,"totalTokenCount":34}}`)
	}))
}

func resolveSDKModelEndpoint(
	e ModelEntry,
	demoMocksFallback bool,
	demoURLs demoMockURLs,
	allowLoopbackOrigin func(string),
) (apiKey, apiBase string, faultSrv *httptest.Server) {
	apiKey = config.ResolveEnvValue(e.APIKey)
	apiBase = config.ResolveEnvValue(e.APIBase)
	prov, _, _ := config.ParseProviderModel(e.Model)

	if e.SimulateStatus >= 400 {
		status := e.SimulateStatus
		faultSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = fmt.Fprintf(w, `{"error":{"message":"simulated upstream status %d","type":"upstream_error"}}`, status)
		}))
		apiBase = faultSrv.URL
		allowLoopbackOrigin(apiBase)
		if apiKey == "" {
			apiKey = "simulated-fault-key"
		}
		return apiKey, apiBase, faultSrv
	}
	if apiKey == "" && demoMocksFallback {
		apiKey = "demo-mock-key" //nolint:gosec // synthetic demo-only credential for local mock upstream servers
		if apiBase == "" {
			return apiKey, demoURLs.urlForProvider(prov), nil
		}
		allowLoopbackOrigin(apiBase)
		return apiKey, apiBase, nil
	}
	if apiBase != "" {
		allowLoopbackOrigin(apiBase)
	} else if prov == domain.ProviderOllama {
		allowLoopbackOrigin("http://127.0.0.1:11434")
	}
	return apiKey, apiBase, nil
}

func buildSDKModelListEntry(e ModelEntry, apiKey, apiBase string) config.ModelListEntry {
	return config.ModelListEntry{
		ModelName:              e.ModelName,
		RoutingStrategy:        e.RoutingStrategy,
		Fallbacks:              slices.Clone(e.Fallbacks),
		ContextWindowFallbacks: toDomainFallbackTargets(e.ContextWindowFallbacks),
		ContentPolicyFallbacks: toDomainFallbackTargets(e.ContentPolicyFallbacks),
		FallbackTargets:        convertFallbackTargets(e.FallbackTargets),
		SaturationFallbacks:    convertFallbackTargets(e.SaturationFallbacks),
		DropUnsupportedParams:  e.DropUnsupportedParams,
		DisableCooldowns:       e.DisableCooldowns,
		ModelParams: config.ModelParams{
			Model:               e.Model,
			APIKey:              apiKey,
			APIBase:             apiBase,
			Region:              e.Region,
			Weight:              e.Weight,
			RPM:                 e.RPM,
			TPM:                 e.TPM,
			ITPM:                e.ITPM,
			OTPM:                e.OTPM,
			MaxParallelRequests: e.MaxParallelRequests,
			Priority:            e.Priority,
			Tags:                slices.Clone(e.Tags),
			MaxBudgetMicros:     e.MaxBudgetMicros,
			BudgetResetPeriod:   e.BudgetResetPeriod,
		},
	}
}

func readFileInParentRoot(path string) ([]byte, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(filepath.Dir(absPath))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(filepath.Base(absPath))
}

func applyRawConfigStorageOverrides(cfg *config.Config, configPath string) bool {
	if configPath == "" {
		return false
	}
	var rawCfgFile struct {
		Storage struct {
			Mode        string   `yaml:"mode"`
			PostgresDSN string   `yaml:"postgres_dsn"`
			RedisAddr   string   `yaml:"redis_addr"`
			RedisAddrs  []string `yaml:"redis_addrs"`
		} `yaml:"storage"`
		Database struct {
			URL string `yaml:"url"`
			DSN string `yaml:"dsn"`
		} `yaml:"database"`
		Redis struct {
			URL   string   `yaml:"url"`
			Addr  string   `yaml:"addr"`
			Addrs []string `yaml:"addrs"`
		} `yaml:"redis"`
	}
	if rawBytes, readErr := readFileInParentRoot(configPath); readErr == nil {
		_ = yaml.Unmarshal(rawBytes, &rawCfgFile)
	}
	switch {
	case rawCfgFile.Database.URL != "":
		cfg.Storage.PostgresDSN = config.ResolveEnvValue(rawCfgFile.Database.URL)
		if rawCfgFile.Storage.Mode == "" {
			cfg.Storage.Mode = "postgres"
		}
	case rawCfgFile.Database.DSN != "":
		cfg.Storage.PostgresDSN = config.ResolveEnvValue(rawCfgFile.Database.DSN)
		if rawCfgFile.Storage.Mode == "" {
			cfg.Storage.Mode = "postgres"
		}
	case rawCfgFile.Storage.PostgresDSN != "" && rawCfgFile.Storage.Mode == "":
		cfg.Storage.Mode = "postgres"
	}
	if rawCfgFile.Redis.URL != "" {
		cfg.Storage.RedisAddr = config.ResolveEnvValue(rawCfgFile.Redis.URL)
	} else if rawCfgFile.Redis.Addr != "" {
		cfg.Storage.RedisAddr = config.ResolveEnvValue(rawCfgFile.Redis.Addr)
	}
	if len(rawCfgFile.Redis.Addrs) > 0 && len(cfg.Storage.RedisAddrs) == 0 {
		cfg.Storage.RedisAddrs = rawCfgFile.Redis.Addrs
	}
	return rawCfgFile.Storage.RedisAddr != "" || len(rawCfgFile.Storage.RedisAddrs) > 0 ||
		rawCfgFile.Redis.URL != "" || rawCfgFile.Redis.Addr != "" || len(rawCfgFile.Redis.Addrs) > 0
}

func finalizeEmbeddedStorageConfig(cfg *config.Config, cc *clientConfig) error {
	if cc.postgresDSN != "" {
		cfg.Storage.PostgresDSN = config.ResolveEnvValue(cc.postgresDSN)
		cfg.Storage.Mode = "postgres"
	}
	if cc.redisAddr != "" {
		cfg.Storage.RedisAddr = config.ResolveEnvValue(cc.redisAddr)
	}
	if cc.localQuotaFallback != nil {
		cfg.RateLimit.FallbackToLocalOnOutage = *cc.localQuotaFallback
	}
	if strings.TrimSpace(cfg.Auth.MasterEncryptionKey) == "" &&
		cfg.Storage.Mode == "memory" && !cfg.IsNonDevEnvironment() {
		ephemeralEncKey, genErr := generateEphemeralHexKey(32)
		if genErr != nil {
			return fmt.Errorf("generate embedded master encryption key: %w", genErr)
		}
		cfg.Auth.MasterEncryptionKey = ephemeralEncKey
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("validate embedded gateway configuration: %w", err)
	}
	if cfg.Storage.Mode == "postgres" {
		requireVerifiedTLS := cfg.IsNonDevEnvironment() && !cfg.Storage.AllowInsecurePostgresTLS
		if err := storage.ValidatePostgresDSN(cfg.Storage.PostgresDSN, requireVerifiedTLS); err != nil {
			return fmt.Errorf("validate embedded gateway postgres configuration: %w", err)
		}
	}
	return nil
}

func initEmbeddedRepository(cfg *config.Config) (storage.Repository, func(), error) {
	switch cfg.Storage.Mode {
	case "postgres":
		poolOpts, err := embeddedPostgresPoolOptions(cfg)
		if err != nil {
			return nil, nil, fmt.Errorf("configure postgres pool: %w", err)
		}
		pool, err := storage.NewPostgresPoolWithOptions(context.Background(), cfg.Storage.PostgresDSN, poolOpts)
		if err != nil {
			return nil, nil, fmt.Errorf("connect postgres: %w", err)
		}
		if err := storage.RunMigrationsDirOrFS(context.Background(), pool, "migrations", migrations.UpFS); err != nil {
			pool.Close()
			return nil, nil, fmt.Errorf("run postgres migrations: %w", err)
		}
		pgRepo, err := storage.NewPostgresRepository(context.Background(), pool)
		if err != nil {
			pool.Close()
			return nil, nil, fmt.Errorf("init postgres repository: %w", err)
		}
		return pgRepo, pool.Close, nil
	case "memory":
		return storage.NewMemoryRepository(), nil, nil
	default:
		return nil, nil, fmt.Errorf("unsupported storage mode %q", cfg.Storage.Mode)
	}
}

func initEmbeddedRedisIfConfigured(cfg *config.Config, cc *clientConfig, explicitRedisFromFile bool) (*storage.RedisFabric, func(), error) {
	envRedisConfigured := strings.TrimSpace(os.Getenv("GATEWAY_REDIS_ADDR")) != "" ||
		strings.TrimSpace(os.Getenv("GATEWAY_STORAGE_REDIS_ADDR")) != "" ||
		strings.TrimSpace(os.Getenv("GATEWAY_REDIS_ADDRS")) != "" ||
		strings.TrimSpace(os.Getenv("GATEWAY_STORAGE_REDIS_ADDRS")) != ""
	explicitRedisConfigured := cc.redisAddr != "" || envRedisConfigured || explicitRedisFromFile
	if !shouldInitEmbeddedRedis(cfg.Storage, explicitRedisConfigured) {
		return nil, nil, nil
	}
	redisFabric, err := initEmbeddedRedisFabric(cfg.Storage)
	if err != nil {
		return nil, nil, err
	}
	var closeFn func()
	if redisFabric != nil && redisFabric.Client() != nil {
		closeFn = func() { _ = redisFabric.Close() }
	}
	return redisFabric, closeFn, nil
}

func startEmbeddedGateway(
	cfg *config.Config,
	cc *clientConfig,
	mode CustomAuthMode,
	repo storage.Repository,
	redisFabric *storage.RedisFabric,
) (*server.GatewayServer, error) {
	gw, err := server.New(cfg, repo, redisFabric, nil)
	if err != nil {
		return nil, err
	}
	if bootErr := gw.Bootstrap(context.Background()); bootErr != nil {
		_ = gw.Shutdown(context.Background())
		return nil, fmt.Errorf("bootstrap embedded gateway: %w", bootErr)
	}
	gw.Warmup(context.Background())
	if err := configureEmbeddedGatewayHooks(gw, cc, mode); err != nil {
		_ = gw.Shutdown(context.Background())
		return nil, err
	}
	gw.StartWorkers(context.Background())
	return gw, nil
}

func configureEmbeddedGatewayHooks(gw *server.GatewayServer, cc *clientConfig, mode CustomAuthMode) error {
	for idx, entry := range cc.guardrailScanners {
		if err := registerSDKGuardrailScanner(gw, idx, entry); err != nil {
			return err
		}
	}
	if len(cc.routingPlugins) > 0 || len(cc.preRouters) > 0 || len(cc.preRouterAliases) > 0 {
		if err := registerSDKRoutingHooks(gw, cc.routingPlugins, cc.preRouters, cc.preRouterAliases); err != nil {
			return err
		}
	}
	if mode != CustomAuthModeOff {
		gw.AuthResolver().SetEmbeddedAuthenticator(buildEmbeddedCustomAuthenticator(gw, mode, cc.customAuthenticator))
	}
	if cc.customAuthorizer != nil {
		gw.SetCustomAuthorizer(wrapCustomAuthorizer(cc.customAuthorizer))
	}
	if cc.keyRotationSecretSink != nil {
		gw.SetKeyRotationSecretSink(wrapKeySecretSink(cc.keyRotationSecretSink))
	}
	return nil
}

func buildEmbeddedCustomAuthenticator(
	gw *server.GatewayServer,
	mode CustomAuthMode,
	customAuth CustomAuthenticator,
) func(context.Context, *http.Request) (*domain.IdentityContext, error) {
	return func(ctx context.Context, req *http.Request) (*domain.IdentityContext, error) {
		decision, err := EvaluateCustomAuth(ctx, req, mode, customAuth)
		if err != nil {
			return nil, authErrorToGatewayError(err)
		}
		if decision == nil {
			return nil, nil
		}
		if vKey := strings.TrimSpace(decision.VirtualKey); vKey != "" {
			if !strings.HasPrefix(vKey, "sk-gw-") {
				return nil, &domain.GatewayError{
					StatusCode: http.StatusUnauthorized,
					Type:       domain.ErrorTypeAuthentication,
					Code:       "invalid_custom_auth_key",
					Message:    "Custom auth must return a gateway virtual key",
				}
			}
			return gw.AuthService().AuthenticateVirtualKey(ctx, vKey)
		}
		return toDomainIdentity(decision.Identity, decision.RunPostChecks), nil
	}
}

// NewClient creates a lightweight SDK client pointing to an already-running Gateway URL and Virtual API Key.
func NewClient(baseURL, apiKey string) *Client {
	cleanKey := strings.TrimSpace(apiKey)
	return &Client{
		baseURL:          strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		apiKey:           cleanKey,
		masterKey:        cleanKey,
		httpClient:       defaultSDKHTTPClient,
		maxResponseBytes: DefaultMaxResponseBytes,
	}
}

// WithKey returns a shallow copy of Client authenticated solely with the given Virtual API Key (`sk-gw-...`).
// It intentionally clears any inherited master admin key so derived clients operate with least privilege.
func (c *Client) WithKey(virtualKey string) *Client {
	return &Client{
		baseURL:          c.baseURL,
		apiKey:           strings.TrimSpace(virtualKey),
		masterKey:        "",
		httpClient:       c.httpClient,
		embeddedGW:       c.embeddedGW,
		embeddedTS:       c.embeddedTS,
		repo:             c.repo,
		redisFabric:      c.redisFabric,
		mockServers:      c.mockServers,
		closeFns:         c.closeFns,
		borrowed:         true,
		maxResponseBytes: c.maxResponseBytes,
	}
}

// WithAdminKey returns a shallow copy of Client explicitly authenticated with the provided admin credential
// for both data-plane and control-plane requests. Callers should reserve this helper for privileged administrative flows.
func (c *Client) WithAdminKey(adminKey string) *Client {
	cleanKey := strings.TrimSpace(adminKey)
	return &Client{
		baseURL:          c.baseURL,
		apiKey:           cleanKey,
		masterKey:        cleanKey,
		httpClient:       c.httpClient,
		embeddedGW:       c.embeddedGW,
		embeddedTS:       c.embeddedTS,
		repo:             c.repo,
		redisFabric:      c.redisFabric,
		mockServers:      c.mockServers,
		closeFns:         c.closeFns,
		borrowed:         true,
		maxResponseBytes: c.maxResponseBytes,
	}
}

// AdminKey returns the administrative key configured on this client, or an empty string for scoped WithKey clients.
func (c *Client) AdminKey() string {
	if c == nil {
		return ""
	}
	return c.masterKey
}

// Close cleanly shuts down the embedded gateway server and workers with a bounded
// internal timeout (no-op for remote or borrowed clients).
func (c *Client) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = c.CloseContext(ctx)
}

// CloseContext closes the embedded HTTP listener before stopping gateway workers
// and honors the caller's context. It is a no-op for remote or borrowed clients.
func (c *Client) CloseContext(ctx context.Context) error {
	if c == nil || c.borrowed {
		return nil
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
	}
	var shutdownErr error
	if c.embeddedTS != nil {
		c.embeddedTS.CloseClientConnections()
		c.embeddedTS.Close()
	}
	if c.embeddedGW != nil {
		shutdownErr = c.embeddedGW.Shutdown(ctx)
	}
	for _, fn := range c.closeFns {
		fn()
	}
	for _, ms := range c.mockServers {
		ms.Close()
	}
	if shutdownErr != nil {
		return shutdownErr
	}
	return ctx.Err()
}

func (c *Client) responseLimit() int64 {
	if c == nil || c.maxResponseBytes <= 0 {
		return DefaultMaxResponseBytes
	}
	return c.maxResponseBytes
}

func readBoundedBody(body io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = DefaultMaxResponseBytes
	}
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: response exceeds %d bytes; use a streaming file API for large content", ErrResponseTooLarge, limit)
	}
	return data, nil
}

func (c *Client) readBoundedResponse(body io.Reader) ([]byte, error) {
	return readBoundedBody(body, c.responseLimit())
}

// readErrorBody bounds error diagnostics so a malicious or broken upstream cannot
// force the SDK to buffer an unbounded error payload.
func readErrorBody(body io.Reader) []byte {
	data, _ := io.ReadAll(io.LimitReader(body, 1<<20))
	return data
}

// SetKeyRotationSecretSink updates the embedded gateway's KeySecretSink at runtime (no-op on remote clients).
func (c *Client) SetKeyRotationSecretSink(sink KeySecretSink) {
	if c == nil || c.embeddedGW == nil {
		return
	}
	c.embeddedGW.SetKeyRotationSecretSink(wrapKeySecretSink(sink))
}

// BaseURL returns the HTTP base URL of the gateway (useful when exposing an embedded gateway or inspecting endpoints).
func (c *Client) BaseURL() string {
	return c.baseURL
}

// RequestOption customizes a Chat, ChatWithMessages, or StreamChat request.
type RequestOption func(*ChatRequest)

// WithSystem prepends a system instruction message to the chat request.
func WithSystem(systemPrompt string) RequestOption {
	return func(r *ChatRequest) {
		if strings.TrimSpace(systemPrompt) == "" {
			return
		}
		msgs := make([]Message, 0, len(r.Messages)+1)
		msgs = append(msgs, Message{Role: "system", Content: systemPrompt})
		msgs = append(msgs, r.Messages...)
		r.Messages = msgs
	}
}

// WithTemperature sets the sampling temperature (0.0 to 2.0).
func WithTemperature(temp float64) RequestOption {
	return func(r *ChatRequest) {
		r.Temperature = &temp
	}
}

// WithMaxTokens sets the maximum output tokens (`max_tokens`).
func WithMaxTokens(maxTokens int) RequestOption {
	return func(r *ChatRequest) {
		r.MaxTokens = &maxTokens
	}
}

// WithReasoningEffort sets the reasoning effort ("none", "minimal", "low", "medium", "high", "xhigh", "max").
func WithReasoningEffort(effort string) RequestOption {
	return func(r *ChatRequest) {
		r.ReasoningEffort = effort
	}
}

// WithExtraParams merges provider-specific extra parameters (such as "thinking_budget",
// "top_k", or "seed") into the chat request's ExtraParams map.
func WithExtraParams(params map[string]any) RequestOption {
	cloned := maps.Clone(params)
	return func(r *ChatRequest) {
		if len(cloned) == 0 {
			return
		}
		if r.ExtraParams == nil {
			r.ExtraParams = make(map[string]any, len(cloned))
		}
		maps.Copy(r.ExtraParams, cloned)
	}
}

// WithThinkingBudget sets ExtraParams["thinking_budget"] for models that support explicit
// thinking token budgets (use 0 to disable thinking on Gemini 2.5 Flash; mandatory-thinking
// Gemini 2.5 Pro clamps values below 128 to 128, Gemini 3.x/4.x thinkingLevel models ignore
// thinking_budget, and non-thinking Gemini models omit thinkingConfig).
func WithThinkingBudget(tokens int) RequestOption {
	return func(r *ChatRequest) {
		if tokens < 0 {
			return
		}
		if r.ExtraParams == nil {
			r.ExtraParams = make(map[string]any, 1)
		}
		r.ExtraParams["thinking_budget"] = tokens
	}
}

func toDomainChatRequest(req ChatRequest) domain.CanonicalChatRequest {
	cReq := domain.CanonicalChatRequest{
		Model:             req.Model,
		ToolChoice:        req.ToolChoice,
		Temperature:       req.Temperature,
		TopP:              req.TopP,
		MaxTokens:         req.MaxTokens,
		Stop:              slices.Clone(req.Stop),
		Stream:            req.Stream,
		ReasoningEffort:   req.ReasoningEffort,
		User:              req.User,
		Metadata:          maps.Clone(req.Metadata),
		ExtraParams:       maps.Clone(req.ExtraParams),
		Messages:          make([]domain.CanonicalMessage, 0, len(req.Messages)),
		GoRouteExtensions: toDomainGoRouteExtensions(req.RoutingHints),
	}
	if req.ResponseFormat != nil {
		cReq.ResponseFormat = &domain.ResponseFormat{
			Type:       req.ResponseFormat.Type,
			JSONSchema: maps.Clone(req.ResponseFormat.JSONSchema),
		}
	}
	for _, t := range req.Tools {
		cReq.Tools = append(cReq.Tools, domain.CanonicalTool{
			Type: t.Type,
			Function: domain.CanonicalFunction{
				Name:        t.Function.Name,
				Description: t.Function.Description,
				Parameters:  maps.Clone(t.Function.Parameters),
				Strict:      t.Function.Strict,
			},
		})
	}
	for _, m := range req.Messages {
		cm := domain.CanonicalMessage{
			Role:             m.Role,
			Content:          m.Content,
			ReasoningContent: m.ReasoningContent,
			Name:             m.Name,
			ToolCallID:       m.ToolCallID,
		}
		for _, tc := range m.ToolCalls {
			cm.ToolCalls = append(cm.ToolCalls, domain.CanonicalToolCall{
				ID:   tc.ID,
				Type: tc.Type,
				Function: domain.CanonicalFunctionCall{
					Name:      tc.Function.Name,
					Arguments: tc.Function.Arguments,
				},
			})
		}
		cReq.Messages = append(cReq.Messages, cm)
	}
	return cReq
}

func toUsageInfo(u domain.TokenUsage) UsageInfo {
	return UsageInfo{
		PromptTokens:        u.PromptTokens,
		CompletionTokens:    u.CompletionTokens,
		TotalTokens:         u.TotalTokens,
		CachedPromptTokens:  u.CachedPromptTokens,
		CacheCreationTokens: u.CacheCreationTokens,
		ReasoningTokens:     u.ReasoningTokens,
	}
}

func fromDomainChatResponse(raw domain.CanonicalChatResponse) ChatResponse {
	out := ChatResponse{
		ID:       raw.ID,
		Object:   raw.Object,
		Created:  raw.Created,
		Model:    raw.Model,
		Provider: string(raw.Provider),
		Usage:    toUsageInfo(raw.Usage),
		Metadata: maps.Clone(raw.Metadata),
	}
	if len(raw.Choices) > 0 {
		out.Choices = make([]ChatChoice, 0, len(raw.Choices))
		for _, ch := range raw.Choices {
			msg := Message{
				Role:             ch.Message.Role,
				Content:          ch.Message.Content,
				ReasoningContent: ch.Message.ReasoningContent,
				Name:             ch.Message.Name,
				ToolCallID:       ch.Message.ToolCallID,
			}
			for _, tc := range ch.Message.ToolCalls {
				msg.ToolCalls = append(msg.ToolCalls, ToolCall{
					ID:   tc.ID,
					Type: tc.Type,
					Function: FunctionCall{
						Name:      tc.Function.Name,
						Arguments: tc.Function.Arguments,
					},
				})
			}
			out.Choices = append(out.Choices, ChatChoice{
				Index:        ch.Index,
				Message:      msg,
				FinishReason: ch.FinishReason,
			})
		}
	}
	return out
}

// Chat executes a 1-line chat completion request (supporting explicit models like "gpt-4o-mini",
// logical aliases like "fast" or "reasoning", and smart routing "auto").
func (c *Client) Chat(ctx context.Context, model, userPrompt string, opts ...RequestOption) (*ChatResult, error) {
	req := ChatRequest{
		Model: model,
		Messages: []Message{
			{Role: "user", Content: userPrompt},
		},
	}
	return c.ChatWithMessages(ctx, req, opts...)
}

// ChatWithMessages sends a multi-turn, tool-enabled, or customized chat completion request.
func (c *Client) ChatWithMessages(ctx context.Context, req ChatRequest, opts ...RequestOption) (*ChatResult, error) {
	req.ExtraParams = maps.Clone(req.ExtraParams)
	req.Metadata = maps.Clone(req.Metadata)
	req.Messages = slices.Clone(req.Messages)
	for _, opt := range opts {
		if opt != nil {
			opt(&req)
		}
	}
	return c.chatCanonical(ctx, toDomainChatRequest(req))
}

func (c *Client) chatCanonical(ctx context.Context, req domain.CanonicalChatRequest) (*ChatResult, error) {
	req.Stream = false
	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal chat request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/chat/completions", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := c.readBoundedResponse(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("gateway error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var raw domain.CanonicalChatResponse
	if err := json.Unmarshal(respBody, &raw); err != nil {
		return nil, fmt.Errorf("decode chat response: %w", err)
	}

	pubRaw := fromDomainChatResponse(raw)
	res := &ChatResult{
		Provider: pubRaw.Provider,
		Model:    pubRaw.Model,
		Usage:    pubRaw.Usage,
		Raw:      pubRaw,
	}
	if len(pubRaw.Choices) > 0 {
		res.Content = pubRaw.Choices[0].Message.Content
		res.ReasoningContent = pubRaw.Choices[0].Message.ReasoningContent
	}
	populateChatResultFromHeaders(res, resp.Header)
	return res, nil
}

// StreamChat executes a streaming SSE chat completion (`stream: true`), invoking `onDelta` for each text token
// as it arrives and returning the aggregated `ChatResult`.
func (c *Client) StreamChat(ctx context.Context, model, userPrompt string, onDelta func(delta string) error, opts ...RequestOption) (*ChatResult, error) {
	pubReq := ChatRequest{
		Model:  model,
		Stream: true,
		Messages: []Message{
			{Role: "user", Content: userPrompt},
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&pubReq)
		}
	}
	req := toDomainChatRequest(pubReq)
	req.Stream = true

	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/chat/completions", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		b := readErrorBody(resp.Body)
		return nil, fmt.Errorf("gateway stream error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}

	var fullText strings.Builder
	var lastModel string
	var usage UsageInfo

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "[DONE]" {
			break
		}
		var frame struct {
			domain.CanonicalStreamChunk
			Error json.RawMessage `json:"error"`
		}
		if err := json.Unmarshal([]byte(payload), &frame); err != nil {
			continue
		}
		if errCode, errMsg, hasErr := parseStreamSSEErrorFrame(frame.Error); hasErr {
			partial := &ChatResult{
				Content: fullText.String(),
				Model:   lastModel,
				Usage:   usage,
			}
			populateChatResultFromHeaders(partial, resp.Header)
			return partial, fmt.Errorf("gateway stream error (%s): %s", errCode, errMsg)
		}
		chunk := frame.CanonicalStreamChunk
		if chunk.Model != "" {
			lastModel = chunk.Model
		}
		if chunk.Usage != nil {
			usage = toUsageInfo(*chunk.Usage)
		}
		for _, ch := range chunk.Choices {
			if ch.Delta.Content != "" {
				fullText.WriteString(ch.Delta.Content)
				if onDelta != nil {
					if err := onDelta(ch.Delta.Content); err != nil {
						return nil, err
					}
				}
			}
		}
	}

	res := &ChatResult{
		Content: fullText.String(),
		Model:   lastModel,
		Usage:   usage,
	}
	populateChatResultFromHeaders(res, resp.Header)
	return res, scanner.Err()
}

// ListModels returns the IDs of all models visible to the caller's Virtual API Key via `GET /v1/models`.
func (c *Client) ListModels(ctx context.Context) ([]string, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/models", nil)
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := c.readBoundedResponse(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("list models error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(respBody, &list); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(list.Data))
	for _, m := range list.Data {
		ids = append(ids, m.ID)
	}
	return ids, nil
}

// CreateVirtualKey issues a new scoped Virtual API Key (`sk-gw-...`) via `POST /admin/v1/keys`.
func (c *Client) CreateVirtualKey(ctx context.Context, req VirtualKeyRequest) (*VirtualKeyInfo, error) {
	vkReq := domain.VirtualKey{
		Name:                  req.Name,
		OrgID:                 req.OrgID,
		TeamID:                req.TeamID,
		ProjectID:             req.ProjectID,
		UserID:                req.UserID,
		Role:                  domain.Role(req.Role),
		MaxBudgetMicros:       req.MaxBudgetMicros,
		BudgetResetPeriod:     domain.BudgetResetPeriod(req.BudgetResetPeriod),
		RPMLimit:              req.RPMLimit,
		TPMLimit:              req.TPMLimit,
		MaxConcurrentRequests: req.MaxConcurrentRequests,
		AllowedModels:         cloneOptionalStringSlice(req.AllowedModels),
		AllowedEndpoints:      cloneOptionalStringSlice(req.AllowedEndpoints),
		AllowedMCPServers:     cloneOptionalStringSlice(req.AllowedMCPServers),
		AllowedMCPTools:       cloneOptionalStringSlice(req.AllowedMCPTools),
		AllowedMCPToolsets:    cloneOptionalStringSlice(req.AllowedMCPToolsets),
		AllowedA2AAgents:      cloneOptionalStringSlice(req.AllowedA2AAgents),
		AllowedClientApps:     cloneOptionalStringSlice(req.AllowedClientApps),
		MinPriorityRank:       req.MinPriorityRank,
		AllowedRoutingTags:    cloneOptionalStringSlice(req.AllowedRoutingTags),
		Metadata:              maps.Clone(req.Metadata),
	}
	vk, err := c.issueVirtualKey(ctx, vkReq)
	if err != nil {
		return nil, err
	}
	return &VirtualKeyInfo{
		ID:                 vk.ID,
		Key:                vk.RawKey,
		KeyPrefix:          vk.KeyPrefix,
		Name:               vk.Name,
		Role:               string(vk.Role),
		OrgID:              vk.OrgID,
		TeamID:             vk.TeamID,
		ProjectID:          vk.ProjectID,
		UserID:             vk.UserID,
		MaxBudgetMicros:    vk.MaxBudgetMicros,
		RPMLimit:           vk.RPMLimit,
		TPMLimit:           vk.TPMLimit,
		AllowedModels:      vk.AllowedModels,
		AllowedEndpoints:   slices.Clone(vk.AllowedEndpoints),
		MinPriorityRank:    vk.MinPriorityRank,
		AllowedRoutingTags: slices.Clone(vk.AllowedRoutingTags),
		IsActive:           vk.IsActive,
	}, nil
}

func (c *Client) issueVirtualKey(ctx context.Context, req domain.VirtualKey) (*domain.VirtualKey, error) {
	if strings.TrimSpace(req.OrgID) == "" {
		req.OrgID = "org_default"
	}
	if req.Role == "" {
		req.Role = domain.RoleDeveloper
	}
	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/admin/v1/keys", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.adminKey())
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := c.readBoundedResponse(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("issue virtual key error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var vk domain.VirtualKey
	if err := json.Unmarshal(respBody, &vk); err != nil {
		return nil, err
	}
	return &vk, nil
}

// RevokeVirtualKey immediately revokes a Virtual API Key across L1/L2 caches and storage via `POST /admin/v1/keys/{id}/revoke`.
func (c *Client) RevokeVirtualKey(ctx context.Context, keyID string) error {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/admin/v1/keys/"+url.PathEscape(keyID)+"/revoke", nil)
	if err != nil {
		return err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.adminKey())

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		b := readErrorBody(resp.Body)
		return fmt.Errorf("revoke virtual key error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

// CallMCP sends a raw JSON-RPC 2.0 payload to an MCP endpoint:
// pass route="" for Virtual Hub (/mcp), route="{serverSlug}" for scoped server, or route="toolsets/{toolsetSlug}".
func (c *Client) CallMCP(ctx context.Context, route string, reqBody []byte, headers http.Header) (*MCPResponse, error) {
	route = strings.TrimPrefix(route, "/mcp")
	route = strings.TrimPrefix(route, "/")
	targetURL := c.baseURL + "/mcp"
	if route != "" {
		targetURL += "/" + route
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}

	token := c.apiKey
	if token == "" && !c.borrowed {
		token = c.masterKey
	}
	if token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+token)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")

	for k, vals := range headers {
		httpReq.Header.Del(k)
		for _, v := range vals {
			httpReq.Header.Add(k, v)
		}
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := c.readBoundedResponse(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("mcp request error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var rpcResp MCPResponse
	if err := json.Unmarshal(respBody, &rpcResp); err != nil {
		return nil, fmt.Errorf("decode json-rpc response (HTTP %d): %w (body: %s)", resp.StatusCode, err, string(respBody))
	}
	return &rpcResp, nil
}

// ListMCPTools retrieves available tools from the Virtual Hub, scoped server, or curated toolset.
func (c *Client) ListMCPTools(ctx context.Context, route string) ([]map[string]any, error) {
	reqBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	resp, err := c.CallMCP(ctx, route, reqBody, nil)
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("mcp error (%d): %s", resp.Error.Code, resp.Error.Message)
	}

	resultMap, ok := resp.Result.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("unexpected result format: %T", resp.Result)
	}
	rawTools, ok := resultMap["tools"].([]any)
	if !ok {
		return []map[string]any{}, nil
	}

	tools := make([]map[string]any, 0, len(rawTools))
	for _, t := range rawTools {
		if tm, ok := t.(map[string]any); ok {
			tools = append(tools, tm)
		}
	}
	return tools, nil
}

// CallMCPTool executes a tool on the target MCP endpoint.
func (c *Client) CallMCPTool(ctx context.Context, route, name string, args map[string]any) (*MCPResponse, error) {
	payload := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      name,
			"arguments": args,
		},
	}
	reqBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return c.CallMCP(ctx, route, reqBytes, nil)
}

// SetA2AAgentKillSwitch toggles an emergency kill-switch for an A2A agent via admin API.
func (c *Client) SetA2AAgentKillSwitch(ctx context.Context, agentID string, killed bool) error {
	endpointURL := fmt.Sprintf("%s/admin/v1/a2a/agents/%s/kill-switch", c.baseURL, url.PathEscape(agentID))
	payload, _ := json.Marshal(map[string]any{"killed": killed})
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+c.adminKey())

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		respBody := readErrorBody(resp.Body)
		return fmt.Errorf("admin a2a error (HTTP %d): %s", resp.StatusCode, string(respBody))
	}
	return nil
}

// AddMCPServer registers an upstream MCP server via `POST /admin/v1/mcp/servers`.
func (c *Client) AddMCPServer(ctx context.Context, srv MCPServerConfig) (string, error) {
	mcpServer := domain.MCPServer{
		OrgID:         "org_default",
		Name:          srv.Name,
		Slug:          srv.Slug,
		TransportType: srv.Transport,
		EndpointURL:   srv.URL,
		IsActive:      srv.Enabled,
	}
	if mcpServer.TransportType == "" {
		mcpServer.TransportType = "streamable_http"
	}
	res, err := doJSON[struct {
		Server domain.MCPServer `json:"server"`
	}](c, ctx, http.MethodPost, "/admin/v1/mcp/servers", c.adminKey(), mcpServer)
	if err != nil {
		return "", err
	}
	return res.Server.ID, nil
}

// SyncMCPTools triggers a discovery sync for an MCP server via POST /admin/v1/mcp/servers/{serverID}/sync.
func (c *Client) SyncMCPTools(ctx context.Context, serverID string) (int, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/admin/v1/mcp/servers/%s/sync", c.baseURL, url.PathEscape(serverID)), nil)
	if err != nil {
		return 0, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.adminKey())

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := c.readBoundedResponse(resp.Body)
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("sync mcp tools error (HTTP %d): %s", resp.StatusCode, string(respBody))
	}

	var res struct {
		ToolsCount int `json:"tools_count"`
	}
	if err := json.Unmarshal(respBody, &res); err != nil {
		return 0, err
	}
	return res.ToolsCount, nil
}

// AddA2AAgent registers an upstream A2A agent via `POST /admin/v1/a2a/agents`.
func (c *Client) AddA2AAgent(ctx context.Context, agent A2AAgentConfig) (string, error) {
	status := strings.ToLower(strings.TrimSpace(agent.Status))
	isActive := status != "inactive" && status != "disabled"
	a2aAgent := domain.A2AAgent{
		OrgID:       "org_default",
		Name:        agent.Name,
		Slug:        agent.Slug,
		EndpointURL: agent.EndpointURL,
		IsActive:    isActive,
	}
	if desc := strings.TrimSpace(agent.Description); desc != "" {
		if cardBytes, err := json.Marshal(map[string]any{
			"name":        agent.Name,
			"description": desc,
		}); err == nil {
			a2aAgent.AgentCardJSON = string(cardBytes)
		}
	}
	res, err := doJSON[struct {
		Agent domain.A2AAgent `json:"agent"`
	}](c, ctx, http.MethodPost, "/admin/v1/a2a/agents", c.adminKey(), a2aAgent)
	if err != nil {
		return "", err
	}
	return res.Agent.ID, nil
}

// GetWellKnownAgentCard fetches the cryptographically signed gateway agent card.
func (c *Client) GetWellKnownAgentCard(ctx context.Context) (map[string]any, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/.well-known/agent-card.json", nil)
	if err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := c.readBoundedResponse(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("agent card error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var card map[string]any
	if err := json.Unmarshal(respBody, &card); err != nil {
		return nil, err
	}
	return card, nil
}

func (c *Client) adminKey() string {
	if c.masterKey != "" {
		return c.masterKey
	}
	return c.apiKey
}

var defaultSDKHTTPClient = newDefaultSDKHTTPClient()

func newDefaultSDKHTTPClient() *http.Client {
	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.DialContext = (&net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}).DialContext
	transport.TLSHandshakeTimeout = 10 * time.Second
	transport.ResponseHeaderTimeout = 60 * time.Second
	transport.ExpectContinueTimeout = 1 * time.Second
	transport.IdleConnTimeout = 90 * time.Second
	return &http.Client{
		Transport: transport,
		Timeout:   0,
	}
}

func generateEphemeralHexKey(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func generateEphemeralAdminKey() (string, error) {
	hexPart, err := generateEphemeralHexKey(32)
	if err != nil {
		return "", err
	}
	return "sk-gw-admin-" + hexPart, nil
}

func embeddedPostgresPoolOptions(cfg *config.Config) (storage.PostgresPoolOptions, error) {
	if cfg == nil {
		return storage.PostgresPoolOptions{}, nil
	}
	iam := cfg.Storage.RDSIAM
	var policy *network.Policy
	if iam.Enabled {
		var err error
		policy, err = network.NewPolicy(cfg.Security.Network.OutboundSSRF)
		if err != nil {
			return storage.PostgresPoolOptions{}, err
		}
	}
	return storage.BuildPostgresPoolOptions(storage.PostgresPoolConfigInput{
		RDSIAMEnabled:        iam.Enabled,
		AllowAmbientCloudIAM: cfg.Auth.AllowAmbientCloudIAM,
		RDSIAMRegion:         config.ResolveEnvValue(iam.Region),
		RDSIAMAccessKeyID:    config.ResolveEnvValue(iam.AccessKeyID),
		RDSIAMSecretKey:      config.ResolveEnvValue(iam.SecretAccessKey),
		RDSIAMSessionToken:   config.ResolveEnvValue(iam.SessionToken),
		RDSIAMRoleARN:        config.ResolveEnvValue(iam.RoleARN),
		RDSIAMWebIdentity:    config.ResolveEnvValue(iam.WebIdentityFile),
		NetPolicy:            policy,
	})
}

func shouldInitEmbeddedRedis(sc config.StorageConfig, explicit bool) bool {
	if explicit || len(sc.RedisAddrs) > 0 {
		return true
	}
	addr := strings.TrimSpace(sc.RedisAddr)
	return addr != "" && addr != "localhost:6379"
}

func initEmbeddedRedisFabric(sc config.StorageConfig) (*storage.RedisFabric, error) {
	var tlsConfig *tls.Config
	if sc.RedisTLS.Enabled {
		built, err := storage.BuildRedisTLSConfig(sc.RedisTLS.CAFile, sc.RedisTLS.CertFile, sc.RedisTLS.KeyFile, sc.RedisTLS.ServerName)
		if err != nil {
			return nil, err
		}
		tlsConfig = built
	}
	addrs := sc.RedisAddrs
	if len(addrs) == 0 && strings.TrimSpace(sc.RedisAddr) != "" {
		addrs = []string{strings.TrimSpace(sc.RedisAddr)}
	}
	opts, err := storage.BuildRedisUniversalOptions(addrs, sc.RedisMasterName, sc.RedisPass, sc.RedisDB, sc.RedisTLS.Enabled, tlsConfig)
	if err != nil {
		return nil, err
	}
	return storage.NewRedisFabricWithOptions(opts), nil
}

func parseStreamSSEErrorFrame(raw json.RawMessage) (code string, msg string, ok bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", "", false
	}
	code = "stream_error"
	msg = string(trimmed)
	var errObj struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    string `json:"code"`
	}
	if unmarshalErr := json.Unmarshal(trimmed, &errObj); unmarshalErr == nil && (errObj.Message != "" || errObj.Code != "" || errObj.Type != "") {
		if errObj.Code != "" {
			code = errObj.Code
		} else if errObj.Type != "" {
			code = errObj.Type
		}
		if errObj.Message != "" {
			msg = errObj.Message
		}
	}
	return code, msg, true
}

func extractLoopbackOrigin(rawURL string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u == nil {
		return "", false
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host := strings.TrimRight(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if host == "" {
		return "", false
	}
	isLoopback := host == "localhost" || strings.HasSuffix(host, ".localhost")
	if !isLoopback {
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			isLoopback = true
		}
	}
	if !isLoopback {
		return "", false
	}
	port := strings.TrimSpace(u.Port())
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return scheme + "://" + net.JoinHostPort(host, port), true
}

func parseHeaderInt64(v string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	return n
}

func (c *Client) doRawPost(ctx context.Context, path, contentType string, body io.Reader) ([]byte, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	if contentType != "" {
		httpReq.Header.Set("Content-Type", contentType)
	}
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := c.readBoundedResponse(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("gateway error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return respBody, nil
}

func doJSONPost[Req any, Resp any](c *Client, ctx context.Context, path string, req Req) (*Resp, error) {
	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal request for %s: %w", path, err)
	}
	raw, err := c.doRawPost(ctx, path, "application/json", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	var out Resp
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode response from %s: %w", path, err)
	}
	return &out, nil
}

// CreateCompletion executes a legacy text completion via `POST /v1/completions`.
func (c *Client) CreateCompletion(ctx context.Context, req CompletionRequest) (*CompletionResponse, error) {
	req.Stream = false
	return doJSONPost[CompletionRequest, CompletionResponse](c, ctx, "/v1/completions", req)
}

// StreamCompletion executes a streaming legacy text completion via `POST /v1/completions` (`stream: true`),
// invoking `onDelta` for each text token as it arrives and returning the aggregated CompletionResponse.
func (c *Client) StreamCompletion(ctx context.Context, req CompletionRequest, onDelta func(delta string) error) (*CompletionResponse, error) {
	req.Stream = true
	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal completions stream request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/completions", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		b := readErrorBody(resp.Body)
		return nil, fmt.Errorf("gateway stream error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}

	acc := &completionStreamAccumulator{}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "[DONE]" {
			break
		}
		var frame completionSSEFrame
		if json.Unmarshal([]byte(payload), &frame) != nil {
			continue
		}
		if err := acc.applyFrame(&frame, onDelta); err != nil {
			return nil, err
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return acc.finish(req.Model), nil
}

type completionSSEFrame struct {
	ID      string     `json:"id"`
	Model   string     `json:"model"`
	Usage   *UsageInfo `json:"usage"`
	Choices []struct {
		Index int    `json:"index"`
		Text  string `json:"text"`
		Delta struct {
			Content string `json:"content"`
		} `json:"delta"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    string `json:"code"`
	} `json:"error"`
}

type completionStreamAccumulator struct {
	fullText     strings.Builder
	lastID       string
	lastModel    string
	finishReason string
	usage        UsageInfo
}

func (a *completionStreamAccumulator) applyFrame(frame *completionSSEFrame, onDelta func(delta string) error) error {
	if frame.Error != nil && frame.Error.Message != "" {
		return fmt.Errorf("gateway stream error (%s): %s", frame.Error.Code, frame.Error.Message)
	}
	if frame.ID != "" {
		a.lastID = frame.ID
	}
	if frame.Model != "" {
		a.lastModel = frame.Model
	}
	if frame.Usage != nil && (frame.Usage.TotalTokens > 0 || frame.Usage.PromptTokens > 0 || frame.Usage.CompletionTokens > 0) {
		a.usage = *frame.Usage
	}
	for _, ch := range frame.Choices {
		if ch.FinishReason != "" {
			a.finishReason = ch.FinishReason
		}
		text := ch.Text
		if text == "" {
			text = ch.Delta.Content
		}
		if text != "" {
			a.fullText.WriteString(text)
			if onDelta != nil {
				if err := onDelta(text); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (a *completionStreamAccumulator) finish(defaultModel string) *CompletionResponse {
	model := a.lastModel
	if model == "" {
		model = defaultModel
	}
	return &CompletionResponse{
		ID:    a.lastID,
		Model: model,
		Choices: []CompletionChoice{{
			Index:        0,
			Text:         a.fullText.String(),
			FinishReason: a.finishReason,
		}},
		Usage: a.usage,
	}
}

func (c *Client) streamResponsesSSE(ctx context.Context, bodyBytes []byte, onDelta func(delta string) error) (json.RawMessage, string, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/responses", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, "", err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		b := readErrorBody(resp.Body)
		return nil, "", fmt.Errorf("gateway stream error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}

	var fullText strings.Builder
	var rawFinal json.RawMessage

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "[DONE]" {
			break
		}
		var ev struct {
			Type     string          `json:"type"`
			Delta    string          `json:"delta"`
			Response json.RawMessage `json:"response"`
			Error    *struct {
				Message string `json:"message"`
				Type    string `json:"type"`
				Code    string `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(payload), &ev); err != nil {
			continue
		}
		if ev.Error != nil && ev.Error.Message != "" {
			return nil, "", fmt.Errorf("gateway stream error (%s): %s", ev.Error.Code, ev.Error.Message)
		}
		if ev.Delta != "" {
			fullText.WriteString(ev.Delta)
			if onDelta != nil {
				if err := onDelta(ev.Delta); err != nil {
					return nil, "", err
				}
			}
		}
		if len(ev.Response) > 0 && string(ev.Response) != "null" {
			rawFinal = ev.Response
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, "", err
	}
	return rawFinal, fullText.String(), nil
}

// Messages executes a non-streaming Anthropic Messages API call via `POST /v1/messages`.
func (c *Client) Messages(ctx context.Context, req map[string]any) (map[string]any, error) {
	payload := make(map[string]any, len(req)+1)
	for k, v := range req {
		payload[k] = v
	}
	payload["stream"] = false
	out, err := doJSONPost[map[string]any, map[string]any](c, ctx, "/v1/messages", payload)
	if err != nil {
		return nil, err
	}
	return *out, nil
}

// StreamMessages executes a streaming Anthropic Messages API call via `POST /v1/messages` (`stream: true`),
// invoking `onDelta` for each text delta (`content_block_delta`) and returning the aggregated message object.
func (c *Client) StreamMessages(ctx context.Context, req map[string]any, onDelta func(delta string) error) (map[string]any, error) {
	payload := make(map[string]any, len(req)+1)
	for k, v := range req {
		payload[k] = v
	}
	payload["stream"] = true

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal messages stream request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/messages", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		b := readErrorBody(resp.Body)
		return nil, fmt.Errorf("gateway stream error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}

	result := map[string]any{
		"type": "message",
		"role": "assistant",
	}
	if m, ok := req["model"].(string); ok && m != "" {
		result["model"] = m
	}
	var fullText strings.Builder

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		dataPayload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if dataPayload == "[DONE]" {
			break
		}
		var ev struct {
			Type    string         `json:"type"`
			Message map[string]any `json:"message"`
			Delta   struct {
				Type       string `json:"type"`
				Text       string `json:"text"`
				StopReason string `json:"stop_reason"`
			} `json:"delta"`
			Usage map[string]any `json:"usage"`
			Error *struct {
				Message string `json:"message"`
				Type    string `json:"type"`
				Code    string `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(dataPayload), &ev); err != nil {
			continue
		}
		if ev.Error != nil && ev.Error.Message != "" {
			return nil, fmt.Errorf("gateway stream error (%s): %s", ev.Error.Code, ev.Error.Message)
		}
		if ev.Message != nil {
			for k, v := range ev.Message {
				result[k] = v
			}
		}
		if ev.Delta.Text != "" {
			fullText.WriteString(ev.Delta.Text)
			if onDelta != nil {
				if err := onDelta(ev.Delta.Text); err != nil {
					return nil, err
				}
			}
		}
		if ev.Delta.StopReason != "" {
			result["stop_reason"] = ev.Delta.StopReason
		}
		if ev.Usage != nil {
			result["usage"] = ev.Usage
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	result["content"] = []map[string]any{
		{"type": "text", "text": fullText.String()},
	}
	result["text"] = fullText.String()
	return result, nil
}

// AudioTranscriptionRequest configures a multipart audio transcription or translation request.
type AudioTranscriptionRequest struct {
	Model          string
	FileName       string
	Audio          io.Reader
	Language       string
	Prompt         string
	ResponseFormat string
	IsTranslation  bool
}

// multipartFilePart describes one file section of a streaming multipart body.
type multipartFilePart struct {
	field  string
	name   string
	reader io.Reader
}

// contextReader aborts a blocking source read once the request context is done.
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr *contextReader) Read(p []byte) (int, error) {
	if cr.ctx != nil {
		if err := cr.ctx.Err(); err != nil {
			return 0, err
		}
	}
	return cr.r.Read(p)
}

// streamMultipart builds a multipart/form-data body incrementally through an
// io.Pipe so large uploads are never accumulated in memory. Closing the returned
// reader unblocks the writer goroutine.
func (c *Client) streamMultipart(ctx context.Context, fields [][2]string, files []multipartFilePart) (io.ReadCloser, string) {
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	contentType := mw.FormDataContentType()
	go func() {
		writeErr := func() error {
			for _, field := range fields {
				if err := ctx.Err(); err != nil {
					return err
				}
				if err := mw.WriteField(field[0], field[1]); err != nil {
					return err
				}
			}
			for _, file := range files {
				if file.reader == nil {
					continue
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				part, err := mw.CreateFormFile(file.field, file.name)
				if err != nil {
					return err
				}
				if _, err := io.Copy(part, &contextReader{ctx: ctx, r: file.reader}); err != nil {
					return err
				}
			}
			return nil
		}()
		if writeErr != nil {
			_ = pw.CloseWithError(writeErr)
			return
		}
		if err := mw.Close(); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		_ = pw.Close()
	}()
	return pr, contentType
}

func (c *Client) postAudioTranscription(ctx context.Context, req AudioTranscriptionRequest) ([]byte, string, error) {
	if req.Audio == nil {
		return nil, "", fmt.Errorf("audio reader is required")
	}
	fileName := strings.TrimSpace(req.FileName)
	if fileName == "" {
		fileName = "audio.wav"
	}

	fields := [][2]string{{"model", req.Model}}
	if req.Language != "" {
		fields = append(fields, [2]string{"language", req.Language})
	}
	if req.Prompt != "" {
		fields = append(fields, [2]string{"prompt", req.Prompt})
	}
	if req.ResponseFormat != "" {
		fields = append(fields, [2]string{"response_format", req.ResponseFormat})
	}
	body, contentType := c.streamMultipart(ctx, fields, []multipartFilePart{{field: "file", name: fileName, reader: req.Audio}})
	defer func() { _ = body.Close() }()

	path := "/v1/audio/transcriptions"
	if req.IsTranslation {
		path = "/v1/audio/translations"
	}
	raw, err := c.doRawPost(ctx, path, contentType, body)
	if err != nil {
		return nil, path, err
	}
	return raw, path, nil
}

func (c *Client) doRequest(ctx context.Context, method, path, authToken, contentType string, body io.Reader) ([]byte, error) {
	httpReq, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	if authToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+authToken)
	}
	if contentType != "" {
		httpReq.Header.Set("Content-Type", contentType)
	}
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := c.readBoundedResponse(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("gateway error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return respBody, nil
}

func doJSON[Resp any](c *Client, ctx context.Context, method, path, authToken string, reqBody any) (*Resp, error) {
	var bodyReader io.Reader
	var contentType string
	if reqBody != nil {
		bodyBytes, err := json.Marshal(reqBody)
		if err != nil {
			return nil, fmt.Errorf("marshal request for %s: %w", path, err)
		}
		bodyReader = bytes.NewReader(bodyBytes)
		contentType = "application/json"
	}
	raw, err := c.doRequest(ctx, method, path, authToken, contentType, bodyReader)
	if err != nil {
		return nil, err
	}
	var out Resp
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode response from %s: %w", path, err)
	}
	return &out, nil
}

// UploadFile uploads a multipart file via `POST /v1/files`, streaming the content
// from req.Content without buffering the whole file in memory.
func (c *Client) UploadFile(ctx context.Context, req FileUploadRequest) (*FileObject, error) {
	return c.UploadFileStream(ctx, req.FileName, req.Purpose, req.Content)
}

// UploadFileStream uploads a file via `POST /v1/files` from r, using a streaming
// multipart encoder so memory use stays proportional to the copy buffer rather
// than the file size.
func (c *Client) UploadFileStream(ctx context.Context, filename, purpose string, r io.Reader) (*FileObject, error) {
	if r == nil {
		return nil, fmt.Errorf("file content reader is required")
	}
	fileName := strings.TrimSpace(filename)
	if fileName == "" {
		fileName = "upload.bin"
	}
	purpose = strings.TrimSpace(purpose)
	if purpose == "" {
		purpose = "assistants"
	}

	body, contentType := c.streamMultipart(ctx, [][2]string{{"purpose", purpose}}, []multipartFilePart{{field: "file", name: fileName, reader: r}})
	defer func() { _ = body.Close() }()

	raw, err := c.doRequest(ctx, http.MethodPost, "/v1/files", c.apiKey, contentType, body)
	if err != nil {
		return nil, err
	}
	var out FileObject
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode file response: %w", err)
	}
	return &out, nil
}

// ListFiles lists uploaded files for the caller's organization via `GET /v1/files`.
func (c *Client) ListFiles(ctx context.Context, purpose string) ([]FileObject, error) {
	path := "/v1/files"
	if strings.TrimSpace(purpose) != "" {
		path += "?purpose=" + url.QueryEscape(strings.TrimSpace(purpose))
	}
	res, err := doJSON[struct {
		Data []FileObject `json:"data"`
	}](c, ctx, http.MethodGet, path, c.apiKey, nil)
	if err != nil {
		return nil, err
	}
	return res.Data, nil
}

// GetFile retrieves metadata for a single file via `GET /v1/files/{fileID}`.
func (c *Client) GetFile(ctx context.Context, fileID string) (*FileObject, error) {
	return doJSON[FileObject](c, ctx, http.MethodGet, "/v1/files/"+url.PathEscape(fileID), c.apiKey, nil)
}

// GetFileContent downloads the raw bytes of an uploaded file via `GET /v1/files/{fileID}/content`.
// The response is bounded by the client's maximum response size; use
// DownloadFileToWriter or OpenFileContent for large files.
func (c *Client) GetFileContent(ctx context.Context, fileID string) ([]byte, error) {
	return c.doRequest(ctx, http.MethodGet, "/v1/files/"+url.PathEscape(fileID)+"/content", c.apiKey, "", nil)
}

// OpenFileContent opens a streaming reader for an uploaded file's raw content.
// The caller must close the returned reader.
func (c *Client) OpenFileContent(ctx context.Context, fileID string) (io.ReadCloser, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/files/"+url.PathEscape(fileID)+"/content", nil)
	if err != nil {
		return nil, err
	}
	if c.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body := readErrorBody(resp.Body)
		_ = resp.Body.Close()
		return nil, fmt.Errorf("gateway error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return resp.Body, nil
}

// DownloadFileToWriter streams an uploaded file directly to w without buffering
// it in memory and returns the number of bytes copied.
func (c *Client) DownloadFileToWriter(ctx context.Context, fileID string, w io.Writer) (int64, error) {
	if w == nil {
		return 0, fmt.Errorf("download destination writer is required")
	}
	rc, err := c.OpenFileContent(ctx, fileID)
	if err != nil {
		return 0, err
	}
	defer func() { _ = rc.Close() }()
	return io.Copy(w, rc)
}

// DeleteFile deletes an uploaded file via `DELETE /v1/files/{fileID}`.
func (c *Client) DeleteFile(ctx context.Context, fileID string) error {
	_, err := c.doRequest(ctx, http.MethodDelete, "/v1/files/"+url.PathEscape(fileID), c.apiKey, "", nil)
	return err
}

// CreateBatch submits an asynchronous batch job via `POST /v1/batches`.
func (c *Client) CreateBatch(ctx context.Context, req BatchCreateRequest) (*BatchObject, error) {
	return doJSON[BatchObject](c, ctx, http.MethodPost, "/v1/batches", c.apiKey, req)
}

// ListBatches lists batch jobs for the caller's organization via `GET /v1/batches`.
func (c *Client) ListBatches(ctx context.Context) ([]BatchObject, error) {
	res, err := doJSON[struct {
		Data []BatchObject `json:"data"`
	}](c, ctx, http.MethodGet, "/v1/batches", c.apiKey, nil)
	if err != nil {
		return nil, err
	}
	return res.Data, nil
}

// GetBatch retrieves a batch job by ID via `GET /v1/batches/{batchID}`.
func (c *Client) GetBatch(ctx context.Context, batchID string) (*BatchObject, error) {
	return doJSON[BatchObject](c, ctx, http.MethodGet, "/v1/batches/"+url.PathEscape(batchID), c.apiKey, nil)
}

// CancelBatch cancels an in-progress batch job via `POST /v1/batches/{batchID}/cancel`.
func (c *Client) CancelBatch(ctx context.Context, batchID string) (*BatchObject, error) {
	return doJSON[BatchObject](c, ctx, http.MethodPost, "/v1/batches/"+url.PathEscape(batchID)+"/cancel", c.apiKey, nil)
}

// Tokenize counts tokens for a prompt or message list via `POST /v1/tokenize`.
func (c *Client) Tokenize(ctx context.Context, req TokenizeRequest) (*TokenizeResponse, error) {
	return doJSON[TokenizeResponse](c, ctx, http.MethodPost, "/v1/tokenize", c.apiKey, req)
}

// CountTokens counts input tokens using the Anthropic-compatible `POST /v1/messages/count_tokens` endpoint.
func (c *Client) CountTokens(ctx context.Context, req CountTokensRequest) (*CountTokensResponse, error) {
	return doJSON[CountTokensResponse](c, ctx, http.MethodPost, "/v1/messages/count_tokens", c.apiKey, req)
}

// ImageEdit edits an image via multipart `POST /v1/images/edits`, streaming the
// image and optional mask from their readers.
func (c *Client) ImageEdit(ctx context.Context, req ImageEditRequest) (*ImageResponse, error) {
	if req.Image == nil {
		return nil, fmt.Errorf("image reader is required")
	}
	imageName := strings.TrimSpace(req.ImageName)
	if imageName == "" {
		imageName = "image.png"
	}

	files := []multipartFilePart{{field: "image", name: imageName, reader: req.Image}}
	if req.Mask != nil {
		maskName := strings.TrimSpace(req.MaskName)
		if maskName == "" {
			maskName = "mask.png"
		}
		files = append(files, multipartFilePart{field: "mask", name: maskName, reader: req.Mask})
	}
	fields := [][2]string{{"prompt", req.Prompt}}
	if strings.TrimSpace(req.Model) != "" {
		fields = append(fields, [2]string{"model", strings.TrimSpace(req.Model)})
	}
	if req.N > 0 {
		fields = append(fields, [2]string{"n", strconv.Itoa(req.N)})
	}
	if strings.TrimSpace(req.Size) != "" {
		fields = append(fields, [2]string{"size", strings.TrimSpace(req.Size)})
	}

	body, contentType := c.streamMultipart(ctx, fields, files)
	defer func() { _ = body.Close() }()

	raw, err := c.doRequest(ctx, http.MethodPost, "/v1/images/edits", c.apiKey, contentType, body)
	if err != nil {
		return nil, err
	}
	var out ImageResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode image edit response: %w", err)
	}
	return &out, nil
}

// ImageVariation creates variations of an image via multipart `POST /v1/images/variations`,
// streaming the image from its reader.
func (c *Client) ImageVariation(ctx context.Context, req ImageVariationRequest) (*ImageResponse, error) {
	if req.Image == nil {
		return nil, fmt.Errorf("image reader is required")
	}
	imageName := strings.TrimSpace(req.ImageName)
	if imageName == "" {
		imageName = "image.png"
	}

	fields := make([][2]string, 0, 3)
	if strings.TrimSpace(req.Model) != "" {
		fields = append(fields, [2]string{"model", strings.TrimSpace(req.Model)})
	}
	if req.N > 0 {
		fields = append(fields, [2]string{"n", strconv.Itoa(req.N)})
	}
	if strings.TrimSpace(req.Size) != "" {
		fields = append(fields, [2]string{"size", strings.TrimSpace(req.Size)})
	}

	body, contentType := c.streamMultipart(ctx, fields, []multipartFilePart{{field: "image", name: imageName, reader: req.Image}})
	defer func() { _ = body.Close() }()

	raw, err := c.doRequest(ctx, http.MethodPost, "/v1/images/variations", c.apiKey, contentType, body)
	if err != nil {
		return nil, err
	}
	var out ImageResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode image variation response: %w", err)
	}
	return &out, nil
}

// UpdateTeam updates a team's settings via `PUT /admin/v1/teams/{teamID}`.
func (c *Client) UpdateTeam(ctx context.Context, teamID string, req TeamUpdateRequest) (*TeamConfig, error) {
	return doJSON[TeamConfig](c, ctx, http.MethodPut, "/admin/v1/teams/"+url.PathEscape(teamID), c.adminKey(), req)
}

// DeleteTeam deletes a team via `DELETE /admin/v1/teams/{teamID}`.
func (c *Client) DeleteTeam(ctx context.Context, teamID string) error {
	_, err := c.doRequest(ctx, http.MethodDelete, "/admin/v1/teams/"+url.PathEscape(teamID), c.adminKey(), "", nil)
	return err
}

// UpdateUser updates a user's settings via `PUT /admin/v1/users/{userID}`.
func (c *Client) UpdateUser(ctx context.Context, userID string, req UserUpdateRequest) (*UserConfig, error) {
	return doJSON[UserConfig](c, ctx, http.MethodPut, "/admin/v1/users/"+url.PathEscape(userID), c.adminKey(), req)
}

// DeleteUser deletes a user via `DELETE /admin/v1/users/{userID}`.
func (c *Client) DeleteUser(ctx context.Context, userID string) error {
	_, err := c.doRequest(ctx, http.MethodDelete, "/admin/v1/users/"+url.PathEscape(userID), c.adminKey(), "", nil)
	return err
}

// UpdateVirtualKey updates a virtual API key's limits, scope, or status via `PUT /admin/v1/keys/{keyID}`.
func (c *Client) UpdateVirtualKey(ctx context.Context, keyID string, req VirtualKeyUpdateRequest) (*VirtualKeyConfig, error) {
	return doJSON[VirtualKeyConfig](c, ctx, http.MethodPut, "/admin/v1/keys/"+url.PathEscape(keyID), c.adminKey(), req)
}

// ListModelGroups retrieves configured model groups via `GET /admin/v1/model-groups`.
func (c *Client) ListModelGroups(ctx context.Context, orgID string) ([]ModelGroupConfig, error) {
	path := "/admin/v1/model-groups"
	if strings.TrimSpace(orgID) != "" {
		path += "?org_id=" + url.QueryEscape(strings.TrimSpace(orgID))
	}
	res, err := doJSON[struct {
		Data []ModelGroupConfig `json:"data"`
	}](c, ctx, http.MethodGet, path, c.adminKey(), nil)
	if err != nil {
		return nil, err
	}
	return res.Data, nil
}

// GetModelGroup retrieves a model group configuration via `GET /admin/v1/model-groups/{groupID}`.
func (c *Client) GetModelGroup(ctx context.Context, groupID string) (*ModelGroupConfig, error) {
	return doJSON[ModelGroupConfig](c, ctx, http.MethodGet, "/admin/v1/model-groups/"+url.PathEscape(groupID), c.adminKey(), nil)
}

// UpdateModelGroup updates a model group via `PUT /admin/v1/model-groups/{groupID}`.
func (c *Client) UpdateModelGroup(ctx context.Context, groupID string, req ModelGroupUpdateRequest) (*ModelGroupConfig, error) {
	return doJSON[ModelGroupConfig](c, ctx, http.MethodPut, "/admin/v1/model-groups/"+url.PathEscape(groupID), c.adminKey(), req)
}

// DeleteModelGroup deletes a model group via `DELETE /admin/v1/model-groups/{groupID}`.
func (c *Client) DeleteModelGroup(ctx context.Context, groupID string) error {
	_, err := c.doRequest(ctx, http.MethodDelete, "/admin/v1/model-groups/"+url.PathEscape(groupID), c.adminKey(), "", nil)
	return err
}

// ListDeployments retrieves deployments (optionally filtered by model_group_id) via `GET /admin/v1/deployments`.
func (c *Client) ListDeployments(ctx context.Context, modelGroupID string) ([]DeploymentConfig, error) {
	path := "/admin/v1/deployments"
	if strings.TrimSpace(modelGroupID) != "" {
		path += "?model_group_id=" + url.QueryEscape(strings.TrimSpace(modelGroupID))
	}
	res, err := doJSON[struct {
		Data []DeploymentConfig `json:"data"`
	}](c, ctx, http.MethodGet, path, c.adminKey(), nil)
	if err != nil {
		return nil, err
	}
	return res.Data, nil
}

// GetDeployment retrieves a deployment via `GET /admin/v1/deployments/{depID}`.
func (c *Client) GetDeployment(ctx context.Context, depID string) (*DeploymentConfig, error) {
	return doJSON[DeploymentConfig](c, ctx, http.MethodGet, "/admin/v1/deployments/"+url.PathEscape(depID), c.adminKey(), nil)
}

// PatchDeployment applies partial updates (such as draining status or capacities) via `PATCH /admin/v1/deployments/{depID}`.
func (c *Client) PatchDeployment(ctx context.Context, depID string, req DeploymentPatchRequest) (*DeploymentConfig, error) {
	return doJSON[DeploymentConfig](c, ctx, http.MethodPatch, "/admin/v1/deployments/"+url.PathEscape(depID), c.adminKey(), req)
}

// DeleteDeployment deletes a deployment via `DELETE /admin/v1/deployments/{depID}`.
func (c *Client) DeleteDeployment(ctx context.Context, depID string) error {
	_, err := c.doRequest(ctx, http.MethodDelete, "/admin/v1/deployments/"+url.PathEscape(depID), c.adminKey(), "", nil)
	return err
}

// RotateVirtualKey rotates a virtual API key via `POST /admin/v1/keys/{keyID}/rotate`, returning the one-time RawKey.
func (c *Client) RotateVirtualKey(ctx context.Context, keyID string) (*VirtualKeyRotateResponse, error) {
	return doJSON[VirtualKeyRotateResponse](c, ctx, http.MethodPost, "/admin/v1/keys/"+url.PathEscape(keyID)+"/rotate", c.adminKey(), nil)
}

// GetConfig retrieves the sanitized runtime gateway configuration via `GET /admin/v1/config`.
func (c *Client) GetConfig(ctx context.Context) (map[string]any, error) {
	res, err := doJSON[map[string]any](c, ctx, http.MethodGet, "/admin/v1/config", c.adminKey(), nil)
	if err != nil {
		return nil, err
	}
	return *res, nil
}

// RealtimeSession wraps a live `/v1/realtime` WebSocket connection.
type RealtimeSession struct {
	conn *websocket.Conn
}

// ConnectRealtime opens a bidirectional WebSocket session to `/v1/realtime`.
func (c *Client) ConnectRealtime(ctx context.Context, model string) (*RealtimeSession, error) {
	return c.ConnectRealtimeWithHints(ctx, model, nil)
}

// ConnectRealtimeWithHints opens a bidirectional WebSocket session to `/v1/realtime`
// with initial upgrade-time routing hints attached via `X-Gateway-*` headers.
func (c *Client) ConnectRealtimeWithHints(ctx context.Context, model string, hints *RoutingHints) (*RealtimeSession, error) {
	wsURL := c.baseURL
	switch {
	case strings.HasPrefix(wsURL, "https://"):
		wsURL = "wss://" + strings.TrimPrefix(wsURL, "https://")
	case strings.HasPrefix(wsURL, "http://"):
		wsURL = "ws://" + strings.TrimPrefix(wsURL, "http://")
	default:
		return nil, fmt.Errorf("invalid gateway base URL for websocket dial: %q", c.baseURL)
	}
	endpoint := wsURL + "/v1/realtime"
	if strings.TrimSpace(model) != "" {
		endpoint += "?model=" + url.QueryEscape(model)
	}

	headers := http.Header{}
	if c.apiKey != "" {
		headers.Set("Authorization", "Bearer "+c.apiKey)
	}
	applyRoutingHintsHeaders(headers, hints)

	conn, resp, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{
		HTTPClient:   c.httpClient,
		HTTPHeader:   headers,
		Subprotocols: []string{"realtime"},
	})
	if resp != nil && resp.Body != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if err != nil {
		return nil, fmt.Errorf("dial realtime websocket: %w", err)
	}
	return &RealtimeSession{conn: conn}, nil
}

func applyRoutingHintsHeaders(headers http.Header, hints *RoutingHints) {
	if headers == nil || hints == nil {
		return
	}
	if v := strings.TrimSpace(hints.AllowedRegion); v != "" {
		headers.Set("X-Gateway-Allowed-Region", v)
	}
	if len(hints.Tags) > 0 {
		headers.Set("X-Gateway-Tags", strings.Join(hints.Tags, ","))
	}
	if v := strings.TrimSpace(hints.SessionID); v != "" {
		headers.Set("X-Gateway-Session-Id", v)
	}
	if v := strings.TrimSpace(hints.PreferredDeploymentID); v != "" {
		headers.Set("X-Gateway-Preferred-Deployment-Id", v)
	}
	if hints.Priority != 0 {
		headers.Set("X-Gateway-Priority", strconv.Itoa(hints.Priority))
	}
	if hints.HedgeAfterMs > 0 {
		headers.Set("X-Gateway-Hedge-After-Ms", strconv.Itoa(hints.HedgeAfterMs))
	}
	if v := strings.TrimSpace(hints.RoutingStrategy); v != "" {
		headers.Set("X-Gateway-Routing-Strategy", v)
	}
	if hints.DropUnsupportedParams != nil {
		headers.Set("X-Gateway-Drop-Params", strconv.FormatBool(*hints.DropUnsupportedParams))
	}
}

// SendEvent sends a JSON RealtimeEvent over the open WebSocket session.
func (s *RealtimeSession) SendEvent(ctx context.Context, ev RealtimeEvent) error {
	if s == nil || s.conn == nil {
		return fmt.Errorf("realtime session is closed")
	}
	payload, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal realtime event: %w", err)
	}
	return s.conn.Write(ctx, websocket.MessageText, payload)
}

// ReadEvent reads the next JSON RealtimeEvent frame from the WebSocket session.
func (s *RealtimeSession) ReadEvent(ctx context.Context) (*RealtimeEvent, error) {
	if s == nil || s.conn == nil {
		return nil, fmt.Errorf("realtime session is closed")
	}
	for {
		msgType, data, err := s.conn.Read(ctx)
		if err != nil {
			return nil, err
		}
		if msgType != websocket.MessageText {
			continue
		}
		var ev RealtimeEvent
		if err := json.Unmarshal(data, &ev); err != nil {
			return nil, fmt.Errorf("decode realtime event: %w", err)
		}
		return &ev, nil
	}
}

// Close terminates the Realtime WebSocket session gracefully.
func (s *RealtimeSession) Close() error {
	if s == nil || s.conn == nil {
		return nil
	}
	return s.conn.Close(websocket.StatusNormalClosure, "client closed")
}

// CreateEmbedding generates vector embeddings via `POST /v1/embeddings` using pure SDK types.
func (c *Client) CreateEmbedding(ctx context.Context, req EmbeddingRequest) (*EmbeddingResponse, error) {
	return doJSON[EmbeddingResponse](c, ctx, http.MethodPost, "/v1/embeddings", c.apiKey, req)
}

// CreateModeration classifies content safety via `POST /v1/moderations` using pure SDK types.
func (c *Client) CreateModeration(ctx context.Context, req ModerationRequest) (*ModerationResponse, error) {
	return doJSON[ModerationResponse](c, ctx, http.MethodPost, "/v1/moderations", c.apiKey, req)
}

// CreateResponse executes a non-streaming OpenAI Responses API call via `POST /v1/responses` using pure SDK types.
func (c *Client) CreateResponse(ctx context.Context, req ResponseRequest) (*ResponseOutput, error) {
	req.Stream = false
	return doJSON[ResponseOutput](c, ctx, http.MethodPost, "/v1/responses", c.apiKey, req)
}

// StreamResponse executes a streaming OpenAI Responses API call via `POST /v1/responses` (`stream: true`) using pure SDK types.
func (c *Client) StreamResponse(ctx context.Context, req ResponseRequest, onDelta func(delta string) error) (*ResponseOutput, error) {
	req.Stream = true
	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal response stream request: %w", err)
	}
	rawFinal, fullText, err := c.streamResponsesSSE(ctx, bodyBytes, onDelta)
	if err != nil {
		return nil, err
	}
	finalResp := &ResponseOutput{
		Object: "response",
		Status: "completed",
		Model:  req.Model,
	}
	if len(rawFinal) > 0 {
		if err := json.Unmarshal(rawFinal, finalResp); err != nil {
			return nil, fmt.Errorf("decode final response payload: %w", err)
		}
	}
	if len(finalResp.Output) == 0 && fullText != "" {
		finalResp.Output = []ResponseOutputItem{
			{
				Type:   "message",
				Status: "completed",
				Role:   "assistant",
				Content: []ResponseContentPart{
					{Type: "output_text", Text: fullText},
				},
			},
		}
	}
	return finalResp, nil
}

// CreateImage generates images via `POST /v1/images/generations` using pure SDK types.
func (c *Client) CreateImage(ctx context.Context, req ImageGenerationRequest) (*ImageResponse, error) {
	return doJSON[ImageResponse](c, ctx, http.MethodPost, "/v1/images/generations", c.apiKey, req)
}

// CreateSpeech synthesizes spoken audio bytes via `POST /v1/audio/speech` using pure SDK types.
func (c *Client) CreateSpeech(ctx context.Context, req SpeechRequest) ([]byte, error) {
	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal speech request: %w", err)
	}
	return c.doRawPost(ctx, "/v1/audio/speech", "application/json", bytes.NewReader(bodyBytes))
}

// TranscribeAudio transcribes (or translates) audio via `POST /v1/audio/transcriptions` or `/v1/audio/translations` using pure SDK types.
func (c *Client) TranscribeAudio(ctx context.Context, req AudioTranscriptionRequest) (*AudioTranscriptionResult, error) {
	raw, path, err := c.postAudioTranscription(ctx, req)
	if err != nil {
		return nil, err
	}
	var out AudioTranscriptionResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode audio response from %s: %w", path, err)
	}
	return &out, nil
}

// GetSpendSummary retrieves the FinOps ledger summary via `GET /admin/v1/spend/summary` using pure SDK types.
func (c *Client) GetSpendSummary(ctx context.Context) (*SpendSummaryResponse, error) {
	return doJSON[SpendSummaryResponse](c, ctx, http.MethodGet, "/admin/v1/spend/summary", c.adminKey(), nil)
}
