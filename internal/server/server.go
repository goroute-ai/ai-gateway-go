package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/a2a"
	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/adapter/anthropic"
	"github.com/goroute-ai/ai-gateway-go/internal/adapter/gemini"
	"github.com/goroute-ai/ai-gateway-go/internal/adapter/groq"
	"github.com/goroute-ai/ai-gateway-go/internal/adapter/ollama"
	"github.com/goroute-ai/ai-gateway-go/internal/adapter/openai"
	"github.com/goroute-ai/ai-gateway-go/internal/adapter/openrouter"
	"github.com/goroute-ai/ai-gateway-go/internal/admission"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/auth/rotation"
	"github.com/goroute-ai/ai-gateway-go/internal/auth/session"
	"github.com/goroute-ai/ai-gateway-go/internal/auth/upstream"
	"github.com/goroute-ai/ai-gateway-go/internal/auth/vault"
	"github.com/goroute-ai/ai-gateway-go/internal/batches"
	"github.com/goroute-ai/ai-gateway-go/internal/bootstrap"
	"github.com/goroute-ai/ai-gateway-go/internal/cache"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/files"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/health"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/mcp"
	"github.com/goroute-ai/ai-gateway-go/internal/mcp/spec"
	"github.com/goroute-ai/ai-gateway-go/internal/modelmgmt"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
	"github.com/goroute-ai/ai-gateway-go/internal/orchestrator"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
	"github.com/goroute-ai/ai-gateway-go/internal/redaction"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
	"github.com/goroute-ai/ai-gateway-go/internal/scim"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/goroute-ai/ai-gateway-go/internal/ui"
	"github.com/goroute-ai/ai-gateway-go/internal/validation"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

type serverInfra struct {
	netPolicy       *network.Policy
	repo            storage.Repository
	caps            storage.Capabilities
	capsOnce        sync.Once
	redisFabric     *storage.RedisFabric
	ownedCacheRedis *storage.RedisFabric
	reg             *adapter.Registry
	router          chi.Router
	uploadSem       chan struct{}
}

type serverAuthRuntime struct {
	vault                 *vault.Vault
	authSvc               *auth.Service
	sessionMgr            *session.Manager
	ssoMgr                *auth.SSOProviderManager
	ssoStateStore         *auth.SSOStateStore
	cliLoginStore         *auth.CLILoginStore
	authStartLimiter      *authStartRateLimiter
	preAuthInvalidLimiter *preAuthInvalidRateLimiter
	authResolver          *auth.Resolver
	keyRotation           *rotation.KeyRotationManager
	keyExpiryAlerts       *rotation.KeyExpiryAlertManager
	kekCoordinator        *vault.KEKCoordinator
	rbac                  *auth.RBACEngine
	externalAuthorizer    auth.Authorizer
	customAuthorizer      auth.Authorizer
}

type serverRoutingRuntime struct {
	limiter           *ratelimit.Limiter
	respCache         *cache.ResponseCache
	modelMgmt         *modelmgmt.Service
	discovery         *modelmgmt.DiscoveryWorker
	intelligentRouter *router.IntelligentRouter
	reliability       *router.ReliabilityManager
	affinityStore     *router.AffinityStore
	depBudgets        *router.DeploymentBudgetTracker
	priorityLimiter   *router.DynamicPriorityLimiter
	semanticPreRouter *router.SemanticPreRouter
	semanticWarmed    sync.Map
}

type serverFinOpsObs struct {
	spendWorker           *finops.SpendWorker
	detachedSpendTimeout  time.Duration
	softBudgetNotifier    *finops.SoftBudgetNotifier
	collector             *observability.Collector
	telemetry             *observability.TelemetryRuntime
	outboundMetrics       *network.HTTPClientMetrics
	budgetStats           *budgetLookupStats
	admissionOnce         sync.Once
	admissionSvc          *admission.Service
	tracer                trace.Tracer
	healthMon             *health.Monitor
	validator             *validation.Validator
	guardrails            *guardrails.Engine
	guardrailPipelineOnce sync.Once
	guardrailPipeline     *guardrails.Pipeline
	auditSIEMSink         *AuditSIEMSink
}

type serverProtocolRuntime struct {
	mcpHub          *mcp.Hub
	a2aRouter       *a2a.RouterService
	a2aSigner       *a2a.GatewayCardSigner
	a2aStreamSub    *a2a.StreamSubscriber
	a2aPublisher    *a2a.StreamPublisher
	a2aOutboxWorker *a2a.OutboxWorker
	a2aBridge       *a2a.OpenAIBridge
	orchestrator    *orchestrator.ToolLoopOrchestrator
}

type serverControlPlane struct {
	filesSvc          *files.Service
	batchesSvc        *batches.Service
	scimSvc           *scim.Service
	cpMu              sync.Mutex
	orgSvc            *controlplane.OrgService
	teamSvc           *controlplane.TeamService
	keySvc            *controlplane.KeyService
	credSvc           *controlplane.CredentialService
	routingAdminSvc   *controlplane.RoutingAdminService
	catalogueSvc      *controlplane.CatalogueService
	analyticsSvc      *controlplane.AnalyticsService
	accessRuleSvc     *controlplane.AccessRuleService
	jwtMappingSvc     *controlplane.JWTMappingService
	ptuSvc            *controlplane.PTUService
	quotaAdminSvc     *controlplane.QuotaAdminService
	projectSvc        *controlplane.ProjectService
	lifecycleSvc      *controlplane.LifecycleService
	governanceSvc     *controlplane.GovernanceService
	a2aAdminSvc       *a2a.AdminService
	mcpAdminSvc       *mcp.AdminService
	guardrailAdminSvc *guardrails.AdminService
}

type serverLifecycle struct {
	draining        atomic.Bool
	nowMu           sync.RWMutex
	nowFunc         domain.Clock
	shutdownMu      sync.Mutex
	shutdownDone    bool
	workersMu       sync.Mutex
	workersCtx      context.Context
	workersCancel   context.CancelFunc
	workersWG       sync.WaitGroup
	workersStarted  bool
	workersClosed   bool
	lifecycleCtx    context.Context
	lifecycleCancel context.CancelFunc
}

// GatewayServer wires together all Data Plane, Control Plane, and Cross-Cutting Platform modules on a `go-chi/chi/v5` router.
type GatewayServer struct {
	cfg *config.Config
	serverInfra
	serverAuthRuntime
	serverRoutingRuntime
	serverFinOpsObs
	serverProtocolRuntime
	serverControlPlane
	serverLifecycle
}

// SetDraining toggles the server's graceful drain state. When true, GET /readyz
// immediately returns 503 Service Unavailable so upstream load balancers stop
// routing new traffic before the HTTP listener closes.
func (s *GatewayServer) SetDraining(draining bool) {
	if s == nil {
		return
	}
	s.draining.Store(draining)
}

// IsDraining reports whether the server is currently draining traffic prior to shutdown.
func (s *GatewayServer) IsDraining() bool {
	return s != nil && s.draining.Load()
}

func (s *GatewayServer) nowUTC() time.Time {
	if s == nil {
		return time.Now().UTC()
	}
	s.nowMu.RLock()
	fn := s.nowFunc
	s.nowMu.RUnlock()
	return fn.NowUTC()
}

func (s *GatewayServer) evictDeletedDeployment(depID string) {
	if s == nil || depID == "" {
		return
	}
	if s.healthMon != nil {
		s.healthMon.EvictDeployment(depID)
	}
	if s.reliability != nil {
		s.reliability.EvictDeployment(depID)
	}
}

func (s *GatewayServer) evictDeletedGroup(groupID string) {
	if s == nil || groupID == "" {
		return
	}
	if s.reliability != nil {
		s.reliability.EvictGroup(groupID)
	}
}

func (s *GatewayServer) invalidateLocalRoutingCaches(ev storage.InvalidationEvent) {
	if s == nil {
		return
	}
	s.clearAliasBudgetCache()
	if s.intelligentRouter != nil {
		s.intelligentRouter.InvalidateCache(ev)
	}
	if s.priorityLimiter != nil {
		s.priorityLimiter.InvalidateCache(ev)
	}
	if ev.EntityType == "response_cache" && s.respCache != nil && s.respCache.Type() == config.CacheTypeLocal {
		_, _, _ = s.respCache.Invalidate(context.Background(), ev.OrgID, ev.EntityID)
	}
	if ev.Type == "vault_kek_rotated" && s.kekCoordinator != nil && strings.TrimSpace(ev.EntityID) != "" {
		s.kekCoordinator.HandleRotationEvent(context.Background(), ev.EntityID)
	}
	if ev.EntityType == "mcp_spec" && s.mcpHub != nil {
		if settingsRepo := s.capabilities().MCPRuntimeSettings; settingsRepo != nil {
			if stored, err := settingsRepo.GetMCPRuntimeSettings(context.Background()); err == nil && stored != nil && stored.ActiveProtocolVersion != "" {
				s.mcpHub.SetRuntimeSettings(*stored)
				return
			}
		}
		if spec.IsSupported(ev.EntityID) {
			cur := s.mcpHub.RuntimeSettings()
			cur.ActiveProtocolVersion = ev.EntityID
			s.mcpHub.SetRuntimeSettings(cur)
		}
	}
}

func (s *GatewayServer) invalidateRoutingCaches(ctx context.Context, ev storage.InvalidationEvent) {
	s.invalidateLocalRoutingCaches(ev)
	if s != nil && s.redisFabric != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		s.redisFabric.PublishInvalidation(ctx, ev)
	}
}

// SetNowFunc overrides the wall-clock source across the server and all clock-aware
// runtime components (rate limiter, auth service, session manager, JWT/OIDC verifiers,
// SSO provider manager, SSO state store, CLI login store, dynamic priority limiter,
// and active tenant registry). Passing nil resets all clocks to time.Now.
func (s *GatewayServer) SetNowFunc(fn func() time.Time) {
	if s == nil {
		return
	}
	effectiveFn := fn
	if effectiveFn == nil {
		effectiveFn = time.Now
	}
	s.nowMu.Lock()
	s.nowFunc = domain.Clock(fn)
	s.nowMu.Unlock()
	if s.limiter != nil {
		s.limiter.SetNowFunc(fn)
	}
	if s.authSvc != nil {
		s.authSvc.SetNowFunc(fn)
		if jv := s.authSvc.JWTVerifier(); jv != nil {
			jv.SetNowFunc(effectiveFn)
		}
	}
	if s.authResolver != nil {
		if jv := s.authResolver.JWTVerifier(); jv != nil {
			jv.SetNowFunc(effectiveFn)
		}
	}
	if s.sessionMgr != nil {
		s.sessionMgr.SetNowFunc(effectiveFn)
	}
	if s.ssoMgr != nil {
		s.ssoMgr.SetNowFunc(effectiveFn)
	}
	if s.ssoStateStore != nil {
		s.ssoStateStore.SetNowFunc(effectiveFn)
	}
	if s.cliLoginStore != nil {
		s.cliLoginStore.SetNowFunc(effectiveFn)
	}
	if s.priorityLimiter != nil {
		s.priorityLimiter.SetNowFunc(effectiveFn)
	}
}

// capabilities returns the startup-resolved optional storage capabilities for s.
// For test servers constructed via struct literals without New, capabilities are resolved once lazily.
func (s *GatewayServer) capabilities() storage.Capabilities {
	if s == nil {
		return storage.Capabilities{}
	}
	s.capsOnce.Do(func() {
		s.caps = storage.ResolveCapabilities(s.repo)
	})
	return s.caps
}

// validateRepositoryCapabilities fails startup when an explicitly enabled
// feature requires an optional repository interface that the supplied store
// does not implement. Core protocol persistence is part of storage.Repository
// after the domain composition refactor, so only opt-in extensions need checks.
func validateRepositoryCapabilities(cfg *config.Config, caps storage.Capabilities) error {
	if cfg == nil {
		return nil
	}
	if cfg.RateLimit.Enabled {
		mode := strings.ToLower(strings.TrimSpace(cfg.RateLimit.QuotaRecoveryMode))
		if mode == "all" {
			if caps.QuotaRecovery == nil {
				return errors.New("rate_limit.quota_recovery_mode=all requires a repository implementing storage.QuotaRecoveryRepository")
			}
			if caps.BudgetSpendEpoch == nil {
				return errors.New("rate_limit.quota_recovery_mode=all requires a repository implementing storage.BudgetSpendEpochRepository")
			}
		}
	}
	if cfg.Audit.SIEMWebhook.Enabled && strings.TrimSpace(cfg.Audit.SIEMWebhook.URL) != "" {
		if caps.AuditSIEMOutboxConfigurer == nil {
			return errors.New("audit.siem_webhook requires a repository implementing storage.AuditSIEMOutboxConfigurer for bounded durable delivery")
		}
	}
	return nil
}

// modelMgmtService returns the initialized model management service, lazily constructing
// one backed by s.repo for lightweight struct-literal test servers.
func (s *GatewayServer) modelMgmtService() *modelmgmt.Service {
	if s == nil {
		return nil
	}
	if s.modelMgmt != nil {
		return s.modelMgmt
	}
	if s.repo == nil {
		return nil
	}
	return modelmgmt.NewServiceWithRBAC(s.repo, s.rbac)
}

// New constructs and initializes a GatewayServer with all storage, security, routing, auth,
// observability, MCP, and A2A subsystems wired according to cfg.
func New(cfg *config.Config, repo storage.Repository, redisFabric *storage.RedisFabric, httpClient *http.Client) (*GatewayServer, error) {
	caps, err := validateNewServerInputs(cfg, repo)
	if err != nil {
		return nil, err
	}

	var cleanups []func()
	defer func() {
		for _, fn := range slices.Backward(cleanups) {
			fn()
		}
	}()

	netPolicy, err := network.NewPolicy(cfg.Security.Network.OutboundSSRF)
	if err != nil {
		return nil, fmt.Errorf("invalid outbound ssrf security policy: %w", err)
	}
	telemetryRuntime, telemetryCleanup, err := initTelemetryRuntime(cfg, netPolicy)
	if err != nil {
		return nil, err
	}
	cleanups = append(cleanups, telemetryCleanup)

	adapterClient, mediaClient, mediaPolicy, outboundMetrics, err := buildOutboundClients(cfg, netPolicy, httpClient)
	if err != nil {
		return nil, err
	}
	reg := buildAdapterRegistry(netPolicy, adapterClient, mediaClient, mediaPolicy)
	authDeps, err := buildAuthSubsystem(cfg, repo, caps, redisFabric, netPolicy)
	if err != nil {
		return nil, err
	}

	limiter := buildRateLimiter(cfg, caps, redisFabric, telemetryRuntime.Instruments())
	collector := buildObservabilityCollector(telemetryRuntime, authDeps.vault, redisFabric)
	healthMon, validator, guardrailsEng := buildHealthAndValidation(cfg, repo, reg, authDeps.vault)
	routingDeps := buildRoutingSubsystem(
		cfg, repo, caps, redisFabric, reg, authDeps.vault, authDeps.rbac,
		limiter, collector, healthMon, telemetryRuntime.Tracer(), telemetryRuntime.CaptureContent(),
	)

	finopsDeps, cacheCleanup, err := buildFinOpsAndCache(cfg, repo, redisFabric, netPolicy, limiter, collector, routingDeps)
	if err != nil {
		return nil, err
	}
	if cacheCleanup != nil {
		cleanups = append(cleanups, cacheCleanup)
	}

	protoDeps, err := buildMCPAndA2ASubsystem(
		cfg, repo, caps, redisFabric, netPolicy, authDeps.vault, authDeps.rbac,
		limiter, guardrailsEng, finopsDeps.spendWorker, routingDeps.relMgr, telemetryRuntime.Instruments(),
	)
	if err != nil {
		return nil, err
	}

	s, lifecycleCancel := assembleGatewayServer(
		cfg, repo, caps, redisFabric, netPolicy, reg, outboundMetrics,
		telemetryRuntime, collector, healthMon, validator, guardrailsEng,
		limiter, authDeps, routingDeps, finopsDeps, protoDeps,
	)
	cleanups = append(cleanups, lifecycleCancel)

	siemCleanup, err := s.wirePostConstructRuntime(cfg, repo, caps, redisFabric, netPolicy, authDeps, routingDeps, protoDeps, collector)
	if err != nil {
		return nil, err
	}
	if siemCleanup != nil {
		cleanups = append(cleanups, siemCleanup)
	}

	if err := registerObservabilityProviders(
		collector,
		telemetryRuntime.Instruments(),
		caps,
		redisFabric,
		finopsDeps.respCache,
		finopsDeps.cacheRedis,
		finopsDeps.spendWorker,
		s.auditSIEMSink,
		healthMon,
		outboundMetrics,
		s.budgetStats,
		authDeps.keyRotation,
	); err != nil {
		return nil, fmt.Errorf("register observability metric providers: %w", err)
	}
	if logHandler := telemetryRuntime.LogHandler(); logHandler != nil {
		logger.SetOTLPHandler(logHandler)
	}
	cleanups = nil
	return s, nil
}

type serverFinOpsCacheDeps struct {
	spendWorker        *finops.SpendWorker
	softBudgetNotifier *finops.SoftBudgetNotifier
	cacheRedis         *storage.RedisFabric
	ownedCacheRedis    *storage.RedisFabric
	respCache          *cache.ResponseCache
}

func validateNewServerInputs(cfg *config.Config, repo storage.Repository) (storage.Capabilities, error) {
	if cfg == nil {
		return storage.Capabilities{}, errors.New("server: config is required")
	}
	if repo == nil {
		return storage.Capabilities{}, errors.New("server: repository is required")
	}
	caps := storage.ResolveCapabilities(repo)
	if err := validateRepositoryCapabilities(cfg, caps); err != nil {
		return storage.Capabilities{}, err
	}
	return caps, nil
}

func initTelemetryRuntime(cfg *config.Config, netPolicy *network.Policy) (*observability.TelemetryRuntime, func(), error) {
	otelCfg := cfg.EffectiveOTelConfig()
	runtime, err := observability.NewTelemetryRuntime(context.Background(), otelCfg, netPolicy, observability.RuntimeOptions{
		ServiceVersion: otelCfg.ServiceVersion,
	})
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = runtime.Shutdown(shutdownCtx)
	}
	return runtime, cleanup, nil
}

func buildObservabilityCollector(
	telemetryRuntime *observability.TelemetryRuntime,
	vault *auth.Vault,
	redisFabric *storage.RedisFabric,
) *observability.Collector {
	collector := observability.NewCollector()
	collector.SetInstruments(telemetryRuntime.Instruments())
	collector.SetOTelStatusProvider(telemetryRuntime.Status)
	collector.SetOTelExportHealthProvider(telemetryRuntime.ExportHealth)
	if vault != nil {
		inst := telemetryRuntime.Instruments()
		vault.SetDecryptFailureHook(func() {
			inst.RecordVaultDecryptFailure(context.Background())
		})
		vault.SetLegacyAADFallbackHook(func() {
			inst.RecordVaultLegacyAADFallback(context.Background())
		})
	}
	if redisFabric != nil {
		collector.SetRedisCBStateProvider(redisFabric.CBStateCode)
	}
	return collector
}

func buildHealthAndValidation(
	cfg *config.Config,
	repo storage.Repository,
	reg *adapter.Registry,
	vault *auth.Vault,
) (*health.Monitor, *validation.Validator, *guardrails.Engine) {
	probeInterval := cfg.Health.ProbeInterval
	if probeInterval <= 0 {
		probeInterval = 60 * time.Second
	}
	probeTimeout := cfg.Health.ProbeTimeout
	if probeTimeout <= 0 {
		probeTimeout = 5 * time.Second
	}
	healthMon := health.NewMonitor(repo, reg, vault, probeInterval, probeTimeout)
	validator := validation.NewValidator(repo)
	validator.SetAllowDefaultFallbacks(len(cfg.Router.DefaultFallbacks) > 0)
	validator.SetDropUnsupportedParams(cfg.Router.DropUnsupportedParams)
	validator.SetFallbackOnUnsupportedParams(cfg.Router.FallbackOnUnsupportedParams)
	return healthMon, validator, guardrails.NewEngine(repo)
}

func buildFinOpsAndCache(
	cfg *config.Config,
	repo storage.Repository,
	redisFabric *storage.RedisFabric,
	netPolicy *network.Policy,
	limiter *ratelimit.Limiter,
	collector *observability.Collector,
	routingDeps *serverRoutingDeps,
) (*serverFinOpsCacheDeps, func(), error) {
	spendWorker := finops.NewSpendWorker(repo, limiter, cfg.FinOps)
	spendWorker.SetCollector(collector)
	collector.SetFinOpsOutboxProvider(spendWorker.OutboxMetrics)
	spendWorker.SetDeploymentSpendRecorder(routingDeps.depBudgets)
	softBudgetNotifier := finops.NewSoftBudgetNotifier(repo, redisFabric, netPolicy, cfg.FinOps.SoftBudgetWebhookURL, cfg.FinOps.SoftBudgetCooldownSec)
	spendWorker.SetSoftBudgetNotifier(softBudgetNotifier)

	cacheRedis, ownedCacheRedis, err := buildCacheRedisFabric(cfg.Cache, redisFabric)
	if err != nil {
		return nil, nil, err
	}
	var cleanup func()
	if ownedCacheRedis != nil {
		cleanup = func() {
			_ = ownedCacheRedis.Close()
		}
	}
	var semanticEmbedFn cache.EmbedFunc
	if cfg.Cache.Type == config.CacheTypeRedisSemantic {
		semanticEmbedFn = buildSemanticCacheEmbedFunc(routingDeps.relMgr, spendWorker)
	}
	respCache := cache.NewResponseCacheFromConfig(cfg.Cache, cacheRedis, semanticEmbedFn)
	return &serverFinOpsCacheDeps{
		spendWorker:        spendWorker,
		softBudgetNotifier: softBudgetNotifier,
		cacheRedis:         cacheRedis,
		ownedCacheRedis:    ownedCacheRedis,
		respCache:          respCache,
	}, cleanup, nil
}

func assembleGatewayServer(
	cfg *config.Config,
	repo storage.Repository,
	caps storage.Capabilities,
	redisFabric *storage.RedisFabric,
	netPolicy *network.Policy,
	reg *adapter.Registry,
	outboundMetrics *network.HTTPClientMetrics,
	telemetryRuntime *observability.TelemetryRuntime,
	collector *observability.Collector,
	healthMon *health.Monitor,
	validator *validation.Validator,
	guardrailsEng *guardrails.Engine,
	limiter *ratelimit.Limiter,
	authDeps *serverAuthDeps,
	routingDeps *serverRoutingDeps,
	finopsDeps *serverFinOpsCacheDeps,
	protoDeps *serverProtocolDeps,
) (*GatewayServer, context.CancelFunc) {
	var uploadSem chan struct{}
	if cfg.Server.MaxConcurrentFileUploads > 0 {
		uploadSem = make(chan struct{}, cfg.Server.MaxConcurrentFileUploads)
	}
	lifecycleCtx, lifecycleCancel := context.WithCancel(context.Background())
	modelMgmtSvc := modelmgmt.NewServiceWithRBAC(repo, authDeps.rbac)
	discWorker := modelmgmt.NewDiscoveryWorker(repo, reg, authDeps.vault, redisFabric, cfg.Discovery.SyncInterval, cfg.Discovery.AutoApprove)

	s := &GatewayServer{
		cfg: cfg,
		serverInfra: serverInfra{
			netPolicy:       netPolicy,
			repo:            repo,
			caps:            caps,
			redisFabric:     redisFabric,
			ownedCacheRedis: finopsDeps.ownedCacheRedis,
			reg:             reg,
			uploadSem:       uploadSem,
		},
		serverAuthRuntime: serverAuthRuntime{
			vault:         authDeps.vault,
			authSvc:       authDeps.authSvc,
			sessionMgr:    authDeps.sessionMgr,
			ssoMgr:        authDeps.ssoMgr,
			ssoStateStore: authDeps.ssoStateStore,
			cliLoginStore: authDeps.cliLoginStore,
			authStartLimiter: newAuthStartRateLimiterWithOptions(
				redisFabric,
				cfg.Auth.AuthStartRateLimitPerMin,
				cfg.Auth.AuthStartDegradedLimitPerMin,
				cfg.Auth.AuthStartFailClosedOnRedisError,
				maxLocalRateLimitBucket,
			),
			preAuthInvalidLimiter: newPreAuthInvalidRateLimiter(redisFabric, cfg.Auth.PreAuthInvalidLimitPerMin),
			authResolver:          authDeps.authResolver,
			keyRotation:           authDeps.keyRotation,
			keyExpiryAlerts:       authDeps.keyExpiryAlerts,
			rbac:                  authDeps.rbac,
		},
		serverRoutingRuntime: serverRoutingRuntime{
			limiter:           limiter,
			respCache:         finopsDeps.respCache,
			modelMgmt:         modelMgmtSvc,
			discovery:         discWorker,
			intelligentRouter: routingDeps.ir,
			reliability:       routingDeps.relMgr,
			affinityStore:     routingDeps.affinityStore,
			depBudgets:        routingDeps.depBudgets,
			priorityLimiter:   routingDeps.priorityLimiter,
			semanticPreRouter: routingDeps.semanticPreRouter,
		},
		serverFinOpsObs: serverFinOpsObs{
			spendWorker:        finopsDeps.spendWorker,
			softBudgetNotifier: finopsDeps.softBudgetNotifier,
			collector:          collector,
			telemetry:          telemetryRuntime,
			outboundMetrics:    outboundMetrics,
			budgetStats:        &budgetLookupStats{},
			tracer:             telemetryRuntime.Tracer(),
			healthMon:          healthMon,
			validator:          validator,
			guardrails:         guardrailsEng,
		},
		serverProtocolRuntime: serverProtocolRuntime{
			mcpHub:          protoDeps.mcpHub,
			a2aRouter:       protoDeps.a2aRouter,
			a2aSigner:       protoDeps.a2aSigner,
			a2aStreamSub:    protoDeps.a2aStreamSub,
			a2aPublisher:    protoDeps.a2aPublisher,
			a2aOutboxWorker: protoDeps.a2aOutboxWorker,
			a2aBridge:       protoDeps.a2aBridge,
			orchestrator:    protoDeps.toolOrchestrator,
		},
		serverLifecycle: serverLifecycle{
			lifecycleCtx:    lifecycleCtx,
			lifecycleCancel: lifecycleCancel,
		},
	}
	s.capsOnce.Do(func() {})
	return s, lifecycleCancel
}

func (s *GatewayServer) wirePostConstructRuntime(
	cfg *config.Config,
	repo storage.Repository,
	caps storage.Capabilities,
	redisFabric *storage.RedisFabric,
	netPolicy *network.Policy,
	authDeps *serverAuthDeps,
	routingDeps *serverRoutingDeps,
	protoDeps *serverProtocolDeps,
	collector *observability.Collector,
) (func(), error) {
	podID := ""
	if authDeps.keyRotation != nil {
		podID = authDeps.keyRotation.PodID()
	}
	if podID != "" {
		authDeps.authSvc.SetReplicaID(podID)
	}
	s.kekCoordinator = auth.NewKEKCoordinator(podID, authDeps.vault, caps.KEKState, redisFabric)
	s.filesSvc = s.newFilesService()
	s.batchesSvc = s.newBatchesService()
	s.scimSvc = s.newSCIMService()
	s.admissionSvc = s.newAdmissionService()
	s.admissionOnce.Do(func() {})
	routingDeps.relMgr.SetFallbackQuotaChecker(s.checkFallbackModelQuota)
	routingDeps.relMgr.SetLateHedgeUsageRecorder(s.recordLateHedgeUsage)
	authDeps.authSvc.AddInvalidationHandler(func(ev storage.InvalidationEvent) {
		s.invalidateLocalRoutingCaches(ev)
	})
	s.setupRoutes()
	pipeline := s.GuardrailPipeline()
	protoDeps.a2aRouter.SetGuardrailPipeline(pipeline)
	protoDeps.mcpHub.SetGuardrailPipeline(pipeline)
	protoDeps.toolOrchestrator.SetTurnInputGuardrail(s.evaluateOrchestratorToolTurnGuardrails)
	protoDeps.toolOrchestrator.SetBudgetExceededObserver(s.collector.RecordOrchestratorBudgetExceeded)
	if err := s.initExternalAuthorizer(cfg, netPolicy); err != nil {
		return nil, err
	}
	return s.initAuditSIEMSink(cfg, repo, caps, netPolicy, collector)
}

func (s *GatewayServer) initExternalAuthorizer(cfg *config.Config, netPolicy *network.Policy) error {
	if !cfg.Auth.ExternalAuthorizer.Enabled {
		return nil
	}
	extAuthz, extErr := auth.NewExternalAuthorizer(auth.ExternalAuthorizerConfig{
		Mode:       cfg.Auth.ExternalAuthorizer.Mode,
		URL:        cfg.Auth.ExternalAuthorizer.URL,
		Timeout:    cfg.Auth.ExternalAuthorizer.Timeout,
		FailMode:   cfg.Auth.ExternalAuthorizer.FailMode,
		CacheTTL:   cfg.Auth.ExternalAuthorizer.CacheTTL,
		AuthHeader: config.ResolveEnvValue(cfg.Auth.ExternalAuthorizer.AuthHeader),
		HMACSecret: config.ResolveEnvValue(cfg.Auth.ExternalAuthorizer.HMACSecret),
	}, netPolicy)
	if extErr != nil {
		return fmt.Errorf("initialize external authorizer: %w", extErr)
	}
	s.externalAuthorizer = extAuthz
	s.SetCustomAuthorizer(nil)
	return nil
}

func (s *GatewayServer) initAuditSIEMSink(
	cfg *config.Config,
	repo storage.Repository,
	caps storage.Capabilities,
	netPolicy *network.Policy,
	collector *observability.Collector,
) (func(), error) {
	if !cfg.Audit.SIEMWebhook.Enabled || strings.TrimSpace(cfg.Audit.SIEMWebhook.URL) == "" {
		return nil, nil
	}
	s.auditSIEMSink = NewAuditSIEMSink(AuditSIEMSinkConfig{
		URL:           cfg.Audit.SIEMWebhook.URL,
		Secret:        config.ResolveEnvValue(cfg.Audit.SIEMWebhook.Secret),
		AuthHeader:    config.ResolveEnvValue(cfg.Audit.SIEMWebhook.AuthHeader),
		BatchSize:     cfg.Audit.SIEMWebhook.BatchSize,
		FlushInterval: cfg.Audit.SIEMWebhook.FlushInterval,
		Timeout:       cfg.Audit.SIEMWebhook.Timeout,
		MaxQueueSize:  cfg.Audit.SIEMWebhook.MaxQueueSize,
	}, netPolicy, repo)
	if s.auditSIEMSink == nil {
		return nil, errors.New("initialize durable audit SIEM sink: repository is required")
	}
	cleanup := func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.auditSIEMSink.Close(closeCtx)
	}
	if caps.AuditSIEMOutboxConfigurer != nil {
		caps.AuditSIEMOutboxConfigurer.ConfigureAuditSIEMOutbox(cfg.Audit.SIEMWebhook.MaxQueueSize)
	}
	collector.SetAuditSIEMProvider(s.auditSIEMSink.Stats)
	collector.SetAuditSIEMWriteErrorsProvider(s.auditSIEMSink.WriteErrors)
	collector.SetAuditSIEMOutboxProvider(func() (int64, int64, error) {
		return s.auditSIEMSink.OutboxStats(context.Background())
	})
	return cleanup, nil
}

// Bootstrap seeds default organization, virtual key, declarative model_list
// deployments, and config-defined guardrails into the repository.
func (s *GatewayServer) Bootstrap(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	svc := bootstrap.NewService(s.cfg, s.repo, s.vault, bootstrap.Dependencies{
		CatalogueSeeder: s.capabilities().GlobalCatalogueSeeder,
	})
	if err := svc.Run(ctx); err != nil {
		return err
	}
	return s.seedGuardrailsFromConfig(ctx)
}

// Warmup pre-warms optional semantic pre-routing state outside New.
func (s *GatewayServer) Warmup(ctx context.Context) {
	if s == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.warmupSemanticPreRouter(ctx)
}

type serverAuthDeps struct {
	vault           *auth.Vault
	authSvc         *auth.Service
	sessionMgr      *auth.SessionManager
	ssoMgr          *auth.SSOProviderManager
	ssoStateStore   *auth.SSOStateStore
	cliLoginStore   *auth.CLILoginStore
	authResolver    *auth.Resolver
	rbac            *auth.RBACEngine
	keyRotation     *auth.KeyRotationManager
	keyExpiryAlerts *auth.KeyExpiryAlertManager
}

type serverRoutingDeps struct {
	ir                *router.IntelligentRouter
	relMgr            *router.ReliabilityManager
	affinityStore     *router.AffinityStore
	depBudgets        *router.DeploymentBudgetTracker
	priorityLimiter   *router.DynamicPriorityLimiter
	semanticPreRouter *router.SemanticPreRouter
}

type serverProtocolDeps struct {
	mcpHub           *mcp.Hub
	a2aRouter        *a2a.RouterService
	a2aSigner        *a2a.GatewayCardSigner
	a2aStreamSub     *a2a.StreamSubscriber
	a2aPublisher     *a2a.StreamPublisher
	a2aOutboxWorker  *a2a.OutboxWorker
	a2aBridge        *a2a.OpenAIBridge
	toolOrchestrator *orchestrator.ToolLoopOrchestrator
}

func buildOutboundClients(cfg *config.Config, netPolicy *network.Policy, httpClient *http.Client) (*http.Client, *http.Client, *network.Policy, *network.HTTPClientMetrics, error) {
	outboundMetrics := network.NewHTTPClientMetrics()
	adapterClient := httpClient
	if adapterClient == nil {
		adapterClient = network.NewHTTPClientWithOptions(netPolicy, network.HTTPClientOptions{
			RequestTimeout:        cfg.Providers.RequestTimeout,
			ResponseHeaderTimeout: cfg.Providers.ResponseHeaderTimeout,
			StreamIdleTimeout:     cfg.Providers.StreamIdleTimeout,
			MaxIdleConns:          cfg.Providers.MaxIdleConns,
			MaxIdleConnsPerHost:   cfg.Providers.MaxIdleConnsPerHost,
			MaxConnsPerHost:       cfg.Providers.MaxConnsPerHost,
		}, outboundMetrics)
	} else {
		outboundMetrics = nil
	}

	mediaSSRF := config.OutboundSSRFConfig{
		AllowPrivateNetworks: false,
		AllowInsecureHTTP:    false,
		AllowedSchemes:       []string{"https"},
		BlockedIPs:           append([]string(nil), cfg.Security.Network.OutboundSSRF.BlockedIPs...),
		DialTimeout:          cfg.Security.Network.OutboundSSRF.DialTimeout,
		MaxRedirects:         cfg.Security.Network.OutboundSSRF.MaxRedirects,
		EgressProxyURL:       cfg.Security.Network.OutboundSSRF.EgressProxyURL,
	}
	mediaPolicy, err := network.NewPolicy(mediaSSRF)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("invalid outbound media security policy: %w", err)
	}
	mediaClient := network.NewHTTPClientWithTimeouts(mediaPolicy, 15*time.Second, 10*time.Second, 15*time.Second, nil)
	return adapterClient, mediaClient, mediaPolicy, outboundMetrics, nil
}

func buildAdapterRegistry(netPolicy *network.Policy, adapterClient, mediaClient *http.Client, mediaPolicy *network.Policy) *adapter.Registry {
	openaiAdp := openai.NewAdapter(adapterClient)
	openaiAdp.SetSSRFPolicy(netPolicy)
	anthropicAdp := anthropic.NewAdapter(adapterClient)
	anthropicAdp.SetSSRFPolicy(netPolicy)
	groqAdp := groq.NewAdapter(adapterClient)
	groqAdp.SetSSRFPolicy(netPolicy)
	openrouterAdp := openrouter.NewAdapter(adapterClient)
	openrouterAdp.SetSSRFPolicy(netPolicy)
	ollamaAdp := ollama.NewAdapter(adapterClient)
	ollamaAdp.SetSSRFPolicy(netPolicy)
	geminiAdp := gemini.NewAdapter(adapterClient)
	geminiAdp.SetSSRFPolicy(netPolicy)
	if mediaPolicy != nil {
		geminiAdp.SetMediaPolicy(mediaPolicy)
	}
	if mediaClient != nil {
		geminiAdp.SetMediaClient(mediaClient)
	}

	reg := adapter.NewRegistry()
	reg.Register(openaiAdp)
	reg.Register(anthropicAdp)
	reg.Register(groqAdp)
	reg.Register(openrouterAdp)
	reg.Register(ollamaAdp)
	reg.Register(geminiAdp)
	return reg
}

func buildAuthSubsystem(cfg *config.Config, repo storage.Repository, caps storage.Capabilities, redisFabric *storage.RedisFabric, netPolicy *network.Policy) (*serverAuthDeps, error) {
	prevKEKs := make([]string, 0, len(cfg.Auth.PreviousMasterEncryptionKeys))
	for _, pk := range cfg.Auth.PreviousMasterEncryptionKeys {
		if resolved := strings.TrimSpace(config.ResolveEnvValue(pk)); resolved != "" {
			prevKEKs = append(prevKEKs, resolved)
		}
	}
	v, err := vault.NewVaultWithPreviousKeys(config.ResolveEnvValue(cfg.Auth.MasterEncryptionKey), prevKEKs)
	if err != nil {
		return nil, err
	}
	v.SetAllowLegacyAADFallback(cfg.Security.Vault.AllowLegacyAADFallbackEnabled())
	if cfg.IsNonDevEnvironment() && cfg.Security.Vault.AllowLegacyAADFallbackEnabled() {
		logger.Warn("Vault legacy nil-AAD decryption fallback is enabled in non-development environment; disable security.vault.allow_legacy_aad_fallback after KEK rotation completes",
			slog.String("environment", cfg.EffectiveEnvironment()),
		)
	}

	jwtVerifier := auth.NewJWTVerifier(auth.JWTConfig{
		Issuer:        cfg.Auth.JWTIssuer,
		Audience:      cfg.Auth.JWTAudience,
		OIDCJWKSURL:   cfg.Auth.OIDCJWKSURL,
		DefaultOrgID:  cfg.Auth.DefaultOrgID,
		Issuers:       buildOIDCIssuerConfigs(cfg.Auth.OIDCIssuers, netPolicy),
		NetworkPolicy: netPolicy,
	})
	sessionSecret := session.DeriveSecret(
		config.ResolveEnvValue(cfg.Auth.SessionSecret),
		config.ResolveEnvValue(cfg.Auth.MasterEncryptionKey),
		config.ResolveEnvValue(cfg.Auth.MasterAdminKey),
	)
	sessionMgr := session.NewManager(caps.OperatorSession, redisFabric, sessionSecret, cfg.Auth.SessionTTL)
	sessionMgr.SetVault(v)

	rbac := auth.NewRBACEngine(repo)
	rbac.SetRedis(redisFabric)

	jitRequireMembership := cfg.Auth.JITRequireMembershipEnabled()
	authSvc := auth.NewServiceWithDeps(auth.ServiceDeps{
		Store:                       repo,
		Redis:                       redisFabric,
		MasterAdminKey:              cfg.Auth.MasterAdminKey,
		MasterEncryptionKey:         cfg.Auth.MasterEncryptionKey,
		Vault:                       v,
		L1TTL:                       cfg.Auth.L1CacheTTL,
		L2TTL:                       cfg.Auth.L2CacheTTL,
		AllowMasterKeyDataPlane:     cfg.Auth.AllowMasterKeyDataPlane,
		CustomAPIKeyHeader:          cfg.Auth.CustomAPIKeyHeader,
		RequireClientAppHeader:      cfg.Auth.RequireClientAppHeader,
		AllowViewerControlPlaneRead: cfg.Auth.AllowViewerControlPlaneRead,
		JITRequireMembership:        &jitRequireMembership,
		JWTVerifier:                 jwtVerifier,
		SessionManager:              sessionMgr,
		InvalidationHandlers: []func(storage.InvalidationEvent){
			sessionMgr.HandleInvalidation,
			rbac.HandleInvalidation,
		},
	})

	ssoMgr, err := auth.NewSSOProviderManager(buildSSOProviderConfigs(cfg.Auth.SSOProviders), netPolicy)
	if err != nil {
		return nil, fmt.Errorf("invalid sso_providers config: %w", err)
	}
	if len(cfg.Auth.SSOProviders) > 0 && strings.TrimSpace(cfg.Server.PublicBaseURL) == "" {
		logger.Warn("SSO providers configured without server.public_base_url; redirect_uri will derive from request Host header",
			slog.String("component", "sso"),
		)
	}
	ssoStateStore := auth.NewSSOStateStore(redisFabric)
	cliLoginStore := auth.NewCLILoginStore(redisFabric, v)

	introspector := buildOAuthIntrospector(cfg.Auth.Introspection, redisFabric, netPolicy)

	authResolver := auth.NewResolver(auth.ResolverConfig{
		Service:                                authSvc,
		Repo:                                   repo,
		RBAC:                                   rbac,
		JWTVerifier:                            jwtVerifier,
		Introspector:                           introspector,
		EnableDataPlaneJWT:                     cfg.Auth.EnableDataPlaneJWT,
		DefaultOrgID:                           cfg.Auth.DefaultOrgID,
		JITRequireMembership:                   &jitRequireMembership,
		IntrospectionAutoRegister:              cfg.Auth.Introspection.AutoRegister,
		IntrospectionAllowUnverifiedEmail:      cfg.Auth.Introspection.AllowUnverifiedEmail,
		IntrospectionAllowPrivilegedRoleClaims: cfg.Auth.Introspection.AllowPrivilegedRoleClaims,
		IntrospectionDefaultOrgID:              cfg.Auth.Introspection.DefaultOrgID,
		IntrospectionAllowedOrgIDs:             cfg.Auth.Introspection.AllowedOrgIDs,
		IntrospectionAllowOrgClaim:             cfg.Auth.Introspection.AllowOrgClaim,
		IntrospectionDefaultTeamID:             cfg.Auth.Introspection.DefaultTeamID,
		IntrospectionDefaultRole:               cfg.Auth.Introspection.DefaultRole,
	})
	authSvc.SetDataPlaneResolver(authResolver)

	keyRotation, keyExpiryAlerts, err := buildKeyRotationManagers(cfg.Auth, authSvc, repo, redisFabric, netPolicy)
	if err != nil {
		return nil, err
	}

	return &serverAuthDeps{
		vault:           v,
		authSvc:         authSvc,
		sessionMgr:      sessionMgr,
		ssoMgr:          ssoMgr,
		ssoStateStore:   ssoStateStore,
		cliLoginStore:   cliLoginStore,
		authResolver:    authResolver,
		rbac:            rbac,
		keyRotation:     keyRotation,
		keyExpiryAlerts: keyExpiryAlerts,
	}, nil
}

func buildOAuthIntrospector(
	cfg config.IntrospectionConfig,
	redisFabric *storage.RedisFabric,
	netPolicy *network.Policy,
) *auth.OAuthIntrospector {
	if strings.TrimSpace(cfg.TokenInfoEndpoint) == "" &&
		strings.TrimSpace(cfg.DiscoveryURL) == "" &&
		strings.TrimSpace(cfg.Issuer) == "" {
		return nil
	}
	return auth.NewOAuthIntrospector(auth.IntrospectionConfig{
		TokenInfoEndpoint: cfg.TokenInfoEndpoint,
		Issuer:            cfg.Issuer,
		Audience:          cfg.Audience,
		DiscoveryURL:      cfg.DiscoveryURL,
		ClientID:          config.ResolveEnvValue(cfg.ClientID),
		ClientSecret:      config.ResolveEnvValue(cfg.ClientSecret),
		Mode:              cfg.Mode,
		UserIDField:       cfg.UserIDField,
		EmailField:        cfg.EmailField,
		RoleField:         cfg.RoleField,
		OrgIDField:        cfg.OrgIDField,
		TeamIDField:       cfg.TeamIDField,
		CacheTTL:          cfg.CacheTTL,
		NetworkPolicy:     netPolicy,
		Redis:             redisFabric,
	})
}

func buildKeyRotationManagers(
	cfg config.AuthConfig,
	authSvc *auth.Service,
	repo storage.Repository,
	redisFabric *storage.RedisFabric,
	netPolicy *network.Policy,
) (*rotation.KeyRotationManager, *rotation.KeyExpiryAlertManager, error) {
	delivery, err := newKeyRotationDelivery(cfg, netPolicy)
	if err != nil {
		return nil, nil, err
	}
	secretSink, err := newKeyRotationSecretSink(cfg, netPolicy)
	if err != nil {
		return nil, nil, err
	}
	keyRotation := rotation.NewKeyRotationManager(authSvc, repo, redisFabric, rotation.KeyRotationConfig{
		Deliver:       delivery,
		SecretSink:    secretSink,
		PollInterval:  cfg.KeyRotationPollInterval,
		GracePeriod:   cfg.KeyRotationGracePeriod,
		NetworkPolicy: netPolicy,
	})
	keyExpiryAlerts := rotation.NewKeyExpiryAlertManager(repo, redisFabric, rotation.KeyExpiryAlertConfig{
		PollInterval:  cfg.KeyExpiryAlertPollInterval,
		NetworkPolicy: netPolicy,
	})
	return keyRotation, keyExpiryAlerts, nil
}

func buildRateLimiter(
	cfg *config.Config,
	caps storage.Capabilities,
	redisFabric *storage.RedisFabric,
	instruments *observability.Instruments,
) *ratelimit.Limiter {
	enabled := cfg.RateLimit.Enabled
	deps := ratelimit.LimiterDeps{
		Redis:                   redisFabric,
		WindowSeconds:           cfg.RateLimit.WindowSeconds,
		ConcurrencyTTLSec:       cfg.RateLimit.ConcurrencyTTLSec,
		Enabled:                 &enabled,
		FallbackToLocalOnOutage: cfg.RateLimit.FallbackToLocalOnOutage,
		DefaultEstimatedTPM:     cfg.RateLimit.DefaultEstimatedTPM,
		RedisTimeout:            cfg.RateLimit.RedisTimeout,
		GlobalRPMLimit:          cfg.RateLimit.GlobalRPMLimit,
		GlobalTPMLimit:          cfg.RateLimit.GlobalTPMLimit,
		GlobalMaxConcurrent:     cfg.RateLimit.GlobalMaxConcurrent,
		QuotaRecoveryMode:       cfg.RateLimit.QuotaRecoveryMode,
		QuotaRecoveryRepo:       caps.QuotaRecovery,
		BudgetSpendEpochRepo:    caps.BudgetSpendEpoch,
	}
	if instruments != nil {
		deps.QuotaRecoveryObserver = instruments.RecordQuotaRecovery
	}
	if rHistRepo := caps.RollingSpendHistory; rHistRepo != nil {
		deps.RollingWindowLoader = func(ctx context.Context, orgID string, d domain.RateLimitDescriptor, now time.Time) ([]domain.RollingSpendEntry, error) {
			return rHistRepo.ListRollingWindowHistory(ctx, orgID, d.ScopeType, d.ScopeID, now)
		}
	}
	return ratelimit.NewLimiterWithDeps(deps)
}

func registerObservabilityProviders(
	collector *observability.Collector,
	instruments *observability.Instruments,
	caps storage.Capabilities,
	redisFabric *storage.RedisFabric,
	respCache *cache.ResponseCache,
	cacheRedis *storage.RedisFabric,
	spendWorker *finops.SpendWorker,
	auditSIEM *AuditSIEMSink,
	healthMon *health.Monitor,
	outboundMetrics *network.HTTPClientMetrics,
	budgetStats *budgetLookupStats,
	keyRotation *auth.KeyRotationManager,
) error {
	cacheTelemetryFn := func() observability.CacheTelemetry {
		m := respCache.Metrics()
		enabled := respCache.Enabled()
		cacheType := respCache.Type()
		status := "ok"
		if !enabled {
			status = "disabled"
		} else if cacheType == config.CacheTypeRedis || cacheType == config.CacheTypeRedisSemantic {
			if cacheRedis == nil || cacheRedis.Client() == nil || cacheRedis.CBStateCode() == 2 {
				status = "degraded"
			}
		}
		return observability.CacheTelemetry{
			Enabled:      enabled,
			Type:         cacheType,
			Status:       status,
			Hits:         int64(m.Hits),
			Misses:       int64(m.Misses),
			SemanticHits: int64(m.SemanticHits),
			Errors:       int64(m.Errors),
			Entries:      int64(m.Entries),
			Evictions:    int64(m.Evictions),
		}
	}
	collector.SetCacheTelemetryProvider(cacheTelemetryFn)

	providers := observability.OperationalMetricsProviders{
		CacheTelemetry: cacheTelemetryFn,
		BudgetStats: func() observability.BudgetMetricsSnapshot {
			snap := observability.BudgetMetricsSnapshot{
				IndexedLookups:   uint64ToInt64(budgetStats.IndexedLookups.Load()),
				CatalogScans:     uint64ToInt64(budgetStats.CatalogScans.Load()),
				BudgetedChecks:   uint64ToInt64(budgetStats.BudgetedChecks.Load()),
				PricingSummaries: uint64ToInt64(budgetStats.PricingSummaries.Load()),
			}
			if caps.GlobalModelCatalogSize != nil {
				snap.CatalogSize = int64(caps.GlobalModelCatalogSize.GlobalModelCatalogSize())
			}
			if caps.GlobalModelPricingMetrics != nil {
				snap.PricingSummaryRebuilds = uint64ToInt64(caps.GlobalModelPricingMetrics.PricingSummaryRebuilds())
			}
			return snap
		},
	}
	if redisFabric != nil {
		providers.RedisCBState = redisFabric.CBStateCode
	}
	if spendWorker != nil {
		providers.FinOpsOutbox = spendWorker.OutboxMetrics
	}
	if auditSIEM != nil {
		providers.AuditSIEM = auditSIEM.Stats
		providers.AuditSIEMWriteErrors = auditSIEM.WriteErrors
		providers.AuditSIEMOutbox = func() (int64, int64, error) {
			return auditSIEM.OutboxStats(context.Background())
		}
	}
	if healthMon != nil {
		providers.DeploymentHealth = func() []observability.DeploymentHealthMetric {
			reports := healthMon.GetReports()
			out := make([]observability.DeploymentHealthMetric, 0, len(reports))
			for _, rep := range reports {
				out = append(out, observability.DeploymentHealthMetric{
					Provider:       rep.Provider,
					Model:          rep.Model,
					Healthy:        rep.Status == health.StateHealthy,
					ProbeLatencyMs: rep.ProbeLatencyMs,
				})
			}
			return out
		}
	}
	if outboundMetrics != nil {
		providers.UpstreamHTTP = func() observability.UpstreamHTTPMetricsSnapshot {
			s := outboundMetrics.Snapshot()
			return observability.UpstreamHTTPMetricsSnapshot{
				Requests:           uint64ToInt64(s.Requests),
				DialAttempts:       uint64ToInt64(s.DialAttempts),
				TLSHandshakes:      uint64ToInt64(s.TLSHandshakes),
				FreshConnections:   uint64ToInt64(s.FreshConnections),
				ReusedConnections:  uint64ToInt64(s.ReusedConnections),
				HTTP1Responses:     uint64ToInt64(s.HTTP1Responses),
				HTTP2Responses:     uint64ToInt64(s.HTTP2Responses),
				FirstByteWaitNanos: uint64ToInt64(s.FirstByteWaitNanos),
				FirstByteWaitCount: uint64ToInt64(s.FirstByteWaitCount),
				IdleTimeouts:       uint64ToInt64(s.IdleTimeouts),
			}
		}
	}
	if keyRotation != nil {
		providers.KeyRotation = func() (int64, int64) {
			d, f := keyRotation.DeliveryStats()
			return uint64ToInt64(d), uint64ToInt64(f)
		}
	}
	if lookupStats := caps.PostgresLookupMetrics; lookupStats != nil {
		providers.StorageLookups = func() observability.StorageLookupMetricsSnapshot {
			sub, emptySub, gr, missingGr := lookupStats.LookupQueryStats()
			return observability.StorageLookupMetricsSnapshot{
				SubscriptionFallbacks:      uint64ToInt64(sub),
				EmptySubscriptionFallbacks: uint64ToInt64(emptySub),
				GuardrailFallbacks:         uint64ToInt64(gr),
				MissingGuardrailFallbacks:  uint64ToInt64(missingGr),
			}
		}
	}
	if instruments != nil {
		return instruments.RegisterOperationalCallbacks(providers)
	}
	return nil
}

func uint64ToInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

func buildCacheRedisFabric(cfg config.CacheConfig, primary *storage.RedisFabric) (active *storage.RedisFabric, owned *storage.RedisFabric, err error) {
	addrs := cfg.RedisAddrs
	if len(addrs) == 0 && strings.TrimSpace(cfg.RedisAddr) != "" {
		addrs = []string{strings.TrimSpace(cfg.RedisAddr)}
	}
	if len(addrs) == 0 {
		return primary, nil, nil
	}
	var customTLS *tls.Config
	hasCustomTLS := strings.TrimSpace(cfg.RedisTLSCAFile) != "" ||
		strings.TrimSpace(cfg.RedisTLSCertFile) != "" ||
		strings.TrimSpace(cfg.RedisTLSKeyFile) != "" ||
		strings.TrimSpace(cfg.RedisTLSServerName) != ""
	if cfg.RedisTLS || hasCustomTLS {
		builtTLS, tlsErr := storage.BuildRedisTLSConfig(cfg.RedisTLSCAFile, cfg.RedisTLSCertFile, cfg.RedisTLSKeyFile, cfg.RedisTLSServerName)
		if tlsErr != nil {
			return nil, nil, fmt.Errorf("build dedicated cache redis tls config: %w", tlsErr)
		}
		customTLS = builtTLS
	}
	opts, optErr := storage.BuildRedisUniversalOptions(addrs, cfg.RedisMasterName, cfg.RedisPass, cfg.RedisDB, cfg.RedisTLS || hasCustomTLS, customTLS)
	if optErr != nil {
		return nil, nil, fmt.Errorf("parse dedicated cache redis options: %w", optErr)
	}
	if opts == nil {
		return nil, nil, errors.New("parse dedicated cache redis options: empty options")
	}
	opts.DialTimeout = 500 * time.Millisecond
	opts.ReadTimeout = 500 * time.Millisecond
	opts.WriteTimeout = 500 * time.Millisecond
	opts.MaxRetries = 1
	dedicated := storage.NewRedisFabricWithOptions(opts)
	return dedicated, dedicated, nil
}

const defaultDetachedSpendRecordTimeout = 5 * time.Second

// detachedSpendContext detaches request cancellation while preserving context
// values (such as trace spans) and applies a finite timeout so post-response
// spend persistence completes safely without leaking unbounded background work.
func detachedSpendContext(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		timeout = defaultDetachedSpendRecordTimeout
	}
	base := context.Background()
	if ctx != nil {
		base = context.WithoutCancel(ctx)
	}
	return context.WithTimeout(base, timeout)
}

func (s *GatewayServer) detachedSpendRecordTimeout() time.Duration {
	if s != nil && s.detachedSpendTimeout > 0 {
		return s.detachedSpendTimeout
	}
	return defaultDetachedSpendRecordTimeout
}

func buildSemanticCacheEmbedFunc(relMgr *router.ReliabilityManager, spendWorker *finops.SpendWorker) cache.EmbedFunc {
	return buildSemanticCacheEmbedFuncWithSpendTimeout(relMgr, spendWorker, defaultDetachedSpendRecordTimeout)
}

func buildSemanticCacheEmbedFuncWithSpendTimeout(relMgr *router.ReliabilityManager, spendWorker *finops.SpendWorker, spendTimeout time.Duration) cache.EmbedFunc {
	return func(ctx context.Context, orgID, model, input string) ([]float32, error) {
		if strings.TrimSpace(model) == "" {
			return nil, fmt.Errorf("semantic cache embedding_model is required")
		}
		resp, meta, err := relMgr.ExecuteEmbeddings(ctx, &domain.IdentityContext{OrgID: orgID}, &domain.CanonicalEmbeddingRequest{
			Model: model,
			Input: []string{input},
		})
		if err != nil {
			return nil, err
		}
		if resp == nil || len(resp.Data) == 0 || len(resp.Data[0].Embedding) == 0 {
			return nil, fmt.Errorf("empty embeddings response")
		}
		if spendWorker != nil {
			var gm *domain.GlobalModel
			var depID string
			var pricingVer int
			var provenance string
			var latencyMs int64
			if meta != nil {
				latencyMs = meta.LatencyMs
				if meta.WinningDeployment != nil {
					depID = meta.WinningDeployment.ID
					gm = meta.WinningDeployment.GlobalModel
					if gm != nil {
						pricingVer = gm.PricingVersion
						provenance = gm.PricingProvenanceSource
					}
				}
			}
			costMicros := finops.CalculateCostMicros(gm, resp.Usage)
			spendCtx, spendCancel := detachedSpendContext(ctx, spendTimeout)
			defer spendCancel()
			if recErr := spendWorker.Record(spendCtx, domain.SpendEvent{
				RequestID:               "semcache_" + uuid.NewString(),
				OrgID:                   orgID,
				Endpoint:                "_internal/semantic_cache",
				Modality:                domain.ModalityEmbedding,
				RequestedModel:          model,
				ResolvedModel:           resp.Model,
				Provider:                resp.Provider,
				DeploymentID:            depID,
				PricingVersion:          pricingVer,
				PricingStatus:           domain.ResolvePricingStatus(gm),
				PricingProvenanceSource: provenance,
				Usage:                   resp.Usage,
				CostMicros:              costMicros,
				LatencyMs:               latencyMs,
				StatusCode:              http.StatusOK,
				CreatedAt:               time.Now().UTC(),
			}); recErr != nil {
				logger.Warn("Failed to record internal semantic-cache embedding spend event",
					slog.String("component", "cache"),
					slog.String("org_id", orgID),
					slog.String("model", model),
					slog.String("error", recErr.Error()),
				)
			}
		}
		src := resp.Data[0].Embedding
		vec := make([]float32, len(src))
		for i, f := range src {
			vec[i] = float32(f)
		}
		return vec, nil
	}
}

func buildRoutingSubsystem(
	cfg *config.Config,
	repo storage.Repository,
	caps storage.Capabilities,
	redisFabric *storage.RedisFabric,
	reg *adapter.Registry,
	vault *auth.Vault,
	rbac *auth.RBACEngine,
	limiter *ratelimit.Limiter,
	collector *observability.Collector,
	healthMon *health.Monitor,
	tracer trace.Tracer,
	captureContent bool,
) *serverRoutingDeps {
	ir := router.NewIntelligentRouter(repo, cfg.Router)
	ir.SetProviderCallable(func(provider domain.ProviderType) bool {
		_, err := reg.Get(provider)
		return err == nil
	})
	if cfg.Router.Bandit.Enabled {
		bandit := router.NewBanditPreRouter(cfg.Router, redisFabric, router.WithBanditRepository(repo))
		ir.SetBanditPreRouter(bandit)
	}
	lb := router.NewLoadBalancer(redisFabric)

	affinityStore := router.NewAffinityStoreFromRouterConfig(redisFabric, cfg.Router)
	affinityStore.SetCollector(collector)

	depBudgets := router.NewDeploymentBudgetTracker(redisFabric, router.DeploymentBudgetConfig{})
	depBudgets.SetCollector(collector)

	var sched *router.PriorityScheduler
	if cfg.Router.Scheduler.Enabled {
		maxConcurrent := cfg.RateLimit.GlobalMaxConcurrent
		if maxConcurrent <= 0 {
			maxConcurrent = 256
		}
		sched = router.NewPrioritySchedulerWithConfig(router.SchedulerConfig{
			Enabled:          true,
			MaxConcurrent:    maxConcurrent,
			MaxQueueDepth:    cfg.Router.Scheduler.MaxQueueDepth,
			QueueWaitTimeout: cfg.Router.Scheduler.MaxWaitTime,
		})
	}

	priorityLimiter := router.NewDynamicPriorityLimiter(redisFabric, caps.PTUShare, router.DynamicPriorityConfig{
		FallbackToLocalOnOutage: cfg.RateLimit.FallbackToLocalOnOutage,
		Enabled:                 cfg.Router.PriorityCapacity.Enabled,
		SaturationThreshold:     cfg.Router.PriorityCapacity.SaturationThreshold,
		ActiveCallerTTL:         cfg.Router.PriorityCapacity.ActiveCallerTTL,
		WindowDuration:          cfg.Router.PriorityCapacity.WindowDuration,
		DefaultWeight:           cfg.Router.PriorityCapacity.DefaultWeight,
		DefaultBorrowMultiple:   cfg.Router.PriorityCapacity.DefaultBorrowMultiple,
	})

	relMgr := router.NewReliabilityManagerWithOptions(repo, reg, ir, lb, vault, rbac, redisFabric, cfg.Router, router.ReliabilityOptions{
		HealthMonitor:           healthMon,
		Collector:               collector,
		Tracer:                  tracer,
		CaptureContent:          captureContent,
		CostCalculator:          calculateRoutingSpanCostMicros,
		AffinityStore:           affinityStore,
		DeploymentBudgetTracker: depBudgets,
		Limiter:                 limiter,
		DynamicOnUpstream429:    cfg.RateLimit.DynamicOnUpstream429,
		Scheduler:               sched,
		PriorityCapacityLimiter: priorityLimiter,
		DeploymentSlotTTLSec:    cfg.RateLimit.ConcurrencyTTLSec,
		StreamFirstTokenTimeout: cfg.Providers.StreamFirstTokenTimeout,
		StreamTotalTimeout:      cfg.Providers.StreamTotalTimeout,
		RequireStreamDone:       cfg.Providers.RequireStreamDone,
	})

	var semanticPreRouter *router.SemanticPreRouter
	if cfg.Router.SemanticRouter.Enabled {
		embedFn := func(ctx context.Context, orgID, model string, inputs []string) ([][]float32, error) {
			if strings.TrimSpace(model) == "" {
				return nil, fmt.Errorf("semantic router embedding_model is required")
			}
			resp, _, err := relMgr.ExecuteEmbeddings(ctx, &domain.IdentityContext{OrgID: orgID}, &domain.CanonicalEmbeddingRequest{
				Model: model,
				Input: inputs,
			})
			if err != nil {
				return nil, err
			}
			if resp == nil || len(resp.Data) == 0 {
				return nil, fmt.Errorf("empty embeddings response")
			}
			vecs := make([][]float32, len(resp.Data))
			for i, item := range resp.Data {
				idx := item.Index
				if idx < 0 || idx >= len(vecs) || vecs[idx] != nil {
					idx = i
				}
				v := make([]float32, len(item.Embedding))
				for j, f := range item.Embedding {
					v[j] = float32(f)
				}
				vecs[idx] = v
			}
			return vecs, nil
		}
		semanticPreRouter = router.NewSemanticPreRouter(cfg.Router.SemanticRouter, cfg.Router.DefaultFastAlias, embedFn, redisFabric)
		ir.SetSemanticPreRouter(semanticPreRouter)
	}

	return &serverRoutingDeps{
		ir:                ir,
		relMgr:            relMgr,
		affinityStore:     affinityStore,
		depBudgets:        depBudgets,
		priorityLimiter:   priorityLimiter,
		semanticPreRouter: semanticPreRouter,
	}
}

func calculateRoutingSpanCostMicros(gm *domain.GlobalModel, usage *domain.TokenUsage) int64 {
	if gm == nil || usage == nil {
		return 0
	}
	return finops.CalculateCostMicros(gm, *usage)
}

func orchestratorBudgetPolicy(cfg *config.Config) orchestrator.ExecutionBudgetPolicy {
	policy := orchestrator.DefaultBudgetPolicy()
	if cfg != nil {
		policy.MaxSpendMicros = cfg.Orchestrator.MaxSpendMicros
	}
	return policy
}

func buildMCPAndA2ASubsystem(
	cfg *config.Config,
	repo storage.Repository,
	caps storage.Capabilities,
	redisFabric *storage.RedisFabric,
	netPolicy *network.Policy,
	vault *auth.Vault,
	rbac *auth.RBACEngine,
	limiter *ratelimit.Limiter,
	guardrailsEng *guardrails.Engine,
	spendWorker *finops.SpendWorker,
	relMgr *router.ReliabilityManager,
	instruments *observability.Instruments,
) (*serverProtocolDeps, error) {
	mcpDispatcher := mcp.NewTransportDispatcher(netPolicy, redisFabric, cfg.MCP.AllowStdioServers)
	mcpDispatcher.SetVault(vault)
	mcpDispatcher.SetStatefulSessionOptions(cfg.MCP.EnableSessionCompat2025, cfg.MCP.SessionTTL2025)
	mcpDispatcher.SetDefaultTimeout(cfg.MCP.DefaultTimeout)
	mcpAuthResolver := mcp.NewAuthResolver(vault, netPolicy)
	mcpAuthResolver.SetTokenCache(upstream.NewDistributedTokenCache(redisFabric, upstream.DistributedTokenCacheConfig{
		EncryptionKey: cfg.Auth.MasterEncryptionKey,
	}))

	mcpSecret, err := mcp.DeriveCacheKeySecret(cfg.MCP.CacheKeySecret, config.ResolveEnvValue(cfg.Auth.MasterEncryptionKey))
	if err != nil {
		return nil, err
	}

	initialMCPSpec := cfg.MCP.DefaultProtocolVersion
	if !spec.IsSupported(initialMCPSpec) {
		initialMCPSpec = spec.DefaultVersion
	}
	initialSettings := domain.MCPRuntimeSettings{
		ActiveProtocolVersion:  initialMCPSpec,
		StrictSchemaValidation: cfg.MCP.StrictSchemaValidation,
		UpdatedBy:              "config",
	}
	if settingsRepo := caps.MCPRuntimeSettings; settingsRepo != nil {
		if stored, err := settingsRepo.GetMCPRuntimeSettings(context.Background()); err == nil && stored != nil && !stored.UpdatedAt.IsZero() {
			initialSettings = *stored
		}
	}

	mcpHub := mcp.NewHubWithDeps(mcp.HubDeps{
		Store:                repo,
		Vault:                vault,
		RBAC:                 rbac,
		Dispatcher:           mcpDispatcher,
		AuthResolver:         mcpAuthResolver,
		Cache:                mcp.NewCache(mcpSecret, redisFabric),
		MRTR:                 mcp.NewMRTRManager(vault, redisFabric, "mrtr_v1"),
		Subscriptions:        mcp.NewSubscriptionManager(redisFabric),
		Guardrails:           guardrailsEng,
		Limiter:              limiter,
		SpendRecorder:        spendWorker,
		Instruments:          instruments,
		RuntimeSettings:      &initialSettings,
		ScopedResourcePolicy: cfg.Security.MCPScopedResourcePolicy,
		MaxBatchSize:         cfg.MCP.MaxBatchSize,
	})

	a2aSigner := a2a.NewGatewayCardSigner(cfg.A2A.SigningKeyID, "ES256", nil, vault)
	if cfg.A2A.Enabled && strings.TrimSpace(cfg.Server.PublicBaseURL) == "" && len(cfg.Server.AllowedHosts) == 0 {
		logger.Warn("a2a signed agent card discovery has no canonical origin configured; set server.public_base_url or server.allowed_hosts",
			slog.String("environment", cfg.EffectiveEnvironment()),
		)
	}
	a2aVerifier := a2a.NewUpstreamCardVerifier(nil)
	a2aVerifier.SetAllowedAlgorithms(cfg.A2A.AllowedSigningAlgs)
	if len(cfg.A2A.TrustedCardJWKS) > 0 {
		trustedKeys, err := a2a.FetchTrustedJWKS(context.Background(), network.NewHTTPClient(netPolicy), cfg.A2A.TrustedCardJWKS)
		if err != nil {
			return nil, fmt.Errorf("load a2a.trusted_card_jwks: %w", err)
		}
		for kid, pubKey := range trustedKeys {
			a2aVerifier.AddTrustedKey(kid, pubKey)
		}
	}
	a2aRouter := a2a.NewRouterService(repo, vault, rbac, netPolicy, redisFabric, a2aSigner, a2aVerifier)
	a2aRouter.SetInstruments(instruments)
	a2aRouter.SetMaxTaskLifespan(cfg.A2A.MaxTaskLifespan)
	a2aRouter.SetStreamDefaults(a2a.StreamOptions{
		IdleTimeout:        cfg.A2A.StreamIdleTimeout,
		MaxDuration:        cfg.A2A.StreamMaxDuration,
		OutboundGuardrails: cfg.A2A.StreamOutboundGuardrails,
	})
	a2aRouter.SetGuardrails(guardrailsEng)
	a2aStreamSub := a2a.NewStreamSubscriber(repo, redisFabric)
	a2aStreamSub.SetBufferCapacity(cfg.A2A.StreamBufferCapacity)
	var a2aPublisher *a2a.StreamPublisher
	if cfg.A2A.Enabled && redisFabric != nil && redisFabric.Client() != nil {
		a2aPublisher = a2a.NewStreamPublisher(repo, redisFabric, cfg.A2A.StreamPublishInterval)
	}
	var a2aOutboxWorker *a2a.OutboxWorker
	if cfg.A2A.Enabled {
		a2aPushPolicy, err := network.NewPolicy(config.OutboundSSRFConfig{
			AllowPrivateNetworks: false,
			AllowLoopbackHTTP:    false,
			AllowInsecureHTTP:    false,
			AllowedSchemes:       []string{"https"},
			BlockedIPs:           append([]string(nil), cfg.Security.Network.OutboundSSRF.BlockedIPs...),
			DialTimeout:          cfg.Security.Network.OutboundSSRF.DialTimeout,
			MaxRedirects:         0,
			EgressProxyURL:       cfg.Security.Network.OutboundSSRF.EgressProxyURL,
		})
		if err != nil {
			return nil, fmt.Errorf("invalid outbound a2a push security policy: %w", err)
		}
		a2aOutboxWorker = a2a.NewOutboxWorker(repo, a2aPushPolicy, cfg.A2A.MaxPushRetries, 200*time.Millisecond)
		a2aOutboxWorker.SetVault(vault)
	}
	a2aBridge := a2a.NewOpenAIBridge(a2aRouter, a2aStreamSub, repo, rbac)
	toolOrchestrator := orchestrator.NewToolLoopOrchestrator(relMgr, mcpHub, orchestratorBudgetPolicy(cfg))

	return &serverProtocolDeps{
		mcpHub:           mcpHub,
		a2aRouter:        a2aRouter,
		a2aSigner:        a2aSigner,
		a2aStreamSub:     a2aStreamSub,
		a2aPublisher:     a2aPublisher,
		a2aOutboxWorker:  a2aOutboxWorker,
		a2aBridge:        a2aBridge,
		toolOrchestrator: toolOrchestrator,
	}, nil
}

func (s *GatewayServer) setupRoutes() {
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(trustedRealIPMiddleware(
		s.cfg.Security.Network.InboundCaller.TrustedProxyCIDRs,
		s.cfg.Server.TrustedRealIPHeader,
	))
	r.Use(HostAllowlistMiddleware(s.cfg.Server.AllowedHosts))
	r.Use(inboundCallerMiddleware(s.cfg.Security.Network.InboundCaller))
	r.Use(observability.TraceMiddlewareWithTracer(s.tracer, observability.WithRoutePatternFunc(func(r *http.Request) string {
		if rctx := chi.RouteContext(r.Context()); rctx != nil {
			return rctx.RoutePattern()
		}
		return ""
	})))
	r.Use(logger.HTTPMiddleware(nil))
	r.Use(SecurityHeadersMiddleware(s.cfg.Server.EnableHSTS))
	r.Use(CORSMiddleware(s.cfg.Server.CORSAllowedOrigins, s.cfg.Server.CORSAllowCredentials))

	s.registerHealthAndMetricsRoutes(r)

	// Embedded Operator Web UI & Streaming Chat Playground (/ui/*)
	ui.RegisterRoutes(r)

	s.registerAuthRoutes(r)
	s.registerDataPlaneRoutes(r)
	s.registerMCPRoutes(r)
	s.registerA2AAndSCIMRoutes(r)
	s.registerAdminRoutes(r)

	s.router = r
}

func (s *GatewayServer) registerHealthAndMetricsRoutes(r chi.Router) {
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "service": "ai-gateway-go"})
	})
	r.Get("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if s.IsDraining() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status": "draining",
				"code":   "server_draining",
			})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()

		if s.repo != nil {
			if err := s.repo.Ping(ctx); err != nil {
				writeReadinessFailure(w, r, "storage", err)
				return
			}
		}
		if s.redisFabric != nil && s.redisFabric.Client() != nil {
			if err := s.redisFabric.Ping(ctx); err != nil {
				writeReadinessFailure(w, r, "redis", err)
				return
			}
		}
		if s.kekCoordinator != nil && s.kekCoordinator.IsDegraded() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status": "unready",
				"code":   "kek_not_staged",
				"error":  "active Vault KEK fingerprint is not staged on this replica; update master_encryption_key or previous_master_encryption_keys and restart",
			})
			return
		}
		resp := map[string]any{"status": "ready"}
		if s.ownedCacheRedis != nil && s.ownedCacheRedis.Client() != nil {
			cacheCtx, cacheCancel := context.WithTimeout(ctx, 500*time.Millisecond)
			defer cacheCancel()
			if err := s.ownedCacheRedis.Ping(cacheCtx); err != nil {
				resp["cache_status"] = "degraded"
			} else {
				resp["cache_status"] = "ok"
			}
		}
		writeJSON(w, http.StatusOK, resp)
	})
}

// writeReadinessFailure returns a static public 503 body while logging scrubbed
// internal diagnostics for operators. Public readiness responses must never expose
// storage or Redis driver text, hostnames, ports, or credentials.
func writeReadinessFailure(w http.ResponseWriter, r *http.Request, component string, err error) {
	logger.WarnContext(r.Context(), "Readiness check failed",
		slog.String("component", component),
		slog.String("error", redaction.ScrubString(err.Error())),
	)
	code := component + "_unavailable"
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{
		"status": "unready",
		"code":   code,
		"error":  code,
	})
}

// observabilityIdentityMiddleware propagates authenticated tenant/operator identity
// back into logger.HTTPMiddleware's mutable holder and attaches low-cardinality tenant
// attributes onto the active OpenTelemetry server span.
func observabilityIdentityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		span := trace.SpanFromContext(ctx)
		if idCtx := auth.IdentityFromContext(ctx); idCtx != nil {
			logger.SetRequestIdentity(ctx, logger.RequestIdentity{
				OrgID:        idCtx.OrgID,
				TeamID:       idCtx.TeamID,
				VirtualKeyID: idCtx.VirtualKeyID,
				KeyPrefix:    idCtx.KeyPrefix,
				UserID:       idCtx.UserID,
			})
			setIdentitySpanAttrs(span, idCtx.OrgID, idCtx.TeamID, idCtx.VirtualKeyID)
		} else if op := auth.OperatorFromContext(ctx); op != nil {
			logger.SetRequestIdentity(ctx, logger.RequestIdentity{
				OrgID:  op.OrgID,
				TeamID: op.TeamID,
				UserID: op.ActorID,
			})
			setIdentitySpanAttrs(span, op.OrgID, "", "")
		}
		next.ServeHTTP(w, r)
	})
}

func setIdentitySpanAttrs(span trace.Span, orgID, teamID, virtualKeyID string) {
	if span == nil || !span.IsRecording() {
		return
	}
	attrs := make([]attribute.KeyValue, 0, 3)
	if orgID != "" {
		attrs = append(attrs, attribute.String("goroute.org_id", orgID))
	}
	if teamID != "" {
		attrs = append(attrs, attribute.String("goroute.team_id", teamID))
	}
	if virtualKeyID != "" {
		attrs = append(attrs, attribute.String("goroute.virtual_key_id", virtualKeyID))
	}
	if len(attrs) > 0 {
		span.SetAttributes(attrs...)
	}
}

func (s *GatewayServer) registerAuthRoutes(r chi.Router) {
	r.Route("/auth", func(authRouter chi.Router) {
		authRouter.Get("/sso/providers", s.handleAuthSSOProviders)
		authRouter.Get("/sso/{provider}/login", s.authStartLimiter.wrap(s.handleAuthSSOLogin))
		authRouter.Get("/sso/{provider}/callback", s.handleAuthSSOCallback)
		authRouter.Post("/cli/start", s.authStartLimiter.wrap(s.handleAuthCLIStart))
		authRouter.Get("/cli/poll/{login_id}", s.handleAuthCLIPoll)
		authRouter.Post("/cli/revoke", s.handleAuthCLIRevoke)
		authRouter.Group(func(protected chi.Router) {
			protected.Use(s.preAuthInvalidLimiter.middleware)
			protected.Use(auth.AdminControlPlaneMiddleware(s.authSvc))
			protected.Use(observabilityIdentityMiddleware)
			protected.Post("/logout", s.handleAuthLogout)
			protected.Get("/me", s.handleAuthMe)
			protected.Post("/cli/complete/{login_id}", s.handleAuthCLIComplete)
		})
	})
}

func (s *GatewayServer) registerDataPlaneRoutes(r chi.Router) {
	// Versioned OpenAI-compatible Data Plane (/v1/*).
	// Core inference routes are shared with unversioned compatibility aliases;
	// /v1-only endpoints are registered explicitly right below.
	r.Route("/v1", func(v1 chi.Router) {
		v1.Use(s.preAuthInvalidLimiter.middleware)
		v1.Use(auth.DataPlaneMiddleware(s.authSvc, s.rbac))
		v1.Use(observabilityIdentityMiddleware)
		s.registerCoreInferenceRoutes(v1)
		v1.Post("/messages/count_tokens", s.handleAnthropicCountTokens)
		v1.Get("/key/info", s.handleKeySelfInfo)
	})

	// Governed Developer Self-Service Keys (/v1/self/*)
	r.Route("/v1/self", func(self chi.Router) {
		self.Use(s.preAuthInvalidLimiter.middleware)
		self.Use(auth.SelfServiceMiddleware(s.authSvc))
		self.Use(observabilityIdentityMiddleware)
		self.Get("/keys", s.handleSelfListKeys)
		self.Post("/keys", s.handleSelfCreateKey)
		self.Delete("/keys/{keyID}", s.handleSelfRevokeKey)
		self.Post("/keys/{keyID}/rotate", s.handleSelfRotateKey)
	})

	// Unversioned and protocol-specific aliases for SDK compatibility
	r.Group(func(unv chi.Router) {
		unv.Use(s.preAuthInvalidLimiter.middleware)
		unv.Use(auth.DataPlaneMiddleware(s.authSvc, s.rbac))
		unv.Use(observabilityIdentityMiddleware)
		s.registerCoreInferenceRoutes(unv)
	})

	// OpenAI Direct Wire Spec (/openai/v1/*)
	r.Route("/openai/v1", func(oai chi.Router) {
		oai.Use(s.preAuthInvalidLimiter.middleware)
		oai.Use(auth.DataPlaneMiddleware(s.authSvc, s.rbac))
		oai.Use(observabilityIdentityMiddleware)
		oai.Post("/responses", s.handleResponses)
		oai.Get("/realtime", s.handleRealtimeWebSocket)
	})

	// Anthropic Native Ingress Spec (/anthropic/v1/*)
	r.Route("/anthropic/v1", func(ant chi.Router) {
		ant.Use(s.preAuthInvalidLimiter.middleware)
		ant.Use(auth.DataPlaneMiddleware(s.authSvc, s.rbac))
		ant.Use(observabilityIdentityMiddleware)
		ant.Post("/messages", s.handleAnthropicMessages)
		ant.Post("/messages/count_tokens", s.handleAnthropicCountTokens)
	})
}

func (s *GatewayServer) registerCoreInferenceRoutes(grp chi.Router) {
	grp.Post("/chat/completions", s.handleChatCompletions)
	grp.Post("/completions", s.handleLegacyCompletions)
	grp.Post("/embeddings", s.handleEmbeddings)
	grp.Get("/models", s.handleListModels)
	grp.Post("/moderations", s.handleModerations)
	grp.Post("/messages", s.handleAnthropicMessages)
	grp.Post("/tokenize", s.handleTokenize)
	grp.Post("/audio/transcriptions", s.handleAudioTranscriptions)
	grp.Post("/audio/translations", s.handleAudioTranslations)
	grp.Post("/audio/speech", s.handleAudioSpeech)
	grp.Post("/images/generations", s.handleImageGenerations)
	grp.Post("/images/edits", s.handleImageEdits)
	grp.Post("/images/variations", s.handleImageVariations)

	// Files
	grp.Post("/files", s.handleUploadFile)
	grp.Get("/files", s.handleListFiles)
	grp.Get("/files/{file_id}", s.handleGetFile)
	grp.Get("/files/{file_id}/content", s.handleGetFileContent)
	grp.Delete("/files/{file_id}", s.handleDeleteFile)

	// Batches
	grp.Post("/batches", s.handleCreateBatch)
	grp.Get("/batches", s.handleListBatches)
	grp.Get("/batches/{batch_id}", s.handleGetBatch)
	grp.Post("/batches/{batch_id}/cancel", s.handleCancelBatch)

	// Responses API & Realtime WebSocket
	grp.Post("/responses", s.handleResponses)
	grp.Get("/realtime", s.handleRealtimeWebSocket)
}

func (s *GatewayServer) registerMCPRoutes(r chi.Router) {
	if !s.cfg.MCP.Enabled {
		return
	}
	if s.cfg.MCP.SubscriptionsListenActive {
		r.With(s.preAuthInvalidLimiter.middleware, auth.DataPlaneMiddleware(s.authSvc, s.rbac), observabilityIdentityMiddleware).Get("/mcp/subscriptions/listen", s.handleMCPSubscriptionsListen)
	}
	r.With(s.preAuthInvalidLimiter.middleware, auth.DataPlaneMiddleware(s.authSvc, s.rbac), observabilityIdentityMiddleware).Post("/mcp", s.handleMCPVirtualHub)
	r.Route("/mcp", func(mcpRouter chi.Router) {
		mcpRouter.Use(s.preAuthInvalidLimiter.middleware)
		mcpRouter.Use(auth.DataPlaneMiddleware(s.authSvc, s.rbac))
		mcpRouter.Use(observabilityIdentityMiddleware)
		mcpRouter.Post("/", s.handleMCPVirtualHub)
		mcpRouter.Post("/{serverSlug}", s.handleMCPScopedServer)
		mcpRouter.Post("/toolsets/{toolsetSlug}", s.handleMCPToolset)
	})

	restBridge := mcp.NewRESTBridge(s.mcpHub)
	r.Route("/mcp-rest", func(restRouter chi.Router) {
		restRouter.Use(s.preAuthInvalidLimiter.middleware)
		restRouter.Use(auth.DataPlaneMiddleware(s.authSvc, s.rbac))
		restRouter.Use(observabilityIdentityMiddleware)
		restRouter.Get("/tools/list", restBridge.HandleListTools)
		restRouter.Post("/tools/call", restBridge.HandleCallTool)
	})

	r.Route("/v1/goroute/mcp", func(regRouter chi.Router) {
		regRouter.Use(s.preAuthInvalidLimiter.middleware)
		regRouter.Use(auth.DataPlaneMiddleware(s.authSvc, s.rbac))
		regRouter.Use(observabilityIdentityMiddleware)
		regRouter.Get("/registry", s.handleMCPRegistryFeed)
	})
}

func (s *GatewayServer) registerA2AAndSCIMRoutes(r chi.Router) {
	if s.cfg.A2A.Enabled {
		// Well-known Agent Card discovery
		r.Get("/.well-known/agent-card.json", s.handleA2AWellKnownCard)
		if s.cfg.A2A.AllowLegacyCardDiscovery {
			// Pre-v1 A2A discovery path, opt-in only.
			r.Get("/.well-known/agent.json", s.handleA2AWellKnownCard)
		}

		r.Route("/a2a/v1/agents/{agentSlug}", func(a2aRouter chi.Router) {
			a2aRouter.Use(s.preAuthInvalidLimiter.middleware)
			a2aRouter.Use(auth.DataPlaneMiddleware(s.authSvc, s.rbac))
			a2aRouter.Use(observabilityIdentityMiddleware)
			if s.cfg.A2A.EnableJSONRPC {
				a2aRouter.Post("/", s.handleA2AAgentMessage)
			}
			if s.cfg.A2A.EnableHTTPJSON {
				a2aRouter.Post("/message:send", s.handleA2ASendMessageHTTP)
				a2aRouter.Post("/message:stream", s.handleA2AStreamMessageHTTP)
				a2aRouter.Get("/tasks", s.handleA2AListTasks)
				a2aRouter.Get("/tasks/{taskID}", s.handleA2AGetTask)
				a2aRouter.Post("/tasks/{taskID}:cancel", s.handleA2ACancelTask)
				a2aRouter.Get("/tasks/{taskID}:subscribe", s.handleA2ASubscribeTask)
				if s.cfg.A2A.EnableSubscribePostCompat {
					a2aRouter.Post("/tasks/{taskID}:subscribe", s.handleA2ASubscribeTask)
				}
			}
		})
	}

	// SCIM v2 Provisioning (/scim/v2/*)
	r.Route("/scim/v2", func(scim chi.Router) {
		scim.Use(s.preAuthInvalidLimiter.middleware)
		scim.Use(s.scimAuthMiddleware)
		scim.Get("/Users", s.handleSCIMListUsers)
		scim.Post("/Users", s.handleSCIMCreateUser)
		scim.Get("/Users/{id}", s.handleSCIMGetUser)
		scim.Put("/Users/{id}", s.handleSCIMReplaceUser)
		scim.Patch("/Users/{id}", s.handleSCIMPatchUser)
		scim.Delete("/Users/{id}", s.handleSCIMDeleteUser)

		scim.Get("/Groups", s.handleSCIMListGroups)
		scim.Post("/Groups", s.handleSCIMCreateGroup)
		scim.Get("/Groups/{id}", s.handleSCIMGetGroup)
		scim.Put("/Groups/{id}", s.handleSCIMReplaceGroup)
		scim.Patch("/Groups/{id}", s.handleSCIMPatchGroup)
		scim.Delete("/Groups/{id}", s.handleSCIMDeleteGroup)
	})
}

func (s *GatewayServer) registerAdminRoutes(r chi.Router) {
	r.Route("/admin/v1", func(adm chi.Router) {
		adm.Use(s.preAuthInvalidLimiter.middleware)
		adm.Use(auth.AdminControlPlaneMiddleware(s.authSvc))
		adm.Use(observabilityIdentityMiddleware)
		adm.Use(adminStrictJSONModeMiddleware(s.cfg.Server.AdminStrictJSON))

		// Organizations, 4-Layer Policies & Security Guardrails
		adm.Post("/organizations", s.handleAdminCreateOrg)
		adm.Get("/organizations", s.handleAdminListOrgs)
		adm.Put("/organizations/{orgID}", s.handleAdminUpdateOrg)
		adm.Post("/organizations/{orgID}/subscriptions", s.handleAdminSetOrgSubscription)
		adm.Get("/organizations/{orgID}/subscriptions", s.handleAdminGetOrgSubscriptions)
		adm.Post("/organizations/{orgID}/models", s.handleAdminSetOrgModelPolicy)
		adm.Get("/organizations/{orgID}/models", s.handleAdminGetOrgModelPolicies)
		adm.Post("/organizations/{orgID}/guardrails", s.handleAdminSetGuardrailPolicy)
		adm.Get("/organizations/{orgID}/guardrails", s.handleAdminGetGuardrailPolicy)
		adm.Post("/organizations/{orgID}/guardrails/simulate", s.handleAdminSimulateGuardrails)

		// External Guardrail Definitions
		adm.Post("/organizations/{orgID}/guardrail-definitions", s.handleAdminCreateGuardrailDefinition)
		adm.Get("/organizations/{orgID}/guardrail-definitions", s.handleAdminListGuardrailDefinitions)
		adm.Get("/guardrail-definitions/{guardrailID}", s.handleAdminGetGuardrailDefinition)
		adm.Put("/guardrail-definitions/{guardrailID}", s.handleAdminUpdateGuardrailDefinition)
		adm.Delete("/guardrail-definitions/{guardrailID}", s.handleAdminDeleteGuardrailDefinition)

		// Teams, Memberships, Projects & Users
		adm.Post("/teams", s.handleAdminCreateTeam)
		adm.Get("/teams", s.handleAdminListTeams)
		adm.Put("/teams/{teamID}", s.handleAdminUpdateTeam)
		adm.Delete("/teams/{teamID}", s.handleAdminDeleteTeam)
		adm.Post("/teams/{teamID}/members", s.handleAdminUpsertTeamMember)
		adm.Post("/teams/{teamID}/members/bulk", s.handleAdminBulkTeamMembers)
		adm.Get("/teams/{teamID}/members", s.handleAdminListTeamMembers)
		adm.Post("/teams/{teamID}/members/{userID}/reset-spend", s.handleAdminResetTeamMemberSpend)
		adm.Delete("/teams/{teamID}/members/{userID}", s.handleAdminDeleteTeamMember)
		adm.Post("/projects", s.handleAdminCreateProject)
		adm.Get("/projects", s.handleAdminListProjects)
		adm.Put("/projects/{projectID}", s.handleAdminUpdateProject)
		adm.Delete("/projects/{projectID}", s.handleAdminDeleteProject)
		adm.Post("/users", s.handleAdminCreateUser)
		adm.Get("/users", s.handleAdminListUsers)
		adm.Put("/users/{userID}", s.handleAdminUpdateUser)
		adm.Delete("/users/{userID}", s.handleAdminDeleteUser)

		// Virtual API Keys & JWT Claim-to-Key Mappings
		adm.Post("/keys", s.handleAdminIssueKey)
		adm.Get("/keys", s.handleAdminListKeys)
		adm.Post("/keys/bulk-update", s.handleAdminBulkUpdateKeys)
		adm.Get("/keys/{keyID}", s.handleAdminGetKey)
		adm.Put("/keys/{keyID}", s.handleAdminUpdateKey)
		adm.Post("/keys/{keyID}/rotate", s.handleAdminRotateKey)
		adm.Post("/keys/{keyID}/block", s.handleAdminBlockKey)
		adm.Post("/keys/{keyID}/unblock", s.handleAdminUnblockKey)
		adm.Post("/keys/{keyID}/reset-spend", s.handleAdminResetKeySpend)
		adm.Post("/keys/{keyID}/revoke", s.handleAdminRevokeKey)
		adm.Delete("/keys/{keyID}", s.handleAdminRevokeKey)
		adm.Post("/jwt-mappings", s.handleAdminCreateJWTMapping)
		adm.Get("/jwt-mappings", s.handleAdminListJWTMappings)
		adm.Delete("/jwt-mappings/{id}", s.handleAdminDeleteJWTMapping)
		adm.Post("/access-group-rules", s.handleAdminCreateAccessGroupRule)
		adm.Get("/access-group-rules", s.handleAdminListAccessGroupRules)
		adm.Delete("/access-group-rules/{id}", s.handleAdminDeleteAccessGroupRule)

		// Provider Credentials Vault & Lifecycle (Rotation & Live Validation)
		adm.Post("/credentials", s.handleAdminCreateCredential)
		adm.Get("/credentials", s.handleAdminListCredentials)
		adm.Post("/credentials/validate", s.handleAdminPreflightValidateCredential)
		adm.Post("/credentials/{credID}/rotate", s.handleAdminRotateCredential)
		adm.Post("/credentials/{credID}/validate", s.handleAdminValidateCredential)

		// Model Groups & Deployments
		adm.Post("/model-groups", s.handleAdminCreateModelGroup)
		adm.Get("/model-groups", s.handleAdminListModelGroups)
		adm.Get("/model-groups/{groupID}", s.handleAdminGetModelGroup)
		adm.Put("/model-groups/{groupID}", s.handleAdminUpdateModelGroup)
		adm.Delete("/model-groups/{groupID}", s.handleAdminDeleteModelGroup)
		adm.Post("/deployments", s.handleAdminCreateDeployment)
		adm.Get("/deployments", s.handleAdminListDeployments)
		adm.Get("/deployments/{depID}", s.handleAdminGetDeployment)
		adm.Patch("/deployments/{depID}", s.handleAdminPatchDeployment)
		adm.Delete("/deployments/{depID}", s.handleAdminDeleteDeployment)
		adm.Post("/deployments/{depID}/ptu-shares", s.handleAdminUpsertDeploymentPTUShare)
		adm.Get("/deployments/{depID}/ptu-shares", s.handleAdminListDeploymentPTUShares)
		adm.Delete("/deployments/{depID}/ptu-shares/{teamID}", s.handleAdminDeleteDeploymentPTUShare)
		adm.Post("/priority-classes", s.handleAdminUpsertPriorityClass)
		adm.Get("/priority-classes", s.handleAdminListPriorityClasses)

		// Automated Model Discovery, Global Catalogue & Versioned Model Pricing
		adm.Get("/catalogue", s.handleAdminListCatalogue)
		adm.Post("/catalogue/sync", s.handleAdminTriggerDiscoverySync)
		adm.Post("/catalogue/import", s.handleAdminImportCatalogue)
		adm.Post("/catalogue/models", s.handleAdminCreateCatalogueModel)
		adm.Put("/catalogue/models/{id}", s.handleAdminUpdateCatalogueModel)
		adm.Delete("/catalogue/models/{id}", s.handleAdminDeleteCatalogueModel)
		adm.Get("/catalogue/stale", s.handleAdminListStaleCatalogueModels)
		adm.Post("/catalogue/pricing", s.handleAdminUpdateModelPricing)
		adm.Get("/catalogue/pricing", s.handleAdminListModelPricingHistory)

		// Observability Telemetry, Active Deployment Health Monitoring & Cache Invalidation
		adm.Get("/observability/metrics", s.handleAdminObservabilityMetrics)
		adm.Get("/health/deployments", s.handleAdminListDeploymentHealth)
		adm.Post("/health/probe", s.handleAdminProbeDeployments)
		adm.Post("/cache/invalidate", s.handleAdminInvalidateCache)

		// FinOps Spend, Quotas, Multi-Window Budgets & Governance Audit Logs
		adm.Put("/quotas", s.handleAdminUpsertQuotaPolicy)
		adm.Get("/quotas", s.handleAdminListQuotaPolicies)
		adm.Delete("/quotas/{policyID}", s.handleAdminDeleteQuotaPolicy)
		adm.Put("/budget-windows", s.handleAdminUpsertBudgetWindow)
		adm.Get("/budget-windows", s.handleAdminListBudgetWindows)
		adm.Post("/end-users", s.handleAdminUpsertEndUser)
		adm.Put("/end-users", s.handleAdminUpsertEndUser)
		adm.Get("/end-users", s.handleAdminListEndUsers)
		adm.Get("/end-users/{id}", s.handleAdminGetEndUser)
		adm.Delete("/end-users/{id}", s.handleAdminDeleteEndUser)
		adm.Post("/tags", s.handleAdminUpsertTag)
		adm.Put("/tags", s.handleAdminUpsertTag)
		adm.Get("/tags", s.handleAdminListTags)
		adm.Get("/tags/{id}", s.handleAdminGetTag)
		adm.Delete("/tags/{id}", s.handleAdminDeleteTag)
		adm.Post("/model-access-groups", s.handleAdminUpsertModelAccessGroup)
		adm.Put("/model-access-groups", s.handleAdminUpsertModelAccessGroup)
		adm.Get("/model-access-groups", s.handleAdminListModelAccessGroups)
		adm.Get("/model-access-groups/{id}", s.handleAdminGetModelAccessGroup)
		adm.Delete("/model-access-groups/{id}", s.handleAdminDeleteModelAccessGroup)
		adm.Post("/model-access-groups/{id}/members", s.handleAdminAddModelAccessGroupMember)
		adm.Get("/model-access-groups/{id}/members", s.handleAdminListModelAccessGroupMembers)
		adm.Delete("/model-access-groups/{id}/members/{memberID}", s.handleAdminRemoveModelAccessGroupMember)
		// Unified Access Groups alias (Models + MCP Servers + MCP Tools + A2A Agents)
		adm.Post("/access-groups", s.handleAdminUpsertModelAccessGroup)
		adm.Put("/access-groups", s.handleAdminUpsertModelAccessGroup)
		adm.Get("/access-groups", s.handleAdminListModelAccessGroups)
		adm.Get("/access-groups/{id}", s.handleAdminGetModelAccessGroup)
		adm.Delete("/access-groups/{id}", s.handleAdminDeleteModelAccessGroup)
		adm.Post("/access-groups/{id}/members", s.handleAdminAddModelAccessGroupMember)
		adm.Get("/access-groups/{id}/members", s.handleAdminListModelAccessGroupMembers)
		adm.Delete("/access-groups/{id}/members/{memberID}", s.handleAdminRemoveModelAccessGroupMember)
		adm.Post("/keys/{keyID}/temp-budget", s.handleAdminSetKeyTempBudget)
		adm.Get("/spend/summary", s.handleAdminSpendSummary)
		adm.Get("/spend/logs", s.handleAdminSpendLogs)
		adm.Get("/audit/logs", s.handleAdminAuditLogs)
		adm.Get("/config", s.handleAdminGetConfig)
		adm.Post("/security/rotate-kek", s.handleAdminRotateKEK)

		// MCP Enterprise Management: Spec Switching, Servers, Toolsets, Tools, Tool Sync & BYOK Credentials
		adm.Get("/mcp/spec", s.handleAdminGetMCPSpec)
		adm.Put("/mcp/spec", s.handleAdminUpdateMCPSpec)
		adm.Post("/mcp/servers", s.handleAdminCreateMCPServer)
		adm.Put("/mcp/servers/{serverID}", s.handleAdminUpdateMCPServer)
		adm.Get("/mcp/servers", s.handleAdminListMCPServers)
		adm.Post("/mcp/servers/{serverID}/sync", s.handleAdminSyncMCPServer)
		adm.Post("/mcp/toolsets", s.handleAdminCreateMCPToolset)
		adm.Get("/mcp/toolsets", s.handleAdminListMCPToolsets)
		adm.Get("/mcp/tools", s.handleAdminListMCPTools)
		adm.Post("/mcp/credentials", s.handleAdminSetMCPUserCredential)

		// A2A Enterprise Management: Agents, Kill-Switch, Push Notification Configs
		adm.Post("/a2a/agents", s.handleAdminCreateA2AAgent)
		adm.Get("/a2a/agents", s.handleAdminListA2AAgents)
		adm.Get("/a2a/agents/{id}", s.handleAdminGetA2AAgent)
		adm.Post("/a2a/agents/{id}/kill-switch", s.handleAdminSetA2AKillSwitch)
		adm.Post("/a2a/push-configs", s.handleAdminSetA2APushConfig)
	})
}

// Handler returns the root HTTP router configured with security, auth, and API middleware.
func (s *GatewayServer) Handler() http.Handler {
	return s.withDefaultWriteDeadline(s.router)
}

func (s *GatewayServer) persistSpendEvent(w http.ResponseWriter, r *http.Request, ev domain.SpendEvent) bool {
	if s.spendWorker == nil {
		return true
	}
	ev = s.enrichSpendEvent(r.Context(), ev)
	if err := s.spendWorker.Record(r.Context(), ev); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{StatusCode: http.StatusServiceUnavailable, Type: domain.ErrorTypeServer, Code: "spend_persistence_unavailable", Message: "unable to persist request accounting"})
		return false
	}
	return true
}

func (s *GatewayServer) enrichSpendEvent(ctx context.Context, ev domain.SpendEvent) domain.SpendEvent {
	ev = enrichSpendEventFromContext(ctx, ev)
	if ev.DeploymentBudgetResetPeriod == "" && ev.DeploymentID != "" && s.depBudgets != nil {
		ev.DeploymentBudgetResetPeriod = s.depBudgets.PeriodForDeployment(ev.DeploymentID)
	}
	return ev
}

// Limiter returns the server's rate and budget Limiter.
func (s *GatewayServer) Limiter() *ratelimit.Limiter {
	return s.limiter
}

// Collector returns the server's telemetry Collector.
func (s *GatewayServer) Collector() *observability.Collector {
	return s.collector
}

// TelemetryRuntime returns the unified 3-signal OpenTelemetry runtime.
func (s *GatewayServer) TelemetryRuntime() *observability.TelemetryRuntime {
	return s.telemetry
}

// HealthMonitor returns the background active health monitor.
func (s *GatewayServer) HealthMonitor() *health.Monitor {
	return s.healthMon
}

// Reliability returns the Stage 2 ReliabilityManager.
func (s *GatewayServer) Reliability() *router.ReliabilityManager {
	return s.reliability
}

// ReliabilityManager returns the server's ReliabilityManager for SDK integration.
func (s *GatewayServer) ReliabilityManager() *router.ReliabilityManager {
	if s == nil {
		return nil
	}
	return s.reliability
}

// IntelligentRouter returns the server's IntelligentRouter for SDK integration.
func (s *GatewayServer) IntelligentRouter() *router.IntelligentRouter {
	if s == nil {
		return nil
	}
	return s.intelligentRouter
}

// AddRoutingPlugin appends a Stage 2 RoutingPlugin to the server's ReliabilityManager.
func (s *GatewayServer) AddRoutingPlugin(p router.RoutingPlugin) {
	if s != nil && s.reliability != nil {
		s.reliability.AddRoutingPlugin(p)
	}
}

// RegisterPreRouter registers a Stage 1 PreRouter on the server's IntelligentRouter.
func (s *GatewayServer) RegisterPreRouter(pr router.PreRouter) {
	if s != nil && s.intelligentRouter != nil {
		s.intelligentRouter.RegisterPreRouter(pr)
	}
}

// MCPHub returns the server's Model Context Protocol Hub.
func (s *GatewayServer) MCPHub() *mcp.Hub {
	return s.mcpHub
}

// A2ARouter returns the Agent-to-Agent router service.
func (s *GatewayServer) A2ARouter() *a2a.RouterService {
	return s.a2aRouter
}

// AuthService returns the virtual-key and identity authentication Service.
func (s *GatewayServer) AuthService() *auth.Service {
	return s.authSvc
}

// SessionManager returns the operator UI and CLI session manager.
func (s *GatewayServer) SessionManager() *auth.SessionManager {
	return s.sessionMgr
}

// SSOProviderManager returns the configured OIDC SSO provider manager, or nil when receiver is nil.
func (s *GatewayServer) SSOProviderManager() *auth.SSOProviderManager {
	if s == nil {
		return nil
	}
	return s.ssoMgr
}

// SSOStateStore returns the transient OIDC PKCE/state store, or nil when receiver is nil.
func (s *GatewayServer) SSOStateStore() *auth.SSOStateStore {
	if s == nil {
		return nil
	}
	return s.ssoStateStore
}

// CLILoginStore returns the CLI device/PKCE login session store, or nil when receiver is nil.
func (s *GatewayServer) CLILoginStore() *auth.CLILoginStore {
	if s == nil {
		return nil
	}
	return s.cliLoginStore
}

// AuthResolver returns the federated JWT/introspection/proxy auth resolver.
func (s *GatewayServer) AuthResolver() *auth.Resolver {
	return s.authResolver
}

// KeyRotationManager returns the scheduled virtual-key rotation manager, or nil when receiver is nil.
func (s *GatewayServer) KeyRotationManager() *auth.KeyRotationManager {
	if s == nil {
		return nil
	}
	return s.keyRotation
}

// SetKeyRotationSecretSink registers an in-process sink that receives newly minted secrets
// produced by background scheduled virtual key rotations.
func (s *GatewayServer) SetKeyRotationSecretSink(sink auth.KeySecretSink) {
	if s == nil || s.keyRotation == nil {
		return
	}
	s.keyRotation.SetSecretSink(sink)
}

// SetCustomAuthorizer attaches a post-authentication Authorizer (chained with any configured
// external Webhook/OPA authorizer) evaluated across inference, MCP, A2A, and Control Plane routes.
func (s *GatewayServer) SetCustomAuthorizer(authorizer auth.Authorizer) {
	if s == nil {
		return
	}
	effective := auth.NewChainAuthorizer(s.externalAuthorizer, authorizer)
	s.customAuthorizer = effective
	if s.mcpHub != nil {
		s.mcpHub.SetCustomAuthorizer(effective)
	}
}

func (s *GatewayServer) evaluateCustomAuthorizer(ctx context.Context, req *auth.AuthzRequest) error {
	if s == nil || s.customAuthorizer == nil {
		return nil
	}
	return auth.EvaluateAuthorizer(ctx, s.customAuthorizer, req)
}

func (s *GatewayServer) authorizeInferenceModel(ctx context.Context, idCtx *domain.IdentityContext, model, method, path string) error {
	if err := s.rbac.AuthorizeRequestedModel(ctx, idCtx, model); err != nil {
		return err
	}
	if s.customAuthorizer != nil {
		return s.evaluateCustomAuthorizer(ctx, &auth.AuthzRequest{
			Identity:     idCtx,
			Action:       auth.AuthzActionInference,
			ResourceType: "model",
			ResourceID:   model,
			Model:        model,
			HTTPMethod:   method,
			HTTPPath:     path,
		})
	}
	return nil
}

// RBAC returns the operator and virtual-key RBAC engine.
func (s *GatewayServer) RBAC() *auth.RBACEngine {
	return s.rbac
}

// StartWorkers starts background daemons (Async Spend Batch Writer, Key Rotation Manager, Automated Model Discovery, Active Health Monitor, A2A Stream Publisher & Outbox Worker).
func (s *GatewayServer) StartWorkers(ctx context.Context) {
	workersCtx, cancelWorkers := context.WithCancel(ctx)
	s.workersMu.Lock()
	if s.workersClosed {
		s.workersMu.Unlock()
		cancelWorkers()
		return
	}
	if s.workersCancel != nil {
		s.workersCancel()
	}
	s.workersCancel = cancelWorkers
	s.workersCtx = workersCtx
	s.workersStarted = true
	ctx = workersCtx
	s.workersWG.Go(func() {
		s.runLedgerRetentionPruner(ctx)
	})
	s.workersWG.Go(func() {
		s.streamAccountingRecoveryLoop(ctx)
	})
	if s.semanticPreRouter != nil {
		s.workersWG.Go(func() {
			s.warmupSemanticPreRouter(ctx)
		})
	}
	s.workersMu.Unlock()
	s.authSvc.StartInvalidationListener(ctx)
	if s.keyRotation != nil {
		s.keyRotation.Start(ctx)
	}
	if s.keyExpiryAlerts != nil {
		s.keyExpiryAlerts.Start(ctx)
	}
	if s.kekCoordinator != nil {
		s.kekCoordinator.Start(ctx)
	}
	if s.limiter != nil {
		s.limiter.StartQuotaRecovery(ctx)
	}
	s.spendWorker.Start(ctx)
	if s.cfg.Health.IsProbeEnabled() {
		s.healthMon.Start(ctx)
	}
	if s.reliability != nil {
		s.reliability.StartMapEviction(ctx)
	}
	if s.cfg.Discovery.Enabled {
		s.discovery.Start(ctx)
	}
	if s.intelligentRouter != nil {
		if b := s.intelligentRouter.Bandit(); b != nil {
			b.Start(ctx)
		}
	}
	if s.cfg.A2A.Enabled && s.a2aPublisher != nil {
		s.a2aPublisher.Start(ctx)
	}
	if s.cfg.A2A.Enabled && s.a2aOutboxWorker != nil {
		s.a2aOutboxWorker.Start(ctx)
	}
	if s.batchesSvc != nil {
		s.batchesSvc.StartWorkers(ctx)
	}
}

func (s *GatewayServer) warmupSemanticPreRouter(ctx context.Context) {
	if s == nil || s.semanticPreRouter == nil || s.repo == nil || s.intelligentRouter == nil || s.cfg == nil {
		return
	}
	semCfg := s.cfg.Router.SemanticRouter
	if !semCfg.Enabled || strings.TrimSpace(semCfg.EmbeddingModel) == "" || len(semCfg.Routes) == 0 {
		return
	}
	orgs, err := s.repo.ListOrganizations(ctx)
	if err != nil {
		return
	}
	timeout := semCfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	for _, org := range orgs {
		if org == nil || !org.IsActive || org.ID == "" {
			continue
		}
		if _, already := s.semanticWarmed.Load(org.ID); already {
			continue
		}
		mg, err := s.intelligentRouter.ResolveExplicitModel(ctx, org.ID, semCfg.EmbeddingModel)
		if err != nil || mg == nil {
			continue
		}
		deps, err := s.repo.ListDeploymentsByGroup(ctx, mg.ID)
		if err != nil || len(deps) == 0 {
			continue
		}
		warmCtx, cancel := context.WithTimeout(ctx, timeout)
		warmErr := s.semanticPreRouter.Warmup(warmCtx, org.ID)
		cancel()
		if warmErr == nil {
			s.semanticWarmed.Store(org.ID, true)
		} else {
			logger.WarnContext(ctx, "Semantic pre-router warmup failed; failing open to default alias",
				slog.String("component", "router"),
				slog.String("org_id", org.ID),
				slog.String("error", warmErr.Error()),
			)
		}
	}
}

func (s *GatewayServer) stopAuxiliaryWorkers(ctx context.Context) {
	if s.keyRotation != nil {
		s.keyRotation.Stop()
	}
	if s.keyExpiryAlerts != nil {
		s.keyExpiryAlerts.Stop()
	}
	if s.kekCoordinator != nil {
		s.kekCoordinator.Stop()
	}
	s.authSvc.StopInvalidationListener()
	if s.a2aPublisher != nil {
		s.a2aPublisher.Stop()
	}
	if s.a2aOutboxWorker != nil {
		s.a2aOutboxWorker.Stop()
	}
	if s.batchesSvc != nil {
		s.batchesSvc.Shutdown(ctx)
	}
	if s.intelligentRouter != nil {
		if b := s.intelligentRouter.Bandit(); b != nil {
			b.Stop()
		}
	}
	if s.affinityStore != nil {
		_ = s.affinityStore.Wait(ctx)
	}
}

func (s *GatewayServer) waitWorkers(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		s.workersWG.Wait()
		close(done)
	}()
	if ctx == nil {
		<-done
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Shutdown cancels background warmup/work, drains bounded workers, and returns
// any caller-context or worker-shutdown failure. Shutdown is idempotent.
//
// Drain ordering guarantees upstream producers finish before downstream sinks
// and clients close: WaitHedgeDrains -> reliability.Close -> waitWorkers ->
// spendWorker.Stop -> softBudgetNotifier.Wait -> auditSIEMSink.Close ->
// telemetry.Shutdown -> ownedCacheRedis.Close.
func (s *GatewayServer) Shutdown(ctx context.Context) error {
	s.shutdownMu.Lock()
	defer s.shutdownMu.Unlock()
	if s.shutdownDone {
		return nil
	}
	s.shutdownDone = true
	if s.lifecycleCancel != nil {
		s.lifecycleCancel()
	}
	s.workersMu.Lock()
	s.workersClosed = true
	cancelWorkers := s.workersCancel
	workersStarted := s.workersStarted
	s.workersMu.Unlock()
	if cancelWorkers != nil {
		cancelWorkers()
	}
	s.stopAuxiliaryWorkers(ctx)
	if s.reliability != nil {
		_ = s.reliability.WaitHedgeDrains(ctx)
		s.reliability.Close()
	}
	s.healthMon.Stop()
	s.discovery.Stop()
	if s.limiter != nil {
		if err := s.limiter.StopQuotaRecovery(ctx); err != nil {
			logger.WarnContext(ctx, "Quota recovery shutdown incomplete", slog.String("error", err.Error()))
		}
	}
	if workersStarted {
		_ = s.waitWorkers(ctx)
	}
	shutdownErr := s.spendWorker.Stop(ctx)
	if s.softBudgetNotifier != nil {
		_ = s.softBudgetNotifier.Wait(ctx)
	}
	if s.auditSIEMSink != nil {
		logAuditPersistenceError(ctx, s.auditSIEMSink.Close(ctx))
	}
	if s.telemetry != nil {
		if s.telemetry.LogHandler() != nil {
			logger.SetOTLPHandler(nil)
		}
		_ = s.telemetry.Shutdown(ctx)
	}
	if s.ownedCacheRedis != nil {
		_ = s.ownedCacheRedis.Close()
	}
	if shutdownErr != nil {
		return shutdownErr
	}
	if ctx != nil {
		return ctx.Err()
	}
	return nil
}

func parseCIDRList(cidrs []string) []*net.IPNet {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if _, ipNet, err := net.ParseCIDR(trimmed); err == nil {
			nets = append(nets, ipNet)
		}
	}
	return nets
}

func extractRemoteIP(remoteAddr string) net.IP {
	host := strings.TrimSpace(remoteAddr)
	if ip := net.ParseIP(host); ip != nil {
		return ip
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	return net.ParseIP(host)
}

func ipInNets(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// testNet1CIDR is RFC 5737 TEST-NET-1 (192.0.2.0/24), a non-routable documentation
// range also used by Go's httptest.NewRequest as its default RemoteAddr.
var testNet1CIDR = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("192.0.2.0/24")
	return n
}()

func isNonPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if unmapped := ip.To4(); unmapped != nil {
		ip = unmapped
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || testNet1CIDR.Contains(ip)
}

type trustedProxyContextKey struct{}

func isFromTrustedProxy(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(trustedProxyContextKey{}).(bool)
	return v
}

// trustedRealIPMiddleware extracts forwarded client IP headers only for requests originating
// from configured trusted proxy CIDRs so untrusted callers cannot spoof X-Forwarded-For or X-Forwarded-Proto.
func trustedRealIPMiddleware(trustedProxyCIDRs []string, trustedRealIPHeader string) func(http.Handler) http.Handler {
	trustedNets := parseCIDRList(trustedProxyCIDRs)
	realIPHeader := strings.TrimSpace(trustedRealIPHeader)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(trustedNets) > 0 && ipInNets(extractRemoteIP(r.RemoteAddr), trustedNets) {
				r = r.WithContext(context.WithValue(r.Context(), trustedProxyContextKey{}, true))
				if realIP := extractTrustedForwardedIP(r, trustedNets, realIPHeader); realIP != nil {
					r.RemoteAddr = realIP.String()
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func extractTrustedForwardedIP(r *http.Request, trustedNets []*net.IPNet, trustedRealIPHeader string) net.IP {
	var realIPValues []string
	if header := strings.TrimSpace(trustedRealIPHeader); header != "" {
		realIPValues = r.Header.Values(header)
	}
	return resolveTrustedForwardedIP(realIPValues, r.Header.Values("X-Forwarded-For"), trustedNets)
}

// resolveTrustedForwardedIP extracts the originating client IP from trusted proxy headers.
// When realIPValues is non-empty (only populated when server.trusted_real_ip_header is explicitly configured),
// the rightmost non-empty real-IP header value is used. Otherwise, X-Forwarded-For entries across all header
// lines are walked right-to-left, skipping trusted proxy CIDRs and returning the first untrusted client IP.
// Malformed tokens stop the right-to-left walk so attacker-injected leftmost entries are never trusted.
func resolveTrustedForwardedIP(realIPValues, xffValues []string, trustedNets []*net.IPNet) net.IP {
	for _, rawVal := range slices.Backward(realIPValues) {
		candidate := strings.TrimSpace(rawVal)
		if candidate == "" {
			continue
		}
		return net.ParseIP(candidate)
	}
	var hops []string
	for _, raw := range xffValues {
		for part := range strings.SplitSeq(raw, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				hops = append(hops, trimmed)
			}
		}
	}
	var lastTrusted net.IP
	for _, hop := range slices.Backward(hops) {
		ip := net.ParseIP(hop)
		if ip == nil {
			return lastTrusted
		}
		if !ipInNets(ip, trustedNets) {
			return ip
		}
		lastTrusted = ip
	}
	return lastTrusted
}

// inboundCallerMiddleware enforces config.Security.Network.InboundCaller policies.
func inboundCallerMiddleware(cfg config.InboundCallerConfig) func(http.Handler) http.Handler {
	allowedNets := parseCIDRList(cfg.AllowedClientCIDRs)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := extractRemoteIP(r.RemoteAddr)
			if len(allowedNets) > 0 {
				if !ipInNets(ip, allowedNets) {
					httpx.WriteHTTPError(w, &domain.GatewayError{
						StatusCode: http.StatusForbidden,
						Type:       domain.ErrorTypePermission,
						Code:       "caller_ip_not_allowed",
						Message:    "Client IP is not in allowed_client_cidrs",
					})
					return
				}
				next.ServeHTTP(w, r)
				return
			}
			if !cfg.ExposeOnPublicInternet && strings.TrimSpace(r.RemoteAddr) != "" && !isNonPublicIP(ip) {
				httpx.WriteHTTPError(w, &domain.GatewayError{
					StatusCode: http.StatusForbidden,
					Type:       domain.ErrorTypePermission,
					Code:       "public_internet_disabled",
					Message:    "Gateway is not exposed on the public internet",
				})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func buildOIDCIssuerConfigs(issuers []config.OIDCIssuerConfig, netPolicy *network.Policy) []auth.OIDCIssuerConfig {
	if len(issuers) == 0 {
		return nil
	}
	out := make([]auth.OIDCIssuerConfig, 0, len(issuers))
	for _, iss := range issuers {
		out = append(out, auth.OIDCIssuerConfig{
			Issuer:                    iss.Issuer,
			Audience:                  iss.Audience,
			JWKSURL:                   iss.JWKSURL,
			DiscoveryURL:              iss.DiscoveryURL,
			Algorithms:                iss.Algorithms,
			AllowedEmailDomains:       iss.AllowedEmailDomains,
			AllowUnverifiedEmail:      iss.AllowUnverifiedEmail,
			AllowPrivilegedRoleClaims: iss.AllowPrivilegedRoleClaims,
			ClaimMapping: auth.OIDCClaimMapping{
				UserID:  iss.ClaimMapping.UserID,
				Email:   iss.ClaimMapping.Email,
				OrgID:   iss.ClaimMapping.OrgID,
				TeamIDs: iss.ClaimMapping.TeamIDs,
				Role:    iss.ClaimMapping.Role,
				Groups:  iss.ClaimMapping.Groups,
				EndUser: iss.ClaimMapping.EndUser,
			},
			GroupRoleMappings:   convertGroupRoleMappings(iss.GroupRoleMappings),
			RoleMappingStrategy: iss.RoleMappingStrategy,
			GroupTeamMappings:   iss.GroupTeamMappings,
			AutoRegister:        iss.AutoRegister,
			DefaultOrgID:        iss.DefaultOrgID,
			AllowedOrgIDs:       append([]string(nil), iss.AllowedOrgIDs...),
			AllowOrgClaim:       iss.AllowOrgClaim,
			DefaultTeamID:       iss.DefaultTeamID,
			DefaultRole:         iss.DefaultRole,
			NetworkPolicy:       netPolicy,
		})
	}
	return out
}

func buildSSOProviderConfigs(providers []config.SSOProviderConfig) []auth.SSOProviderConfig {
	if len(providers) == 0 {
		return nil
	}
	out := make([]auth.SSOProviderConfig, 0, len(providers))
	for _, p := range providers {
		out = append(out, auth.SSOProviderConfig{
			ID:                        p.ID,
			Name:                      p.Name,
			Type:                      p.Type,
			DisplayName:               p.DisplayName,
			ClientID:                  config.ResolveEnvValue(p.ClientID),
			ClientSecret:              config.ResolveEnvValue(p.ClientSecret),
			Issuer:                    p.Issuer,
			AuthorizationEndpoint:     p.AuthorizationEndpoint,
			TokenEndpoint:             p.TokenEndpoint,
			JWKSURL:                   p.JWKSURL,
			DiscoveryURL:              p.DiscoveryURL,
			Scopes:                    append([]string(nil), p.Scopes...),
			RedirectURL:               p.RedirectURL,
			AllowedEmailDomains:       append([]string(nil), p.AllowedEmailDomains...),
			AllowUnverifiedEmail:      p.AllowUnverifiedEmail,
			AllowPrivilegedRoleClaims: p.AllowPrivilegedRoleClaims,
			AutoRegister:              p.AutoRegister,
			DefaultOrgID:              p.DefaultOrgID,
			AllowedOrgIDs:             append([]string(nil), p.AllowedOrgIDs...),
			AllowOrgClaim:             p.AllowOrgClaim,
			DefaultTeamID:             p.DefaultTeamID,
			DefaultRole:               p.DefaultRole,
			Algorithms:                append([]string(nil), p.Algorithms...),
			ClaimMapping: auth.OIDCClaimMapping{
				UserID:  p.ClaimMapping.UserID,
				Email:   p.ClaimMapping.Email,
				OrgID:   p.ClaimMapping.OrgID,
				TeamIDs: p.ClaimMapping.TeamIDs,
				Role:    p.ClaimMapping.Role,
				Groups:  p.ClaimMapping.Groups,
				EndUser: p.ClaimMapping.EndUser,
			},
			GroupRoleMappings:   convertGroupRoleMappings(p.GroupRoleMappings),
			RoleMappingStrategy: p.RoleMappingStrategy,
			GroupTeamMappings:   p.GroupTeamMappings,
			SyncRolesOnLogin:    p.SyncRolesOnLogin,
		})
	}
	return out
}

func convertGroupRoleMappings(in []config.GroupRoleMappingRule) []auth.GroupRoleMappingRule {
	if len(in) == 0 {
		return nil
	}
	out := make([]auth.GroupRoleMappingRule, 0, len(in))
	for _, r := range in {
		out = append(out, auth.GroupRoleMappingRule{
			Group: r.Group,
			Role:  r.Role,
		})
	}
	return out
}
