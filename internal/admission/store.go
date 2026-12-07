package admission

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
	"github.com/goroute-ai/ai-gateway-go/internal/ratelimit"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// Store defines the narrow persistence surface required by the admission
// service for catalog pricing, model-group alias traversal, and deployment lookup.
type Store interface {
	ListGlobalModels(ctx context.Context) ([]*domain.GlobalModel, error)
	GetGlobalModel(ctx context.Context, id string) (*domain.GlobalModel, error)
	GetModelGroupByAlias(ctx context.Context, orgID, alias string) (*domain.ModelGroup, error)
	GetModelGroupByID(ctx context.Context, id string) (*domain.ModelGroup, error)
	ListModelGroups(ctx context.Context, orgID string) ([]*domain.ModelGroup, error)
	ListDeploymentsByGroup(ctx context.Context, groupID string) ([]*domain.Deployment, error)
}

// Config captures admission, budget-policy, and session-quota runtime settings.
type Config struct {
	AttestedZeroCostAdmission          string
	BudgetExceededThrottlePct          float64
	ProviderBudgets                    map[string]int64
	DynamicOnUpstream429               bool
	DefaultAgentSessionMaxIterations   int
	DefaultAgentSessionMaxBudgetMicros int64
	DefaultAgentSessionTTLSec          int
	A2AEnabled                         bool
}

// BudgetLookupStats tracks budget estimator index hits, catalog scans,
// alias cache hits, and lease renewal counters for observability.
type BudgetLookupStats struct {
	IndexedLookups     atomic.Uint64
	CatalogScans       atomic.Uint64
	BudgetedChecks     atomic.Uint64
	PricingSummaries   atomic.Uint64
	AliasResolutions   atomic.Uint64
	AliasCacheHits     atomic.Uint64
	LeaseRenewals      atomic.Uint64
	LeaseRenewInterval time.Duration
}

// Dependencies wires narrow storage, limiter, RBAC, FinOps, and runtime hooks
// into the admission Service without depending on GatewayServer or storage.Repository.
type Dependencies struct {
	Store        Store
	Capabilities func() storage.Capabilities
	Limiter      *ratelimit.Limiter
	RBAC         *auth.RBACEngine
	AuthSvc      *auth.Service
	DepBudgets   *router.DeploymentBudgetTracker
	SpendWorker  *finops.SpendWorker
	Collector    *observability.Collector
	Stats        *BudgetLookupStats

	ConfigFunc               func() Config
	NowFunc                  func() time.Time
	IsVirtualPreRouterAlias  func(model string) bool
	HasCustomAuthorizer      func() bool
	EvaluateCustomAuthorizer func(ctx context.Context, req *auth.AuthzRequest) error
	EnrichSpendEvent         func(ctx context.Context, ev domain.SpendEvent) domain.SpendEvent
}

type aliasBudgetCacheEntry struct {
	rev           uint64
	expiresAt     time.Time
	model         *domain.GlobalModel
	sawUnverified bool
	found         bool
}

// Service coordinates budget estimation, quota descriptor compilation,
// reservation/settlement lifecycles, stream accounting, and hedged accounting.
// Service is safe for concurrent use.
type Service struct {
	deps Dependencies

	aliasBudgetMu    sync.RWMutex
	aliasBudgetCache map[string]aliasBudgetCacheEntry
}

// NewService constructs an admission Service from deps.
func NewService(deps Dependencies) *Service {
	if deps.Stats == nil {
		deps.Stats = &BudgetLookupStats{}
	}
	return &Service{
		deps:             deps,
		aliasBudgetCache: make(map[string]aliasBudgetCacheEntry),
	}
}

// Stats returns the service's budget lookup telemetry counters.
func (s *Service) Stats() *BudgetLookupStats {
	if s == nil {
		return nil
	}
	return s.deps.Stats
}

// ClearAliasBudgetCache evicts all cached alias pricing resolutions.
func (s *Service) ClearAliasBudgetCache() {
	if s == nil {
		return
	}
	s.aliasBudgetMu.Lock()
	clear(s.aliasBudgetCache)
	s.aliasBudgetMu.Unlock()
}

func (s *Service) capabilities() storage.Capabilities {
	if s == nil || s.deps.Capabilities == nil {
		return storage.Capabilities{}
	}
	return s.deps.Capabilities()
}

func (s *Service) config() Config {
	if s == nil || s.deps.ConfigFunc == nil {
		return Config{}
	}
	return s.deps.ConfigFunc()
}

func (s *Service) nowUTC() time.Time {
	if s == nil || s.deps.NowFunc == nil {
		return time.Now().UTC()
	}
	return s.deps.NowFunc().UTC()
}

func (s *Service) enrichSpendEvent(ctx context.Context, ev domain.SpendEvent) domain.SpendEvent {
	if s != nil && s.deps.EnrichSpendEvent != nil {
		return s.deps.EnrichSpendEvent(ctx, ev)
	}
	return EnrichSpendEventFromContext(ctx, ev)
}
