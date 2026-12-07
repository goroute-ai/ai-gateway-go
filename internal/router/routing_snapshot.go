package router

import (
	"context"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type snapshotEntry[T any] struct {
	value      T
	expiresAt  time.Time
	generation uint64
}

// routingSnapshot is a revisioned, TTL-capped read-through cache for the hot
// routing path. It stores immutable hydrated values and hands every caller a
// deep copy so request-scoped mutation (circuit probe tokens, sanitization)
// never races across concurrent requests.
type routingSnapshot struct {
	ttl time.Duration

	groupByAliasMu sync.RWMutex
	groupByAlias   map[string]snapshotEntry[*domain.ModelGroup]

	groupByIDMu sync.RWMutex
	groupByID   map[string]snapshotEntry[*domain.ModelGroup]

	groupListMu sync.RWMutex
	groupList   map[string]snapshotEntry[[]*domain.ModelGroup]

	deploymentsMu sync.RWMutex
	deployments   map[string]snapshotEntry[[]*domain.Deployment]

	generation   atomic.Uint64
	revisionFn   func() uint64
	lastRevision atomic.Uint64
	now          func() time.Time
}

func newRoutingSnapshot(repo any, ttl time.Duration) *routingSnapshot {
	if ttl < 0 {
		ttl = 0
	}
	s := &routingSnapshot{
		ttl:          ttl,
		groupByAlias: make(map[string]snapshotEntry[*domain.ModelGroup]),
		groupByID:    make(map[string]snapshotEntry[*domain.ModelGroup]),
		groupList:    make(map[string]snapshotEntry[[]*domain.ModelGroup]),
		deployments:  make(map[string]snapshotEntry[[]*domain.Deployment]),
		now:          time.Now,
	}
	if rp, ok := repo.(storage.RoutingRevisionProvider); ok && rp != nil {
		s.revisionFn = rp.RoutingRevision
	}
	return s
}

func (s *routingSnapshot) enabled() bool {
	return s != nil && s.ttl > 0
}

// currentGeneration reconciles a repository-owned monotonic routing revision
// (when available) with the local generation bumped by cache invalidation.
func (s *routingSnapshot) currentGeneration() uint64 {
	if s == nil {
		return 0
	}
	s.syncRevision()
	return s.generation.Load()
}

func (s *routingSnapshot) syncRevision() {
	if s.revisionFn == nil {
		return
	}
	rev := s.revisionFn()
	for {
		previous := s.lastRevision.Load()
		if rev <= previous {
			return
		}
		if s.lastRevision.CompareAndSwap(previous, rev) {
			s.invalidate()
			return
		}
	}
}

// invalidate drops every cached routing entry. It is called for local admin
// mutations and for cross-replica invalidation events delivered by the
// existing Redis pub/sub + durable replay bus.
func (s *routingSnapshot) invalidate() {
	if s == nil {
		return
	}
	s.generation.Add(1)
	s.groupByAliasMu.Lock()
	s.groupByAlias = make(map[string]snapshotEntry[*domain.ModelGroup])
	s.groupByAliasMu.Unlock()
	s.groupByIDMu.Lock()
	s.groupByID = make(map[string]snapshotEntry[*domain.ModelGroup])
	s.groupByIDMu.Unlock()
	s.groupListMu.Lock()
	s.groupList = make(map[string]snapshotEntry[[]*domain.ModelGroup])
	s.groupListMu.Unlock()
	s.deploymentsMu.Lock()
	s.deployments = make(map[string]snapshotEntry[[]*domain.Deployment])
	s.deploymentsMu.Unlock()
}

func fetchSnapshotEntry[T any](
	s *routingSnapshot,
	mu *sync.RWMutex,
	cache *map[string]snapshotEntry[T],
	key string,
	load func() (T, error),
	clone func(T) T,
) (T, error) {
	if !s.enabled() {
		return load()
	}
	generation := s.currentGeneration()
	startRev := s.lastRevision.Load()
	now := s.now()
	mu.RLock()
	entry, ok := (*cache)[key]
	mu.RUnlock()
	if ok && entry.generation == generation && now.Before(entry.expiresAt) {
		return clone(entry.value), nil
	}
	val, err := load()
	if err != nil {
		var zero T
		return zero, err
	}
	// Reconcile repository revision before acquiring mu.Lock() because
	// syncRevision calls invalidate(), which acquires all four snapshot mutexes
	// and would self-deadlock if invoked while holding mu.
	if s.currentGeneration() == generation {
		mu.Lock()
		if s.generation.Load() == generation && (s.revisionFn == nil || s.revisionFn() == startRev) {
			(*cache)[key] = snapshotEntry[T]{
				value:      clone(val),
				expiresAt:  now.Add(s.ttl),
				generation: generation,
			}
		}
		mu.Unlock()
	}
	return clone(val), nil
}

func (s *routingSnapshot) getModelGroupByAlias(ctx context.Context, repo ModelGroupLookupStore, orgID, alias string) (*domain.ModelGroup, error) {
	return fetchSnapshotEntry(s, &s.groupByAliasMu, &s.groupByAlias, orgID+"\x00"+alias, func() (*domain.ModelGroup, error) {
		return repo.GetModelGroupByAlias(ctx, orgID, alias)
	}, cloneModelGroupForSnapshot)
}

func (s *routingSnapshot) getModelGroupByID(ctx context.Context, repo ModelGroupLookupStore, id string) (*domain.ModelGroup, error) {
	return fetchSnapshotEntry(s, &s.groupByIDMu, &s.groupByID, id, func() (*domain.ModelGroup, error) {
		return repo.GetModelGroupByID(ctx, id)
	}, cloneModelGroupForSnapshot)
}

func (s *routingSnapshot) listModelGroups(ctx context.Context, repo BanditStore, orgID string) ([]*domain.ModelGroup, error) {
	return fetchSnapshotEntry(s, &s.groupListMu, &s.groupList, orgID, func() ([]*domain.ModelGroup, error) {
		return repo.ListModelGroups(ctx, orgID)
	}, cloneModelGroupsForSnapshot)
}

func (s *routingSnapshot) listDeploymentsByGroup(ctx context.Context, repo interface {
	ListDeploymentsByGroup(ctx context.Context, groupID string) ([]*domain.Deployment, error)
}, groupID string) ([]*domain.Deployment, error) {
	return fetchSnapshotEntry(s, &s.deploymentsMu, &s.deployments, groupID, func() ([]*domain.Deployment, error) {
		return repo.ListDeploymentsByGroup(ctx, groupID)
	}, cloneDeploymentsForSnapshot)
}

func cloneModelGroupsForSnapshot(src []*domain.ModelGroup) []*domain.ModelGroup {
	if src == nil {
		return nil
	}
	out := make([]*domain.ModelGroup, len(src))
	for i, g := range src {
		out[i] = cloneModelGroupForSnapshot(g)
	}
	return out
}

func cloneModelGroupForSnapshot(mg *domain.ModelGroup) *domain.ModelGroup {
	if mg == nil {
		return nil
	}
	cp := *mg
	if mg.FallbackGroupIDs != nil {
		cp.FallbackGroupIDs = slices.Clone(mg.FallbackGroupIDs)
	}
	cp.ContextWindowFallbacks = cloneFallbackTargetsForSnapshot(mg.ContextWindowFallbacks)
	cp.ContentPolicyFallbacks = cloneFallbackTargetsForSnapshot(mg.ContentPolicyFallbacks)
	cp.FallbackTargets = cloneFallbackTargetsForSnapshot(mg.FallbackTargets)
	cp.SaturationFallbacks = cloneFallbackTargetsForSnapshot(mg.SaturationFallbacks)
	if mg.RetryPolicy != nil {
		retry := *mg.RetryPolicy
		cp.RetryPolicy = &retry
	}
	if mg.CooldownPolicy != nil {
		cooldown := *mg.CooldownPolicy
		if mg.CooldownPolicy.AllowedFails != nil {
			cooldown.AllowedFails = maps.Clone(mg.CooldownPolicy.AllowedFails)
		}
		cp.CooldownPolicy = &cooldown
	}
	return &cp
}

func cloneFallbackTargetsForSnapshot(src []domain.FallbackTarget) []domain.FallbackTarget {
	if src == nil {
		return nil
	}
	out := make([]domain.FallbackTarget, len(src))
	for i, target := range src {
		out[i] = target
		if target.Overrides != nil {
			out[i].Overrides = maps.Clone(target.Overrides)
		}
	}
	return out
}

func cloneDeploymentsForSnapshot(src []*domain.Deployment) []*domain.Deployment {
	if src == nil {
		return nil
	}
	out := make([]*domain.Deployment, len(src))
	for i, dep := range src {
		out[i] = cloneDeploymentForSnapshot(dep)
	}
	return out
}

func cloneDeploymentForSnapshot(dep *domain.Deployment) *domain.Deployment {
	if dep == nil {
		return nil
	}
	cp := *dep
	cp.CircuitProbeToken = ""
	if dep.Tags != nil {
		cp.Tags = slices.Clone(dep.Tags)
	}
	cp.GlobalModel = cloneGlobalModelForSnapshot(dep.GlobalModel)
	cp.Credential = cloneProviderCredentialForSnapshot(dep.Credential)
	return &cp
}

func cloneGlobalModelForSnapshot(model *domain.GlobalModel) *domain.GlobalModel {
	if model == nil {
		return nil
	}
	cp := *model
	if model.SupportedOperations != nil {
		cp.SupportedOperations = slices.Clone(model.SupportedOperations)
	}
	if model.ModalityPricingJSON != nil {
		cp.ModalityPricingJSON = maps.Clone(model.ModalityPricingJSON)
	}
	if model.DeprecationDate != nil {
		deprecation := *model.DeprecationDate
		cp.DeprecationDate = &deprecation
	}
	return &cp
}

func cloneProviderCredentialForSnapshot(cred *domain.ProviderCredential) *domain.ProviderCredential {
	if cred == nil {
		return nil
	}
	cp := *cred
	if cred.EncryptedAPIKey != nil {
		cp.EncryptedAPIKey = slices.Clone(cred.EncryptedAPIKey)
	}
	if cred.DataNonce != nil {
		cp.DataNonce = slices.Clone(cred.DataNonce)
	}
	if cred.EncryptedDEK != nil {
		cp.EncryptedDEK = slices.Clone(cred.EncryptedDEK)
	}
	if cred.DEKNonce != nil {
		cp.DEKNonce = slices.Clone(cred.DEKNonce)
	}
	if cred.Headers != nil {
		cp.Headers = maps.Clone(cred.Headers)
	}
	if cred.ExpiresAt != nil {
		expires := *cred.ExpiresAt
		cp.ExpiresAt = &expires
	}
	if cred.LastRotatedAt != nil {
		rotated := *cred.LastRotatedAt
		cp.LastRotatedAt = &rotated
	}
	if cred.LastValidatedAt != nil {
		validated := *cred.LastValidatedAt
		cp.LastValidatedAt = &validated
	}
	return &cp
}
