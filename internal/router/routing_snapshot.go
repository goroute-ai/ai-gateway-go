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

// defaultRoutingSnapshotTTL bounds how long a warm routing snapshot may be
// served without observing a mutation. Security-sensitive mutations also
// invalidate the snapshot immediately through InvalidateCache.
const defaultRoutingSnapshotTTL = 10 * time.Second

type snapshotModelGroupEntry struct {
	value      *domain.ModelGroup
	expiresAt  time.Time
	generation uint64
}

type snapshotModelGroupListEntry struct {
	value      []*domain.ModelGroup
	expiresAt  time.Time
	generation uint64
}

type snapshotDeploymentsEntry struct {
	value      []*domain.Deployment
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
	groupByAlias   map[string]snapshotModelGroupEntry

	groupByIDMu sync.RWMutex
	groupByID   map[string]snapshotModelGroupEntry

	groupListMu sync.RWMutex
	groupList   map[string]snapshotModelGroupListEntry

	deploymentsMu sync.RWMutex
	deployments   map[string]snapshotDeploymentsEntry

	generation   atomic.Uint64
	revisionFn   func() uint64
	lastRevision atomic.Uint64
	now          func() time.Time
}

func newRoutingSnapshot(repo storage.Repository, ttl time.Duration) *routingSnapshot {
	if ttl < 0 {
		ttl = 0
	}
	s := &routingSnapshot{
		ttl:          ttl,
		groupByAlias: make(map[string]snapshotModelGroupEntry),
		groupByID:    make(map[string]snapshotModelGroupEntry),
		groupList:    make(map[string]snapshotModelGroupListEntry),
		deployments:  make(map[string]snapshotDeploymentsEntry),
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
	if s.revisionFn != nil {
		if rev := s.revisionFn(); rev != s.lastRevision.Load() {
			for {
				previous := s.lastRevision.Load()
				if rev == previous {
					break
				}
				if s.lastRevision.CompareAndSwap(previous, rev) {
					if rev != previous {
						s.invalidate()
					}
					break
				}
			}
		}
	}
	return s.generation.Load()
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
	s.groupByAlias = make(map[string]snapshotModelGroupEntry)
	s.groupByAliasMu.Unlock()
	s.groupByIDMu.Lock()
	s.groupByID = make(map[string]snapshotModelGroupEntry)
	s.groupByIDMu.Unlock()
	s.groupListMu.Lock()
	s.groupList = make(map[string]snapshotModelGroupListEntry)
	s.groupListMu.Unlock()
	s.deploymentsMu.Lock()
	s.deployments = make(map[string]snapshotDeploymentsEntry)
	s.deploymentsMu.Unlock()
}

func (s *routingSnapshot) getModelGroupByAlias(ctx context.Context, repo storage.Repository, orgID, alias string) (*domain.ModelGroup, error) {
	if !s.enabled() {
		return repo.GetModelGroupByAlias(ctx, orgID, alias)
	}
	generation := s.currentGeneration()
	now := s.now()
	key := orgID + "\x00" + alias
	s.groupByAliasMu.RLock()
	entry, ok := s.groupByAlias[key]
	s.groupByAliasMu.RUnlock()
	if ok && entry.generation == generation && now.Before(entry.expiresAt) {
		return cloneModelGroupForSnapshot(entry.value), nil
	}
	group, err := repo.GetModelGroupByAlias(ctx, orgID, alias)
	if err != nil {
		return nil, err
	}
	s.groupByAliasMu.Lock()
	s.groupByAlias[key] = snapshotModelGroupEntry{
		value:      cloneModelGroupForSnapshot(group),
		expiresAt:  now.Add(s.ttl),
		generation: generation,
	}
	s.groupByAliasMu.Unlock()
	return cloneModelGroupForSnapshot(group), nil
}

func (s *routingSnapshot) getModelGroupByID(ctx context.Context, repo storage.Repository, id string) (*domain.ModelGroup, error) {
	if !s.enabled() {
		return repo.GetModelGroupByID(ctx, id)
	}
	generation := s.currentGeneration()
	now := s.now()
	s.groupByIDMu.RLock()
	entry, ok := s.groupByID[id]
	s.groupByIDMu.RUnlock()
	if ok && entry.generation == generation && now.Before(entry.expiresAt) {
		return cloneModelGroupForSnapshot(entry.value), nil
	}
	group, err := repo.GetModelGroupByID(ctx, id)
	if err != nil {
		return nil, err
	}
	s.groupByIDMu.Lock()
	s.groupByID[id] = snapshotModelGroupEntry{
		value:      cloneModelGroupForSnapshot(group),
		expiresAt:  now.Add(s.ttl),
		generation: generation,
	}
	s.groupByIDMu.Unlock()
	return cloneModelGroupForSnapshot(group), nil
}

func (s *routingSnapshot) listModelGroups(ctx context.Context, repo storage.Repository, orgID string) ([]*domain.ModelGroup, error) {
	if !s.enabled() {
		return repo.ListModelGroups(ctx, orgID)
	}
	generation := s.currentGeneration()
	now := s.now()
	s.groupListMu.RLock()
	entry, ok := s.groupList[orgID]
	s.groupListMu.RUnlock()
	if ok && entry.generation == generation && now.Before(entry.expiresAt) {
		return cloneModelGroupsForSnapshot(entry.value), nil
	}
	groups, err := repo.ListModelGroups(ctx, orgID)
	if err != nil {
		return nil, err
	}
	s.groupListMu.Lock()
	s.groupList[orgID] = snapshotModelGroupListEntry{
		value:      cloneModelGroupsForSnapshot(groups),
		expiresAt:  now.Add(s.ttl),
		generation: generation,
	}
	s.groupListMu.Unlock()
	return cloneModelGroupsForSnapshot(groups), nil
}

func (s *routingSnapshot) listDeploymentsByGroup(ctx context.Context, repo storage.Repository, groupID string) ([]*domain.Deployment, error) {
	if !s.enabled() {
		return repo.ListDeploymentsByGroup(ctx, groupID)
	}
	generation := s.currentGeneration()
	now := s.now()
	s.deploymentsMu.RLock()
	entry, ok := s.deployments[groupID]
	s.deploymentsMu.RUnlock()
	if ok && entry.generation == generation && now.Before(entry.expiresAt) {
		return cloneDeploymentsForSnapshot(entry.value), nil
	}
	deployments, err := repo.ListDeploymentsByGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	s.deploymentsMu.Lock()
	s.deployments[groupID] = snapshotDeploymentsEntry{
		value:      cloneDeploymentsForSnapshot(deployments),
		expiresAt:  now.Add(s.ttl),
		generation: generation,
	}
	s.deploymentsMu.Unlock()
	return cloneDeploymentsForSnapshot(deployments), nil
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
