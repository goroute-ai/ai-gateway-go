package auth

import (
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
)

const (
	authCacheEpochKey               = "gw:auth:cache_epoch"
	defaultInvalidationPollInterval = 2 * time.Second
	defaultNegativeCacheMaxEntries  = 4096
	defaultNegativeCacheTTL         = 3 * time.Second
	maxVirtualKeyTokenLength        = 512
	invalidationReplayBatchSize     = 500
	invalidationReconnectMinBackoff = 100 * time.Millisecond
	invalidationReconnectMaxBackoff = 5 * time.Second
	invalidationCursorHeartbeat     = time.Minute
	invalidationPruneInterval       = 5 * time.Minute
	invalidationCursorRetention     = 24 * time.Hour
	invalidationEventRetention      = 24 * time.Hour
)

func defaultReplicaID() string {
	for _, envKey := range []string{"GATEWAY_REPLICA_ID", "POD_NAME"} {
		if configured := strings.TrimSpace(os.Getenv(envKey)); configured != "" {
			return configured
		}
	}
	host, _ := os.Hostname()
	if host != "" {
		return host + "-" + uuid.NewString()
	}
	return uuid.NewString()
}

func authCacheKeyWithEpoch(cacheEpoch int64, keyHash string) string {
	return "gw:auth:key:v3:" + strconv.FormatInt(cacheEpoch, 10) + ":" + keyHash
}

// isValidRawTokenFormat performs fast pre-hash validation to reject malformed,
// oversized, or control-character tokens before touching caches or storage.
func isValidRawTokenFormat(rawToken string) bool {
	if rawToken == "" || len(rawToken) > maxVirtualKeyTokenLength {
		return false
	}
	for i := range len(rawToken) {
		b := rawToken[i]
		if b < 0x21 || b > 0x7e {
			return false
		}
	}
	return true
}

type negativeCacheItem struct {
	keyHash   string
	expiresAt time.Time
}

// negativeKeyCache is a bounded O(1) LRU cache with a short TTL for invalid key hashes.
type negativeKeyCache struct {
	mu         sync.Mutex
	maxEntries int
	ttl        time.Duration
	entries    map[string]*list.Element
	lru        *list.List
}

func newNegativeKeyCache(maxEntries int, ttl time.Duration) *negativeKeyCache {
	if maxEntries < 0 {
		maxEntries = 0
	}
	if ttl < 0 {
		ttl = 0
	}
	return &negativeKeyCache{
		maxEntries: maxEntries,
		ttl:        ttl,
		entries:    make(map[string]*list.Element),
		lru:        list.New(),
	}
}

func (c *negativeKeyCache) Configure(maxEntries int, ttl time.Duration) {
	if c == nil {
		return
	}
	if maxEntries < 0 {
		maxEntries = 0
	}
	if ttl < 0 {
		ttl = 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.maxEntries = maxEntries
	c.ttl = ttl
	if maxEntries == 0 || ttl == 0 {
		c.entries = make(map[string]*list.Element)
		c.lru.Init()
		return
	}
	for c.lru.Len() > maxEntries {
		back := c.lru.Back()
		if back == nil {
			break
		}
		item := back.Value.(negativeCacheItem)
		delete(c.entries, item.keyHash)
		c.lru.Remove(back)
	}
}

func (c *negativeKeyCache) Contains(keyHash string, now time.Time) bool {
	if c == nil || keyHash == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.maxEntries == 0 || c.ttl == 0 {
		return false
	}
	el, ok := c.entries[keyHash]
	if !ok {
		return false
	}
	item := el.Value.(negativeCacheItem)
	if !now.Before(item.expiresAt) {
		delete(c.entries, keyHash)
		c.lru.Remove(el)
		return false
	}
	c.lru.MoveToFront(el)
	return true
}

func (c *negativeKeyCache) Put(keyHash string, now time.Time) {
	if c == nil || keyHash == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.maxEntries == 0 || c.ttl == 0 {
		return
	}
	exp := now.Add(c.ttl)
	if el, ok := c.entries[keyHash]; ok {
		el.Value = negativeCacheItem{keyHash: keyHash, expiresAt: exp}
		c.lru.MoveToFront(el)
		return
	}
	for c.lru.Len() >= c.maxEntries {
		back := c.lru.Back()
		if back == nil {
			break
		}
		item := back.Value.(negativeCacheItem)
		delete(c.entries, item.keyHash)
		c.lru.Remove(back)
	}
	el := c.lru.PushFront(negativeCacheItem{keyHash: keyHash, expiresAt: exp})
	c.entries[keyHash] = el
}

func (c *negativeKeyCache) Delete(keyHash string) {
	if c == nil || keyHash == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.entries[keyHash]; ok {
		delete(c.entries, keyHash)
		c.lru.Remove(el)
	}
}

func (c *negativeKeyCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = make(map[string]*list.Element)
	c.lru.Init()
}

func (c *negativeKeyCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// SetReplicaID sets the stable replica identifier used for per-replica invalidation replay cursors.
func (s *Service) SetReplicaID(replicaID string) {
	if s == nil {
		return
	}
	trimmed := strings.TrimSpace(replicaID)
	if trimmed == "" {
		return
	}
	s.invalidationReplayMu.Lock()
	s.replicaID = trimmed
	s.invalidationCursorInit = false
	s.invalidationCursor = 0
	s.invalidationReplayMu.Unlock()
}

// ReplicaID returns the replica identifier used for durable invalidation cursors.
func (s *Service) ReplicaID() string {
	if s == nil {
		return ""
	}
	s.invalidationReplayMu.Lock()
	defer s.invalidationReplayMu.Unlock()
	return s.replicaID
}

// SetInvalidationPollInterval configures how frequently the durable invalidation replay loop polls storage.
func (s *Service) SetInvalidationPollInterval(d time.Duration) {
	if s == nil || d <= 0 {
		return
	}
	s.invalidationMu.Lock()
	s.invalidationPollInterval = d
	s.invalidationMu.Unlock()
}

// SetNegativeCacheConfig configures the bounded LRU negative cache for unknown/revoked virtual keys.
func (s *Service) SetNegativeCacheConfig(maxEntries int, ttl time.Duration) {
	if s == nil {
		return
	}
	if s.negCache != nil {
		s.negCache.Configure(maxEntries, ttl)
	}
	if s.unknownKeyNegCache != nil {
		s.unknownKeyNegCache.Configure(maxEntries, ttl)
	}
}

// NegativeCacheLen reports the current number of entries held in the negative invalid-key cache.
func (s *Service) NegativeCacheLen() int {
	if s == nil {
		return 0
	}
	n := 0
	if s.negCache != nil {
		n = s.negCache.Len()
	}
	if s.unknownKeyNegCache != nil && s.unknownKeyNegCache.Len() > n {
		n = s.unknownKeyNegCache.Len()
	}
	return n
}

// InvalidationDeleteFailures returns the count of failed Redis L2 invalidation delete/epoch operations.
func (s *Service) InvalidationDeleteFailures() uint64 {
	if s == nil {
		return 0
	}
	return s.invalidationDeleteFailures.Load()
}

// InvalidationReplayFailures returns the count of failed durable invalidation replay cycles.
func (s *Service) InvalidationReplayFailures() uint64 {
	if s == nil {
		return 0
	}
	return s.invalidationReplayFailures.Load()
}

// IsInvalidationCaughtUp reports whether this replica has replayed durable invalidation events
// and (when Redis is configured) has a healthy Pub/Sub channel and no pending L2 epoch bump.
func (s *Service) IsInvalidationCaughtUp() bool {
	if s == nil {
		return false
	}
	if s.l2EpochBumpPending.Load() {
		return false
	}
	if !s.invalidationStarted.Load() {
		return true
	}
	if !s.invalidationCaughtUp.Load() {
		return false
	}
	if s.redis != nil && s.redis.Client() != nil && !s.pubsubConnected.Load() {
		return false
	}
	return true
}

func (s *Service) canUseL1Cache() bool {
	if s == nil {
		return false
	}
	if !s.invalidationStarted.Load() {
		return true
	}
	if !s.invalidationCaughtUp.Load() {
		return false
	}
	if s.redis != nil && s.redis.Client() != nil && !s.pubsubConnected.Load() {
		return false
	}
	return true
}

func (s *Service) canUseL2Cache() bool {
	if s == nil || s.redis == nil {
		return false
	}
	if s.l2EpochBumpPending.Load() {
		return false
	}
	return s.canUseL1Cache()
}

func (s *Service) clearL1Cache() {
	s.l1Cache.Range(func(k, _ any) bool {
		s.l1Cache.Delete(k)
		return true
	})
}

func (s *Service) evictL1ByUser(userID, orgID string) {
	if userID == "" {
		return
	}
	s.l1Cache.Range(func(k, v any) bool {
		if entry, ok := v.(l1CacheEntry); ok && entry.identity != nil && entry.identity.UserID == userID && (orgID == "" || entry.identity.OrgID == orgID) {
			s.l1Cache.Delete(k)
		}
		return true
	})
}

func (s *Service) deleteL2Key(ctx context.Context, keyHash string) error {
	if s.redis == nil || keyHash == "" {
		return nil
	}
	cacheEpoch, err := s.fetchAuthCacheEpoch(ctx)
	if err != nil {
		s.recordRedisInvalidationFailure(ctx, "fetch auth cache epoch for key delete", err)
		return err
	}
	keys := []string{
		authCacheKeyWithEpoch(cacheEpoch, keyHash),
		authCacheKey(keyHash),
		"gw:auth:key:" + keyHash,
	}
	if _, err := s.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
		pipe := rdb.Pipeline()
		for _, k := range keys {
			pipe.Del(ctx, k)
		}
		_, pErr := pipe.Exec(ctx)
		return nil, pErr
	}); err != nil {
		s.recordRedisInvalidationFailure(ctx, "delete cached key from redis", err)
		return err
	}
	return nil
}

func (s *Service) incrOrgEpoch(ctx context.Context, orgID string) error {
	if s.redis == nil || orgID == "" {
		return nil
	}
	if _, err := s.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
		return rdb.Incr(ctx, orgEpochKey(orgID)).Result()
	}); err != nil {
		s.recordRedisInvalidationFailure(ctx, "increment org invalidation epoch", err)
		return err
	}
	return nil
}

func (s *Service) incrTeamEpoch(ctx context.Context, teamID string) error {
	if s.redis == nil || teamID == "" {
		return nil
	}
	if _, err := s.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
		return rdb.Incr(ctx, teamEpochKey(teamID)).Result()
	}); err != nil {
		s.recordRedisInvalidationFailure(ctx, "increment team invalidation epoch", err)
		return err
	}
	return nil
}

func (s *Service) bumpAuthCacheEpoch(ctx context.Context) error {
	if s.redis == nil {
		return nil
	}
	if _, err := s.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
		return rdb.Incr(ctx, authCacheEpochKey).Result()
	}); err != nil {
		s.recordRedisInvalidationFailure(ctx, "increment shared auth cache epoch", err)
		return err
	}
	s.l2EpochBumpPending.Store(false)
	return nil
}

func (s *Service) tryFlushPendingCacheEpochBump(ctx context.Context) bool {
	if s.redis == nil || !s.l2EpochBumpPending.Load() {
		return true
	}
	return s.bumpAuthCacheEpoch(ctx) == nil
}

func (s *Service) recordRedisInvalidationFailure(ctx context.Context, op string, err error) {
	s.invalidationDeleteFailures.Add(1)
	s.l2EpochBumpPending.Store(true)
	slog.WarnContext(ctx, "Auth cache invalidation operation failed; bypassing L2 auth cache until epoch bump succeeds",
		slog.String("component", "auth_invalidation"),
		slog.String("operation", op),
		slog.String("error", err.Error()),
	)
}

func (s *Service) fetchAuthCacheEpoch(ctx context.Context) (int64, error) {
	if s.redis == nil {
		return 0, nil
	}
	res, err := s.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
		v, gErr := rdb.Get(ctx, authCacheEpochKey).Result()
		if errors.Is(gErr, redis.Nil) {
			return int64(0), nil
		}
		if gErr != nil {
			return int64(0), gErr
		}
		parsed, pErr := strconv.ParseInt(v, 10, 64)
		if pErr != nil {
			return int64(0), fmt.Errorf("parse auth cache epoch: %w", pErr)
		}
		return parsed, nil
	})
	if err != nil {
		return 0, err
	}
	epoch, _ := res.(int64)
	return epoch, nil
}

func parseEpochCmd(cmd *redis.StringCmd) (int64, error) {
	if cmd == nil {
		return 0, nil
	}
	val, err := cmd.Result()
	if errors.Is(err, redis.Nil) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	parsed, pErr := strconv.ParseInt(val, 10, 64)
	if pErr != nil {
		return 0, fmt.Errorf("parse epoch value: %w", pErr)
	}
	return parsed, nil
}

// fetchAllEpochs fetches the shared auth cache epoch, org epoch, and optional team epoch
// using pipelined single-key GET commands (never multi-key MGET) so Redis Cluster never raises CROSSSLOT.
// Any Redis transport or protocol error is returned so callers fail closed to authoritative storage.
func (s *Service) fetchAllEpochs(ctx context.Context, orgID, teamID string) (int64, int64, int64, error) {
	if s.redis == nil {
		return 0, 0, 0, nil
	}
	type epochTriple struct {
		cacheEpoch int64
		orgEpoch   int64
		teamEpoch  int64
	}
	res, err := s.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
		pipe := rdb.Pipeline()
		cacheCmd := pipe.Get(ctx, authCacheEpochKey)
		var orgCmd, teamCmd *redis.StringCmd
		if orgID != "" {
			orgCmd = pipe.Get(ctx, orgEpochKey(orgID))
		}
		if teamID != "" {
			teamCmd = pipe.Get(ctx, teamEpochKey(teamID))
		}
		_, pErr := pipe.Exec(ctx)
		if pErr != nil && !errors.Is(pErr, redis.Nil) {
			return nil, pErr
		}
		cacheEpoch, cErr := parseEpochCmd(cacheCmd)
		if cErr != nil {
			return nil, cErr
		}
		orgEpoch, oErr := parseEpochCmd(orgCmd)
		if oErr != nil {
			return nil, oErr
		}
		teamEpoch, tErr := parseEpochCmd(teamCmd)
		if tErr != nil {
			return nil, tErr
		}
		return epochTriple{
			cacheEpoch: cacheEpoch,
			orgEpoch:   orgEpoch,
			teamEpoch:  teamEpoch,
		}, nil
	})
	if err != nil {
		return 0, 0, 0, err
	}
	triple, ok := res.(epochTriple)
	if !ok {
		return 0, 0, 0, errors.New("unexpected epoch pipeline result")
	}
	return triple.cacheEpoch, triple.orgEpoch, triple.teamEpoch, nil
}

// fetchEpochs fetches org and team epochs via single-key pipelined GETs and fails closed on Redis error.
func (s *Service) fetchEpochs(ctx context.Context, orgID, teamID string) (int64, int64, error) {
	_, orgEpoch, teamEpoch, err := s.fetchAllEpochs(ctx, orgID, teamID)
	return orgEpoch, teamEpoch, err
}

func (s *Service) fetchValidatedL2CachedIdentity(ctx context.Context, keyHash string) (*cachedIdentity, bool) {
	if !s.canUseL2Cache() {
		return nil, false
	}
	cacheEpoch, err := s.fetchAuthCacheEpoch(ctx)
	if err != nil {
		return nil, false
	}
	res, rErr := s.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
		return rdb.Get(ctx, authCacheKeyWithEpoch(cacheEpoch, keyHash)).Result()
	})
	if rErr != nil {
		return nil, false
	}
	jsonStr, ok := res.(string)
	if !ok || jsonStr == "" {
		return nil, false
	}
	var cached cachedIdentity
	if json.Unmarshal([]byte(jsonStr), &cached) != nil || cached.Identity.VirtualKeyID == "" {
		return nil, false
	}
	if cached.CacheEpoch != cacheEpoch {
		return nil, false
	}
	orgEpoch, teamEpoch, eErr := s.fetchEpochs(ctx, cached.Identity.OrgID, cached.Identity.TeamID)
	if eErr != nil || orgEpoch != cached.OrgEpoch || teamEpoch != cached.TeamEpoch {
		return nil, false
	}
	return &cached, true
}

func (s *Service) loadL2Identity(ctx context.Context, keyHash string, now time.Time) (*domain.IdentityContext, bool, error) {
	cached, ok := s.fetchValidatedL2CachedIdentity(ctx, keyHash)
	if !ok {
		return nil, false, nil
	}
	if isKeyExpired(cached.KeyExpiresAt, now) {
		s.l1Cache.Delete(keyHash)
		return nil, true, expiredVirtualKeyError()
	}
	if cached.Identity.DeprecatedKeyRevokeAt != nil && !now.Before(*cached.Identity.DeprecatedKeyRevokeAt) {
		return nil, false, nil
	}
	idCtx := cached.Identity
	l1Exp := now.Add(s.l1TTL)
	if idCtx.DeprecatedKeyRevokeAt != nil && idCtx.DeprecatedKeyRevokeAt.Before(l1Exp) {
		l1Exp = *idCtx.DeprecatedKeyRevokeAt
	}
	if s.canUseL1Cache() {
		s.l1Cache.Store(keyHash, l1CacheEntry{
			identity:     &idCtx,
			expiresAt:    l1Exp,
			keyExpiresAt: cached.KeyExpiresAt,
		})
	}
	return &idCtx, true, nil
}

func (s *Service) storeAuthCaches(ctx context.Context, keyHash string, idCtx *domain.IdentityContext, keyExpiresAt *time.Time, l1ExpiresAt time.Time, l2TTL time.Duration, preSeq uint64) {
	if s.invalidationSeq.Load() != preSeq {
		return
	}
	if s.canUseL2Cache() && l2TTL > 0 {
		if cacheEpoch, orgEpoch, teamEpoch, eErr := s.fetchAllEpochs(ctx, idCtx.OrgID, idCtx.TeamID); eErr == nil {
			cacheEntry := cachedIdentity{
				Identity:     *idCtx,
				KeyExpiresAt: keyExpiresAt,
				CacheEpoch:   cacheEpoch,
				OrgEpoch:     orgEpoch,
				TeamEpoch:    teamEpoch,
			}
			if b, mErr := json.Marshal(cacheEntry); mErr == nil {
				_, _ = s.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
					return rdb.Set(ctx, authCacheKeyWithEpoch(cacheEpoch, keyHash), b, l2TTL).Result()
				})
			}
		}
	}
	if s.canUseL1Cache() && s.invalidationSeq.Load() == preSeq {
		s.l1Cache.Store(keyHash, l1CacheEntry{
			identity:     idCtx,
			expiresAt:    l1ExpiresAt,
			keyExpiresAt: keyExpiresAt,
		})
	}
}

func (s *Service) triggerInvalidationWakeup() {
	if s == nil || s.invalidationWakeup == nil {
		return
	}
	select {
	case s.invalidationWakeup <- struct{}{}:
	default:
	}
}

func invalidationEventFromRecord(rec storage.AuthInvalidationRecord) storage.InvalidationEvent {
	ev := storage.InvalidationEvent{
		Type:     rec.EventType,
		EntityID: rec.EntityID,
		KeyHash:  rec.KeyHash,
		OrgID:    rec.OrgID,
	}
	switch rec.EventType {
	case storage.InvalidationEventTypeTeam:
		ev.EntityType = storage.InvalidationEventTypeTeam
		if ev.EntityID == "" {
			ev.EntityID = rec.TeamID
		}
	case storage.InvalidationEventTypeUser:
		ev.EntityType = storage.InvalidationEventTypeUser
	case storage.InvalidationEventTypeSessionRevoked, storage.InvalidationEventTypeSession:
		ev.Type = storage.InvalidationEventTypeSessionRevoked
		ev.EntityType = storage.InvalidationEventTypeSession
	}
	return ev
}

func (s *Service) applyDurableInvalidationRecord(ctx context.Context, rec storage.AuthInvalidationRecord) error {
	s.handleInvalidation(invalidationEventFromRecord(rec))
	if s.redis == nil {
		return nil
	}
	switch rec.EventType {
	case storage.InvalidationEventTypeKey:
		return s.deleteL2Key(ctx, rec.KeyHash)
	case storage.InvalidationEventTypeOrg:
		return s.incrOrgEpoch(ctx, rec.OrgID)
	case storage.InvalidationEventTypeTeam:
		teamID := rec.TeamID
		if teamID == "" {
			teamID = rec.EntityID
		}
		return s.incrTeamEpoch(ctx, teamID)
	case storage.InvalidationEventTypeUser:
		if rec.OrgID != "" {
			return s.incrOrgEpoch(ctx, rec.OrgID)
		}
		return s.bumpAuthCacheEpoch(ctx)
	default:
		return nil
	}
}

// SyncInvalidationsOnce advances this replica's durable invalidation cursor from storage,
// applying every unseen invalidation record, handling retention gaps by clearing L1 and
// incrementing the shared Redis auth cache epoch, and flushing any pending Redis epoch bump.
// On any error, caches remain bypassed (fail closed to authoritative storage).
func (s *Service) SyncInvalidationsOnce(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.invalidationReplayMu.Lock()
	defer s.invalidationReplayMu.Unlock()

	if s.redis != nil {
		if s.l2EpochBumpPending.Load() {
			if err := s.bumpAuthCacheEpoch(ctx); err != nil {
				s.invalidationCaughtUp.Store(false)
				s.invalidationReplayFailures.Add(1)
				return err
			}
		} else if _, err := s.fetchAuthCacheEpoch(ctx); err != nil {
			s.invalidationCaughtUp.Store(false)
			s.invalidationReplayFailures.Add(1)
			return err
		}
	}

	invRepo, ok := s.repo.(storage.AuthInvalidationRepository)
	if !ok || invRepo == nil {
		s.invalidationCaughtUp.Store(true)
		return nil
	}

	if err := s.initInvalidationCursorLocked(ctx, invRepo); err != nil {
		s.invalidationCaughtUp.Store(false)
		s.invalidationReplayFailures.Add(1)
		return err
	}

	if err := s.replayInvalidationLogLocked(ctx, invRepo); err != nil {
		s.invalidationCaughtUp.Store(false)
		s.invalidationReplayFailures.Add(1)
		return err
	}

	s.invalidationCaughtUp.Store(true)
	return nil
}

func (s *Service) initInvalidationCursorLocked(ctx context.Context, invRepo storage.AuthInvalidationRepository) error {
	if s.invalidationCursorInit {
		return nil
	}
	savedSeq, found, err := invRepo.GetAuthInvalidationCursor(ctx, s.replicaID)
	if err != nil {
		return err
	}
	if !found {
		_, _, latestSeq, lErr := invRepo.ListAuthInvalidationEventsAfter(ctx, 0, 1)
		if lErr != nil {
			return lErr
		}
		// A cold or freshly restarted replica with no persisted cursor cannot know
		// whether Redis L2 still contains entries written before a prior Redis outage.
		// Bump the shared auth cache epoch before persisting its cursor so stale L2
		// entries cannot survive replica restarts.
		if s.redis != nil && latestSeq > 0 {
			if err := s.bumpAuthCacheEpoch(ctx); err != nil {
				return err
			}
		}
		if uErr := invRepo.UpsertAuthInvalidationCursor(ctx, s.replicaID, latestSeq); uErr != nil {
			return uErr
		}
		s.clearL1Cache()
		s.negCache.Clear()
		s.invalidationCursor = latestSeq
		s.invalidationCursorInit = true
		s.invalidationLastCursorTouch = s.now()
		return nil
	}
	s.invalidationCursor = savedSeq
	s.invalidationCursorInit = true
	return nil
}

func (s *Service) touchInvalidationCursorLocked(ctx context.Context, invRepo storage.AuthInvalidationRepository) error {
	now := s.now()
	if !s.invalidationLastCursorTouch.IsZero() && now.Sub(s.invalidationLastCursorTouch) < invalidationCursorHeartbeat {
		return nil
	}
	if err := invRepo.UpsertAuthInvalidationCursor(ctx, s.replicaID, s.invalidationCursor); err != nil {
		return err
	}
	s.invalidationLastCursorTouch = now
	return nil
}

func (s *Service) replayInvalidationLogLocked(ctx context.Context, invRepo storage.AuthInvalidationRepository) error {
	if err := s.touchInvalidationCursorLocked(ctx, invRepo); err != nil {
		return err
	}
	for {
		events, minAvailableSeq, latestSeq, err := invRepo.ListAuthInvalidationEventsAfter(ctx, s.invalidationCursor, invalidationReplayBatchSize)
		if err != nil {
			return err
		}

		hasGap := latestSeq > s.invalidationCursor &&
			((minAvailableSeq > 0 && minAvailableSeq > s.invalidationCursor+1) ||
				(minAvailableSeq == 0 && len(events) == 0))
		if hasGap {
			return s.handleInvalidationRetentionGapLocked(ctx, invRepo, latestSeq)
		}
		if len(events) == 0 {
			return nil
		}

		var lastSeq int64
		for _, rec := range events {
			if err := s.applyDurableInvalidationRecord(ctx, rec); err != nil {
				return err
			}
			lastSeq = rec.Seq
		}
		if err := invRepo.UpsertAuthInvalidationCursor(ctx, s.replicaID, lastSeq); err != nil {
			return err
		}
		s.invalidationCursor = lastSeq
		if lastSeq >= latestSeq || len(events) < invalidationReplayBatchSize {
			return nil
		}
	}
}

func (s *Service) handleInvalidationRetentionGapLocked(ctx context.Context, invRepo storage.AuthInvalidationRepository, latestSeq int64) error {
	slog.WarnContext(ctx, "Durable invalidation log retention gap detected; clearing L1 and bumping shared auth cache epoch",
		slog.String("component", "auth_invalidation"),
		slog.String("replica_id", s.replicaID),
		slog.Int64("cursor_seq", s.invalidationCursor),
		slog.Int64("latest_seq", latestSeq),
	)
	s.invalidationSeq.Add(1)
	s.clearL1Cache()
	s.negCache.Clear()
	if s.redis != nil {
		if err := s.bumpAuthCacheEpoch(ctx); err != nil {
			return err
		}
	}
	if err := invRepo.UpsertAuthInvalidationCursor(ctx, s.replicaID, latestSeq); err != nil {
		return err
	}
	s.invalidationCursor = latestSeq
	return nil
}

// PruneInvalidationHistoryOnce removes stale replica cursors and then prunes aged
// invalidation log rows that all remaining active replicas have already replayed.
func (s *Service) PruneInvalidationHistoryOnce(ctx context.Context, cursorBefore, eventBefore time.Time) error {
	invRepo, ok := s.repo.(storage.AuthInvalidationRepository)
	if !ok || invRepo == nil {
		return nil
	}
	if _, err := invRepo.PruneStaleAuthInvalidationCursorsBefore(ctx, cursorBefore); err != nil {
		return err
	}
	if _, err := invRepo.PruneAuthInvalidationEventsBefore(ctx, eventBefore); err != nil {
		return err
	}
	return nil
}

func (s *Service) runDurableInvalidationLoop(ctx context.Context, pollInterval time.Duration) {
	defer s.invalidationWG.Done()
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	pruneTicker := time.NewTicker(invalidationPruneInterval)
	defer pruneTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.invalidationWakeup:
			if err := s.SyncInvalidationsOnce(ctx); err != nil && ctx.Err() == nil {
				slog.WarnContext(ctx, "Durable invalidation wakeup sync failed; keeping caches bypassed",
					slog.String("component", "auth_invalidation"),
					slog.String("error", err.Error()),
				)
			}
		case <-ticker.C:
			if err := s.SyncInvalidationsOnce(ctx); err != nil && ctx.Err() == nil {
				slog.WarnContext(ctx, "Durable invalidation poll failed; keeping caches bypassed",
					slog.String("component", "auth_invalidation"),
					slog.String("error", err.Error()),
				)
			}
		case <-pruneTicker.C:
			now := time.Now().UTC()
			if err := s.PruneInvalidationHistoryOnce(ctx, now.Add(-invalidationCursorRetention), now.Add(-invalidationEventRetention)); err != nil && ctx.Err() == nil {
				slog.WarnContext(ctx, "Invalidation history prune failed",
					slog.String("component", "auth_invalidation"),
					slog.String("error", err.Error()),
				)
			}
		}
	}
}

func (s *Service) runPubSubInvalidationLoop(ctx context.Context, initialSub *redis.PubSub) {
	defer s.invalidationWG.Done()
	backoff := invalidationReconnectMinBackoff
	sub := initialSub
	for {
		if sub == nil {
			if ctx.Err() != nil {
				return
			}
			ps := s.redis.Client().Subscribe(ctx, storage.InvalidationChannel)
			if _, err := ps.Receive(ctx); err != nil {
				_ = ps.Close()
				s.onPubSubDisconnected(ctx, err)
				if !sleepContext(ctx, backoff) {
					return
				}
				backoff = min(backoff*2, invalidationReconnectMaxBackoff)
				continue
			}
			sub = ps
			backoff = invalidationReconnectMinBackoff
			// Mark Pub/Sub subscribed before running durable catch-up so concurrent events
			// are never missed while keeping invalidationCaughtUp=false until sync completes.
			s.pubsubConnected.Store(true)
			if err := s.SyncInvalidationsOnce(ctx); err != nil && ctx.Err() == nil {
				slog.WarnContext(ctx, "Post-reconnect invalidation catch-up failed; keeping caches bypassed",
					slog.String("component", "auth_invalidation"),
					slog.String("error", err.Error()),
				)
			}
		}

		err := s.consumePubSubMessages(ctx, sub)
		_ = sub.Close()
		sub = nil
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = errors.New("pubsub channel closed")
		}
		s.onPubSubDisconnected(ctx, err)
		if !sleepContext(ctx, backoff) {
			return
		}
		backoff = min(backoff*2, invalidationReconnectMaxBackoff)
	}
}

func (s *Service) consumePubSubMessages(ctx context.Context, sub *redis.PubSub) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		raw, err := sub.ReceiveTimeout(ctx, 100*time.Millisecond)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			return err
		}
		msg, ok := raw.(*redis.Message)
		if !ok || msg == nil {
			continue
		}
		var ev storage.InvalidationEvent
		if uErr := json.Unmarshal([]byte(msg.Payload), &ev); uErr == nil {
			s.handleInvalidation(ev)
			s.triggerInvalidationWakeup()
		}
	}
}

func (s *Service) onPubSubDisconnected(ctx context.Context, err error) {
	s.pubsubConnected.Store(false)
	s.invalidationCaughtUp.Store(false)
	s.invalidationSeq.Add(1)
	s.clearL1Cache()
	if ctx.Err() == nil {
		slog.WarnContext(ctx, "Redis pubsub invalidation listener disconnected; bypassing auth caches until reconnected and caught up",
			slog.String("component", "auth_invalidation"),
			slog.String("error", err.Error()),
		)
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
