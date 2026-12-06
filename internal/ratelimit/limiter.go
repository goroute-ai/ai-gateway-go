package ratelimit

import (
	"context"
	_ "embed"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
)

//go:embed scripts/check_and_increment.lua
var checkAndIncrementLua string

//go:embed scripts/check_and_increment_global.lua
var checkAndIncrementGlobalLua string

//go:embed scripts/reconcile.lua
var reconcileLua string

//go:embed scripts/reconcile_global.lua
var reconcileGlobalLua string

//go:embed scripts/rollback_acquire.lua
var rollbackAcquireLua string

//go:embed scripts/rollback_global.lua
var rollbackGlobalLua string

//go:embed scripts/record_spend.lua
var recordSpendLua string

//go:embed scripts/reset_budget_spend.lua
var resetBudgetSpendLua string

//go:embed scripts/renew_reservation.lua
var renewReservationLua string

//go:embed scripts/check_budget_available.lua
var checkBudgetAvailableLua string

//go:embed scripts/register_session.lua
var registerSessionLua string

// SpendIncrementEvent describes a single spend settlement for batched Redis pipelining.
type SpendIncrementEvent struct {
	EventID      string
	RequestID    string
	VirtualKeyID string
	TeamID       string
	UserID       string
	OrgID        string
	CostMicros   int64
}

// RollingWindowSpendLoader restores timestamped trailing-24h spend entries and
// active migration holds from durable storage when a rolling_24h counter is cold.
type RollingWindowSpendLoader func(ctx context.Context, orgID string, descriptor domain.RateLimitDescriptor, now time.Time) ([]domain.RollingSpendEntry, error)

const (
	// QuotaRecoveryModeOff disables the durable compensation journal.
	QuotaRecoveryModeOff = "off"
	// QuotaRecoveryModeMultiStage journals only admissions that span multiple Redis scripts.
	QuotaRecoveryModeMultiStage = "multi_stage"
	// QuotaRecoveryModeAll journals single-script and multi-stage admissions.
	QuotaRecoveryModeAll = "all"
)

// Limiter enforces RPM, TPM, Concurrency, and Budget limits across Virtual Key, Team, User, Organization, and Global scopes.
// Uses atomic Redis Lua scripts; configured quotas fail closed when Redis is unavailable.
type Limiter struct {
	redis                   *storage.RedisFabric
	checkScript             *redis.Script
	checkGlobalScript       *redis.Script
	reconcileScr            *redis.Script
	reconcileGlobalScr      *redis.Script
	rollbackScr             *redis.Script
	rollbackGlobalScr       *redis.Script
	spendScr                *redis.Script
	resetBudgetScr          *redis.Script
	renewScr                *redis.Script
	budgetAvailScr          *redis.Script
	sessionScr              *redis.Script
	batchAcquireScr         *redis.Script
	batchReleaseScr         *redis.Script
	checkDescriptorsScr     *redis.Script
	reconcileDescriptorsScr *redis.Script
	renewDescriptorsScr     *redis.Script
	rollbackDescriptorsScr  *redis.Script
	windowSec               int
	concTTLSec              int
	nowFunc                 func() time.Time
	recoveryMu              sync.Mutex
	recoveryRepo            storage.QuotaRecoveryRepository
	recoveryObserver        func(context.Context, bool)
	recoveryCancel          context.CancelFunc
	recoveryDone            chan struct{}
	recoveryPruneCounter    atomic.Uint64
	quotaRecoveryMode       string

	mu                      sync.RWMutex
	enabled                 bool
	fallbackToLocalOnOutage bool
	defaultEstimatedTPM     int
	redisTimeout            time.Duration
	globalRPM               int
	globalTPM               int
	globalMaxConc           int
	rollingLoader           RollingWindowSpendLoader
	budgetEpochRepo         storage.BudgetSpendEpochRepository

	localMu               sync.Mutex
	localWindowMin        int64
	localRPM              map[string]int
	localTPM              map[string]int
	localConc             map[string]int
	localSpent            map[string]int64
	localResetEvents      map[string]storage.BudgetResetEvent
	localReservations     map[string]map[string]int64
	localBatchSum         map[string]int64
	localBatchHolds       map[string]localBatchHold
	localDescWindowMin    int64
	localDescDay          string
	localDescRPM          map[string]int
	localDescTPM          map[string]int
	localDescITPM         map[string]int
	localDescOTPM         map[string]int
	localDescTPD          map[string]int64
	localDescRPD          map[string]int64
	localDescConc         map[string]int
	localDescIter         map[string]localIterCounter
	localDescSpent        map[string]int64
	localDescReservations map[string]map[string]localReservationEntry
	localDescRolling      map[string]localRollingWindow
	localSessions         map[string]map[string]time.Time
}

// LimiterDeps configures all dependencies and startup policy knobs for Limiter.
type LimiterDeps struct {
	Redis                   *storage.RedisFabric
	WindowSeconds           int
	ConcurrencyTTLSec       int
	Enabled                 *bool // nil defaults to true
	FallbackToLocalOnOutage bool
	DefaultEstimatedTPM     int
	RedisTimeout            time.Duration
	GlobalRPMLimit          int
	GlobalTPMLimit          int
	GlobalMaxConcurrent     int
	QuotaRecoveryMode       string
	QuotaRecoveryRepo       storage.QuotaRecoveryRepository
	QuotaRecoveryObserver   func(context.Context, bool)
	BudgetSpendEpochRepo    storage.BudgetSpendEpochRepository
	RollingWindowLoader     RollingWindowSpendLoader
	NowFunc                 func() time.Time
}

// NewLimiterWithDeps creates a multi-dimensional rate and budget Limiter with all
// dependencies and startup policy knobs configured immutably at construction time.
func NewLimiterWithDeps(deps LimiterDeps) *Limiter {
	windowSec := deps.WindowSeconds
	if windowSec <= 0 {
		windowSec = 60
	}
	concTTLSec := deps.ConcurrencyTTLSec
	if concTTLSec <= 0 {
		concTTLSec = 300
	}
	enabled := true
	if deps.Enabled != nil {
		enabled = *deps.Enabled
	}
	return &Limiter{
		redis:                   deps.Redis,
		checkScript:             redis.NewScript(checkAndIncrementLua),
		checkGlobalScript:       redis.NewScript(checkAndIncrementGlobalLua),
		reconcileScr:            redis.NewScript(reconcileLua),
		reconcileGlobalScr:      redis.NewScript(reconcileGlobalLua),
		rollbackScr:             redis.NewScript(rollbackAcquireLua),
		rollbackGlobalScr:       redis.NewScript(rollbackGlobalLua),
		spendScr:                redis.NewScript(recordSpendLua),
		resetBudgetScr:          redis.NewScript(resetBudgetSpendLua),
		renewScr:                redis.NewScript(renewReservationLua),
		budgetAvailScr:          redis.NewScript(checkBudgetAvailableLua),
		sessionScr:              redis.NewScript(registerSessionLua),
		batchAcquireScr:         redis.NewScript(batchEnqueuedAcquireLua),
		batchReleaseScr:         redis.NewScript(batchEnqueuedReleaseLua),
		checkDescriptorsScr:     redis.NewScript(checkDescriptorsLua),
		reconcileDescriptorsScr: redis.NewScript(reconcileDescriptorsLua),
		renewDescriptorsScr:     redis.NewScript(renewDescriptorsLua),
		rollbackDescriptorsScr:  redis.NewScript(rollbackDescriptorsLua),
		windowSec:               windowSec,
		concTTLSec:              concTTLSec,
		nowFunc:                 deps.NowFunc,
		recoveryRepo:            deps.QuotaRecoveryRepo,
		recoveryObserver:        deps.QuotaRecoveryObserver,
		quotaRecoveryMode:       normalizeQuotaRecoveryMode(deps.QuotaRecoveryMode),
		enabled:                 enabled,
		fallbackToLocalOnOutage: deps.FallbackToLocalOnOutage,
		defaultEstimatedTPM:     deps.DefaultEstimatedTPM,
		redisTimeout:            deps.RedisTimeout,
		globalRPM:               deps.GlobalRPMLimit,
		globalTPM:               deps.GlobalTPMLimit,
		globalMaxConc:           deps.GlobalMaxConcurrent,
		rollingLoader:           deps.RollingWindowLoader,
		budgetEpochRepo:         deps.BudgetSpendEpochRepo,
		localRPM:                make(map[string]int),
		localTPM:                make(map[string]int),
		localConc:               make(map[string]int),
		localSpent:              make(map[string]int64),
		localReservations:       make(map[string]map[string]int64),
		localBatchSum:           make(map[string]int64),
		localBatchHolds:         make(map[string]localBatchHold),
		localDescRPM:            make(map[string]int),
		localDescTPM:            make(map[string]int),
		localDescITPM:           make(map[string]int),
		localDescOTPM:           make(map[string]int),
		localDescTPD:            make(map[string]int64),
		localDescRPD:            make(map[string]int64),
		localDescConc:           make(map[string]int),
		localDescIter:           make(map[string]localIterCounter),
		localDescSpent:          make(map[string]int64),
		localDescReservations:   make(map[string]map[string]localReservationEntry),
		localDescRolling:        make(map[string]localRollingWindow),
		localSessions:           make(map[string]map[string]time.Time),
	}
}

// NewLimiter creates a multi-dimensional rate and budget Limiter backed by redisFabric
// (or process-local fail-closed fallback when redisFabric is nil) using windowSec and concTTLSec.
func NewLimiter(redisFabric *storage.RedisFabric, windowSec, concTTLSec int) *Limiter {
	return NewLimiterWithDeps(LimiterDeps{
		Redis:             redisFabric,
		WindowSeconds:     windowSec,
		ConcurrencyTTLSec: concTTLSec,
	})
}

// SetFallbackToLocalOnOutage enables or disables degraded in-memory rate-limit
// and budget enforcement when Redis is unavailable.
func (l *Limiter) SetFallbackToLocalOnOutage(fallback bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.fallbackToLocalOnOutage = fallback
}

// SetRollingWindowLoader configures the durable repository loader used to restore
// timestamped trailing-24h spend history on cold rolling_24h quota counters.
func (l *Limiter) SetRollingWindowLoader(loader RollingWindowSpendLoader) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollingLoader = loader
}

// SetNowFunc overrides the wall-clock source used by the limiter (primarily for deterministic tests).
func (l *Limiter) SetNowFunc(fn func() time.Time) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.nowFunc = fn
}

// SetEnabled enables or disables rate limiting enforcement.
// When disabled, Acquire and AcquireWithBudget bypass Redis checks and admit requests.
func (l *Limiter) SetEnabled(enabled bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.enabled = enabled
}

// SetDefaultEstimatedTPM sets the fallback token estimate used when a caller passes <= 0.
func (l *Limiter) SetDefaultEstimatedTPM(tokens int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.defaultEstimatedTPM = tokens
}

// RegisterSession enforces a bounded set of active X-Gateway-Session-Id values per
// virtual key so clients cannot rotate the header to evade per-session caps.
// Returns a 429 session_cardinality_exceeded error once maxSessions active sessions
// are tracked for the key.
func (l *Limiter) RegisterSession(ctx context.Context, orgID, keyID, sessionID string, maxSessions int, ttl time.Duration) error {
	if l == nil || sessionID == "" || keyID == "" || maxSessions <= 0 {
		return nil
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	now := l.nowUTC()
	ttlSec := int(ttl.Seconds())
	if ttlSec <= 0 {
		ttlSec = 86400
	}
	if l.redis != nil && l.redis.Client() != nil {
		key := fmt.Sprintf("gw:sess:%s:key:%s", orgHashTag(orgID), keyID)
		res, err := l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
			rCtx, cancel := l.withRedisTimeout(ctx)
			defer cancel()
			return l.sessionScr.Run(rCtx, rdb, []string{key}, sessionID, now.Unix(), ttlSec, maxSessions).Int64()
		})
		if err == nil {
			allowed, _ := res.(int64)
			if allowed == 0 {
				return sessionCardinalityError(maxSessions)
			}
			return nil
		}
		_, fallbackLocal, _, _, _, _ := l.configSnapshot()
		if !fallbackLocal {
			return limiterUnavailableError()
		}
	}
	return l.registerSessionLocal(orgID, keyID, sessionID, maxSessions, now, ttl)
}

func (l *Limiter) registerSessionLocal(orgID, keyID, sessionID string, maxSessions int, now time.Time, ttl time.Duration) error {
	l.localMu.Lock()
	defer l.localMu.Unlock()
	if l.localSessions == nil {
		l.localSessions = make(map[string]map[string]time.Time)
	}
	key := orgHashTag(orgID) + ":key:" + keyID
	sessions := l.localSessions[key]
	if sessions == nil {
		sessions = make(map[string]time.Time)
		l.localSessions[key] = sessions
	}
	for id, expires := range sessions {
		if !now.Before(expires) {
			delete(sessions, id)
		}
	}
	if _, exists := sessions[sessionID]; !exists && len(sessions) >= maxSessions {
		return sessionCardinalityError(maxSessions)
	}
	sessions[sessionID] = now.Add(ttl)
	return nil
}

func sessionCardinalityError(maxSessions int) *domain.GatewayError {
	return &domain.GatewayError{
		StatusCode:    http.StatusTooManyRequests,
		Type:          domain.ErrorTypeRateLimit,
		Code:          "session_cardinality_exceeded",
		Message:       fmt.Sprintf("Active session cap reached (%d sessions per key); reuse an existing X-Gateway-Session-Id", maxSessions),
		RetryAfterSec: 60,
	}
}

// SetRedisTimeout sets the per-call timeout applied to Redis Lua script executions.
func (l *Limiter) SetRedisTimeout(timeout time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.redisTimeout = timeout
}

// SetGlobalLimits configures gateway-wide RPM, TPM, and concurrency caps.
// Non-positive values disable the corresponding global limit.
func (l *Limiter) SetGlobalLimits(rpm, tpm, maxConcurrent int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.globalRPM = rpm
	l.globalTPM = tpm
	l.globalMaxConc = maxConcurrent
}

func (l *Limiter) configSnapshot() (enabled, fallbackLocal bool, defaultEstTPM, gRPM, gTPM, gConc int) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.enabled, l.fallbackToLocalOnOutage, l.defaultEstimatedTPM, l.globalRPM, l.globalTPM, l.globalMaxConc
}

// windowSecValue returns the configured fixed window width in seconds.
func (l *Limiter) windowSecValue() int64 {
	l.mu.RLock()
	window := l.windowSec
	l.mu.RUnlock()
	if window <= 0 {
		window = 60
	}
	return int64(window)
}

// windowIndex computes the fixed-window bucket index for now using the configured
// window width rather than a hardcoded 60-second minute.
func (l *Limiter) windowIndex(now time.Time) int64 {
	return now.Unix() / l.windowSecValue()
}

// windowRetrySeconds returns the number of seconds until the current fixed window
// bucket rolls over.
func (l *Limiter) windowRetrySeconds(now time.Time) int64 {
	window := l.windowSecValue()
	retry := window - (now.Unix() % window)
	if retry <= 0 {
		retry = window
	}
	return retry
}

// withoutRateLimits returns a shallow copy of idCtx with all fixed-window and
// concurrency limits cleared so monetary budgets can still be enforced when rate
// limiting is disabled.
func withoutRateLimits(idCtx *domain.IdentityContext) *domain.IdentityContext {
	if idCtx == nil {
		return nil
	}
	cp := *idCtx
	cp.KeyRPMLimit, cp.KeyTPMLimit, cp.KeyMaxConcurrent = 0, 0, 0
	cp.TeamRPMLimit, cp.TeamTPMLimit, cp.TeamMaxConcurrent = 0, 0, 0
	cp.UserRPMLimit, cp.UserTPMLimit, cp.UserMaxConcurrent = 0, 0, 0
	cp.OrgRPMLimit, cp.OrgTPMLimit, cp.OrgMaxConcurrent = 0, 0, 0
	return &cp
}

func (l *Limiter) withRedisTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	l.mu.RLock()
	timeout := l.redisTimeout
	l.mu.RUnlock()
	if timeout <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, timeout)
}

// Acquire checks rate limits and, for backward compatibility, only admits requests
// without an enforced budget. Budgeted requests must use AcquireWithBudget so the
// maximum spend is reserved atomically before dispatch.
// Returns a release function that MUST be called after the request finishes to decrement concurrency and reconcile token deltas.
func (l *Limiter) Acquire(ctx context.Context, idCtx *domain.IdentityContext, estimatedTokens int) (func(actualTokens int), error) {
	rel, _, err := l.AcquireWithMeta(ctx, idCtx, estimatedTokens)
	return rel, err
}

// AcquireWithMeta enforces rate limits without budget reservation and returns tightest-scope
// rate-limit header metadata for emission on inference responses.
func (l *Limiter) AcquireWithMeta(ctx context.Context, idCtx *domain.IdentityContext, estimatedTokens int) (func(actualTokens int), *domain.RateLimitHeaderMetadata, error) {
	release, _, meta, err := l.acquireInternal(ctx, idCtx, estimatedTokens, 0, "")
	if err != nil {
		return nil, nil, err
	}
	return func(actualTokens int) { release(actualTokens, 0) }, meta, nil
}

// AcquireWithRollback behaves like Acquire and additionally returns an undo hook
// that reverts RPM, TPM, and concurrency increments if a downstream quota step rejects.
func (l *Limiter) AcquireWithRollback(ctx context.Context, idCtx *domain.IdentityContext, estimatedTokens int) (func(actualTokens int), func(), error) {
	release, rollback, _, err := l.AcquireWithRollbackWithMeta(ctx, idCtx, estimatedTokens)
	return release, rollback, err
}

// AcquireWithRollbackWithMeta behaves like AcquireWithRollback and also returns tightest-scope
// rate-limit header metadata for emission on 2xx inference responses.
func (l *Limiter) AcquireWithRollbackWithMeta(ctx context.Context, idCtx *domain.IdentityContext, estimatedTokens int) (func(actualTokens int), func(), *domain.RateLimitHeaderMetadata, error) {
	release, rollback, meta, err := l.acquireInternal(ctx, idCtx, estimatedTokens, 0, "")
	if err != nil {
		return nil, nil, nil, err
	}
	return func(actualTokens int) { release(actualTokens, 0) }, rollback, meta, nil
}

// AcquireSession enforces rate/concurrency limits and verifies that any configured
// budget still has remaining headroom before opening a long-lived session (e.g. Realtime WS),
// without holding a synthetic budget reservation across idle session lifetime.
func (l *Limiter) AcquireSession(ctx context.Context, idCtx *domain.IdentityContext) (func(), error) {
	rel, _, err := l.AcquireSessionWithMeta(ctx, idCtx)
	return rel, err
}

// AcquireSessionWithMeta behaves like AcquireSession and also returns rate-limit header metadata.
func (l *Limiter) AcquireSessionWithMeta(ctx context.Context, idCtx *domain.IdentityContext) (func(), *domain.RateLimitHeaderMetadata, error) {
	if l == nil || idCtx == nil {
		return func() {}, nil, nil
	}
	if !hasBudget(idCtx) {
		release, meta, err := l.AcquireWithMeta(ctx, idCtx, 1)
		if err != nil {
			return nil, nil, err
		}
		return func() { release(1) }, meta, nil
	}
	enabled, fallbackLocal, _, _, _, _ := l.configSnapshot()
	if !enabled {
		if hasBudget(idCtx) {
			if err := l.checkBudgetHeadroom(ctx, idCtx, fallbackLocal); err != nil {
				return nil, nil, err
			}
		}
		return func() {}, nil, nil
	}
	if err := l.checkBudgetHeadroom(ctx, idCtx, fallbackLocal); err != nil {
		return nil, nil, err
	}
	rateOnly := *idCtx
	rateOnly.KeyMaxBudgetMicros = 0
	rateOnly.TeamMaxBudgetMicros = 0
	rateOnly.UserMaxBudgetMicros = 0
	rateOnly.OrgMaxBudgetMicros = 0
	release, meta, err := l.AcquireWithMeta(ctx, &rateOnly, 1)
	if err != nil {
		return nil, nil, err
	}
	return func() { release(1) }, meta, nil
}

// CheckBudgetReserve verifies whether idCtx has sufficient remaining Key/Team/User/Org
// budget headroom to afford reserveMicros (replacing any active reservation already held by requestID).
func (l *Limiter) CheckBudgetReserve(ctx context.Context, idCtx *domain.IdentityContext, reserveMicros int64, requestID string) error {
	if l == nil || idCtx == nil || reserveMicros <= 0 {
		return nil
	}
	_, fallbackLocal, _, _, _, _ := l.configSnapshot()
	if !hasBudget(idCtx) {
		return nil
	}
	return l.checkBudgetHeadroomWithReserve(ctx, idCtx, fallbackLocal, reserveMicros, requestID)
}

func (l *Limiter) checkBudgetHeadroom(ctx context.Context, idCtx *domain.IdentityContext, fallbackLocal bool) error {
	return l.checkBudgetHeadroomWithReserve(ctx, idCtx, fallbackLocal, 0, "")
}

// SetBudgetSpendEpochRepository configures authoritative reset lookup before Redis spend operations.
func (l *Limiter) SetBudgetSpendEpochRepository(repo storage.BudgetSpendEpochRepository) {
	l.mu.Lock()
	l.budgetEpochRepo = repo
	l.mu.Unlock()
}

func (l *Limiter) budgetSpendEpochs(ctx context.Context, orgID, keyID, teamID, userID string) (storage.BudgetSpendEpochs, error) {
	l.mu.RLock()
	repo := l.budgetEpochRepo
	l.mu.RUnlock()
	if repo == nil || orgID == "" {
		return storage.BudgetSpendEpochs{}, nil
	}
	return repo.GetBudgetSpendEpochs(ctx, orgID, keyID, teamID, userID)
}

func spendEpochKey(key string, epoch int64) string {
	if epoch == 0 {
		return key
	}
	return fmt.Sprintf("%s:epoch:%d", key, epoch)
}

func (l *Limiter) checkBudgetHeadroomWithReserve(ctx context.Context, idCtx *domain.IdentityContext, fallbackLocal bool, reserveMicros int64, requestID string) error {
	if l.redis != nil && l.redis.Client() != nil {
		keys, err := l.currentSpendKeys(ctx, idCtx.VirtualKeyID, idCtx.TeamID, idCtx.UserID, idCtx.OrgID)
		if err != nil {
			return limiterUnavailableError()
		}
		argv := []any{
			idCtx.KeyMaxBudgetMicros, idCtx.KeySpentMicros,
			idCtx.TeamMaxBudgetMicros, idCtx.TeamSpentMicros,
			idCtx.UserMaxBudgetMicros, idCtx.UserSpentMicros,
			idCtx.OrgMaxBudgetMicros, idCtx.OrgSpentMicros,
			reserveMicros, requestID,
		}
		res, err := l.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
			rCtx, cancel := l.withRedisTimeout(ctx)
			defer cancel()
			return l.budgetAvailScr.Run(rCtx, rdb, keys, argv...).Slice()
		})
		if err == nil {
			if slice, ok := res.([]any); ok && len(slice) >= 2 {
				allowed, _ := slice[0].(int64)
				reason, _ := slice[1].(string)
				if allowed == 0 {
					return toQuotaError(reason)
				}
				return nil
			}
		}
		if !fallbackLocal {
			return limiterUnavailableError()
		}
	}

	if !fallbackLocal {
		return limiterUnavailableError()
	}

	l.localMu.Lock()
	defer l.localMu.Unlock()
	scopes := []struct {
		key     string
		maxB    int64
		dbFloor int64
		errCode string
	}{
		{key: "key:" + idCtx.VirtualKeyID, maxB: idCtx.KeyMaxBudgetMicros, dbFloor: idCtx.KeySpentMicros, errCode: "KEY_BUDGET_EXCEEDED"},
		{key: "team:" + idCtx.TeamID, maxB: idCtx.TeamMaxBudgetMicros, dbFloor: idCtx.TeamSpentMicros, errCode: "TEAM_BUDGET_EXCEEDED"},
		{key: "user:" + idCtx.UserID, maxB: idCtx.UserMaxBudgetMicros, dbFloor: idCtx.UserSpentMicros, errCode: "USER_BUDGET_EXCEEDED"},
		{key: "org:" + idCtx.OrgID, maxB: idCtx.OrgMaxBudgetMicros, dbFloor: idCtx.OrgSpentMicros, errCode: "ORG_BUDGET_EXCEEDED"},
	}
	for _, sc := range scopes {
		if sc.dbFloor > l.localSpent[sc.key] {
			l.localSpent[sc.key] = sc.dbFloor
		}
		if sc.maxB > 0 {
			var reserved int64
			for reqKey, amt := range l.localReservations[sc.key] {
				if requestID != "" && reqKey == requestID {
					continue
				}
				reserved += amt
			}
			if reserveMicros > 0 {
				if l.localSpent[sc.key]+reserved+reserveMicros > sc.maxB {
					return toQuotaError(sc.errCode)
				}
			} else if l.localSpent[sc.key]+reserved >= sc.maxB {
				return toQuotaError(sc.errCode)
			}
		}
	}
	return nil
}

// AcquireWithBudget atomically reserves a conservative upper-bound cost in
// micro-dollars alongside rate-limit admission. Call release with actual usage
// and cost after dispatch; a negative token count releases the reservation
// without charging spend.
func (l *Limiter) AcquireWithBudget(ctx context.Context, idCtx *domain.IdentityContext, estimatedTokens int, reserveMicros int64, requestID string) (func(actualTokens int, actualCostMicros int64), error) {
	rel, _, err := l.AcquireWithBudgetAndMeta(ctx, idCtx, estimatedTokens, reserveMicros, requestID)
	return rel, err
}

// AcquireWithBudgetAndMeta behaves like AcquireWithBudget and additionally returns tightest-scope
// rate-limit telemetry headers for emission on 2xx responses.
func (l *Limiter) AcquireWithBudgetAndMeta(ctx context.Context, idCtx *domain.IdentityContext, estimatedTokens int, reserveMicros int64, requestID string) (func(actualTokens int, actualCostMicros int64), *domain.RateLimitHeaderMetadata, error) {
	if reserveMicros < 0 || requestID == "" {
		return nil, nil, fmt.Errorf("budget reservation requires a non-negative amount and request ID")
	}
	release, _, meta, err := l.acquireInternal(ctx, idCtx, estimatedTokens, reserveMicros, requestID)
	return release, meta, err
}

// AcquireWithBudgetAndRollback behaves like AcquireWithBudget and additionally
// returns an undo hook that reverts RPM, TPM, concurrency, and budget reservations
// if a downstream quota step rejects before dispatch.
func (l *Limiter) AcquireWithBudgetAndRollback(ctx context.Context, idCtx *domain.IdentityContext, estimatedTokens int, reserveMicros int64, requestID string) (func(actualTokens int, actualCostMicros int64), func(), error) {
	if reserveMicros < 0 || requestID == "" {
		return nil, nil, fmt.Errorf("budget reservation requires a non-negative amount and request ID")
	}
	release, rollback, _, err := l.acquireInternal(ctx, idCtx, estimatedTokens, reserveMicros, requestID)
	return release, rollback, err
}

// AcquireWithBudgetAndRollbackWithMeta combines rollback hooks with 2xx rate-limit header metadata.
func (l *Limiter) AcquireWithBudgetAndRollbackWithMeta(ctx context.Context, idCtx *domain.IdentityContext, estimatedTokens int, reserveMicros int64, requestID string) (func(actualTokens int, actualCostMicros int64), func(), *domain.RateLimitHeaderMetadata, error) {
	return l.AcquireWithBudgetAndSettlementIDWithMeta(ctx, idCtx, estimatedTokens, reserveMicros, requestID, "")
}

// AcquireWithBudgetAndSettlementIDWithMeta acquires rate/budget reservations and associates
// a shared settlementID with the reconciliation hook so completed requests can atomically swap
// reservations for actual spend in Redis immediately while sharing the same idempotency key
// (`gw:spend:applied:{org:<orgID>}:<settlementID>`) with SpendWorker's RecordSpendIncrementsBatch.
func (l *Limiter) AcquireWithBudgetAndSettlementIDWithMeta(ctx context.Context, idCtx *domain.IdentityContext, estimatedTokens int, reserveMicros int64, requestID, settlementID string) (func(actualTokens int, actualCostMicros int64), func(), *domain.RateLimitHeaderMetadata, error) {
	if reserveMicros < 0 || requestID == "" {
		return nil, nil, nil, fmt.Errorf("budget reservation requires a non-negative amount and request ID")
	}
	return l.acquireInternalWithSettlementID(ctx, idCtx, estimatedTokens, reserveMicros, requestID, strings.TrimSpace(settlementID))
}

func orgHashTag(orgID string) string {
	if orgID == "" {
		orgID = "default"
	}
	return "{org:" + orgID + "}"
}

func reservationTuple(base string) (string, string, string) {
	return base, base + ":sum", base + ":amounts"
}

func acquireKeys(idCtx *domain.IdentityContext, nowMin int64) []string {
	tag := orgHashTag(idCtx.OrgID)
	keyResZ, keyResS, keyResA := reservationTuple(fmt.Sprintf("gw:budget:%s:reservations:key:%s", tag, idCtx.VirtualKeyID))
	teamResZ, teamResS, teamResA := reservationTuple(fmt.Sprintf("gw:budget:%s:reservations:team:%s", tag, idCtx.TeamID))
	userResZ, userResS, userResA := reservationTuple(fmt.Sprintf("gw:budget:%s:reservations:user:%s", tag, idCtx.UserID))
	orgResZ, orgResS, orgResA := reservationTuple(fmt.Sprintf("gw:budget:%s:reservations:org:%s", tag, idCtx.OrgID))

	return []string{
		fmt.Sprintf("gw:rl:%s:rpm:key:%s:%d", tag, idCtx.VirtualKeyID, nowMin),
		fmt.Sprintf("gw:rl:%s:tpm:key:%s:%d", tag, idCtx.VirtualKeyID, nowMin),
		fmt.Sprintf("gw:rl:%s:zconc:%s", tag, idCtx.VirtualKeyID),
		fmt.Sprintf("gw:spend:%s:key:%s", tag, idCtx.VirtualKeyID),
		fmt.Sprintf("gw:rl:%s:rpm:team:%s:%d", tag, idCtx.TeamID, nowMin),
		fmt.Sprintf("gw:rl:%s:tpm:team:%s:%d", tag, idCtx.TeamID, nowMin),
		fmt.Sprintf("gw:rl:%s:zconc:team:%s", tag, idCtx.TeamID),
		fmt.Sprintf("gw:spend:%s:team:%s", tag, idCtx.TeamID),
		fmt.Sprintf("gw:rl:%s:rpm:user:%s:%d", tag, idCtx.UserID, nowMin),
		fmt.Sprintf("gw:rl:%s:tpm:user:%s:%d", tag, idCtx.UserID, nowMin),
		fmt.Sprintf("gw:rl:%s:zconc:user:%s", tag, idCtx.UserID),
		fmt.Sprintf("gw:spend:%s:user:%s", tag, idCtx.UserID),
		fmt.Sprintf("gw:rl:%s:rpm:org:%s:%d", tag, idCtx.OrgID, nowMin),
		fmt.Sprintf("gw:rl:%s:tpm:org:%s:%d", tag, idCtx.OrgID, nowMin),
		fmt.Sprintf("gw:rl:%s:zconc:org:%s", tag, idCtx.OrgID),
		fmt.Sprintf("gw:spend:%s:org:%s", tag, idCtx.OrgID),
		keyResZ, keyResS, keyResA,
		teamResZ, teamResS, teamResA,
		userResZ, userResS, userResA,
		orgResZ, orgResS, orgResA,
	}
}

func globalAcquireKeys(nowMin int64) []string {
	return []string{
		fmt.Sprintf("gw:rl:{global}:rpm:%d", nowMin),
		fmt.Sprintf("gw:rl:{global}:tpm:%d", nowMin),
		"gw:rl:{global}:zconc",
	}
}

func reconcileKeys(keys []string) []string {
	return []string{
		keys[2],                      // key_conc
		keys[6],                      // team_conc
		keys[10],                     // user_conc
		keys[14],                     // org_conc
		keys[1],                      // key_tpm
		keys[5],                      // team_tpm
		keys[9],                      // user_tpm
		keys[13],                     // org_tpm
		keys[16], keys[17], keys[18], // key_res
		keys[19], keys[20], keys[21], // team_res
		keys[22], keys[23], keys[24], // user_res
		keys[25], keys[26], keys[27], // org_res
		keys[3],  // key_spend
		keys[7],  // team_spend
		keys[11], // user_spend
		keys[15], // org_spend
	}
}

func rollbackKeys(keys []string) []string {
	return []string{
		keys[0], keys[1], keys[2], // key rpm, tpm, conc
		keys[4], keys[5], keys[6], // team rpm, tpm, conc
		keys[8], keys[9], keys[10], // user rpm, tpm, conc
		keys[12], keys[13], keys[14], // org rpm, tpm, conc
		keys[16], keys[17], keys[18], // key_res
		keys[19], keys[20], keys[21], // team_res
		keys[22], keys[23], keys[24], // user_res
		keys[25], keys[26], keys[27], // org_res
	}
}

func spendKeys(keyID, teamID, userID, orgID string) []string {
	tag := orgHashTag(orgID)
	keyResZ, keyResS, keyResA := reservationTuple(fmt.Sprintf("gw:budget:%s:reservations:key:%s", tag, keyID))
	teamResZ, teamResS, teamResA := reservationTuple(fmt.Sprintf("gw:budget:%s:reservations:team:%s", tag, teamID))
	userResZ, userResS, userResA := reservationTuple(fmt.Sprintf("gw:budget:%s:reservations:user:%s", tag, userID))
	orgResZ, orgResS, orgResA := reservationTuple(fmt.Sprintf("gw:budget:%s:reservations:org:%s", tag, orgID))

	return []string{
		fmt.Sprintf("gw:spend:%s:key:%s", tag, keyID),
		fmt.Sprintf("gw:spend:%s:team:%s", tag, teamID),
		fmt.Sprintf("gw:spend:%s:user:%s", tag, userID),
		fmt.Sprintf("gw:spend:%s:org:%s", tag, orgID),
		keyResZ, keyResS, keyResA,
		teamResZ, teamResS, teamResA,
		userResZ, userResS, userResA,
		orgResZ, orgResS, orgResA,
	}
}

func (l *Limiter) currentSpendKeys(ctx context.Context, keyID, teamID, userID, orgID string) ([]string, error) {
	epochs, err := l.budgetSpendEpochs(ctx, orgID, keyID, teamID, userID)
	if err != nil {
		return nil, err
	}
	keys := spendKeys(keyID, teamID, userID, orgID)
	keys[0] = spendEpochKey(keys[0], epochs.Key)
	keys[1] = spendEpochKey(keys[1], epochs.Team)
	keys[2] = spendEpochKey(keys[2], epochs.User)
	keys[3] = spendEpochKey(keys[3], epochs.Org)
	return keys, nil
}

func (l *Limiter) acquireInternal(ctx context.Context, idCtx *domain.IdentityContext, estimatedTokens int, reserveMicros int64, requestID string) (func(int, int64), func(), *domain.RateLimitHeaderMetadata, error) {
	return l.acquireInternalWithSettlementID(ctx, idCtx, estimatedTokens, reserveMicros, requestID, "")
}

func (l *Limiter) acquireInternalWithSettlementID(ctx context.Context, idCtx *domain.IdentityContext, estimatedTokens int, reserveMicros int64, requestID, settlementID string) (func(int, int64), func(), *domain.RateLimitHeaderMetadata, error) {
	enabled, fallbackLocal, defaultEstTPM, gRPM, gTPM, gConc := l.configSnapshot()
	if idCtx == nil {
		return func(int, int64) {}, func() {}, nil, nil
	}
	if !enabled {
		// rate_limit.enabled only controls RPM/TPM/concurrency enforcement.
		// Monetary budgets must remain strictly enforced regardless of the toggle.
		if !hasBudget(idCtx) {
			return func(int, int64) {}, func() {}, nil, nil
		}
		idCtx = withoutRateLimits(idCtx)
		gRPM, gTPM, gConc = 0, 0, 0
	}
	if estimatedTokens <= 0 {
		if defaultEstTPM > 0 {
			estimatedTokens = defaultEstTPM
		} else {
			estimatedTokens = 1
		}
	}
	slotID := requestID
	if slotID == "" && reserveMicros == 0 {
		slotID = uuid.NewString()
	}

	hasGlobal := gRPM > 0 || gTPM > 0 || gConc > 0
	now := l.nowUTC()
	nowMin := l.windowIndex(now)

	// Try Redis Atomic Lua script first if Redis is configured
	if l.redis != nil && l.redis.Client() != nil {
		operationID := "quota-recovery-" + uuid.NewString()
		appliedLegacyKey := quotaRecoveryReceiptKey(idCtx.OrgID, operationID, "legacy:applied")
		keys := append(acquireKeys(idCtx, nowMin), appliedLegacyKey, quotaRecoveryReceiptKey(idCtx.OrgID, operationID, "legacy:decision"))
		if hasBudget(idCtx) {
			epochs, err := l.budgetSpendEpochs(ctx, idCtx.OrgID, idCtx.VirtualKeyID, idCtx.TeamID, idCtx.UserID)
			if err != nil {
				return nil, nil, nil, limiterUnavailableError()
			}
			keys[3] = spendEpochKey(keys[3], epochs.Key)
			keys[7] = spendEpochKey(keys[7], epochs.Team)
			keys[11] = spendEpochKey(keys[11], epochs.User)
			keys[15] = spendEpochKey(keys[15], epochs.Org)
		}
		argv := []any{
			idCtx.KeyRPMLimit, idCtx.KeyTPMLimit, idCtx.KeyMaxConcurrent, idCtx.KeyMaxBudgetMicros, idCtx.KeySpentMicros,
			idCtx.TeamRPMLimit, idCtx.TeamTPMLimit, idCtx.TeamMaxConcurrent, idCtx.TeamMaxBudgetMicros, idCtx.TeamSpentMicros,
			idCtx.UserRPMLimit, idCtx.UserTPMLimit, idCtx.UserMaxConcurrent, idCtx.UserMaxBudgetMicros, idCtx.UserSpentMicros,
			idCtx.OrgRPMLimit, idCtx.OrgTPMLimit, idCtx.OrgMaxConcurrent, idCtx.OrgMaxBudgetMicros, idCtx.OrgSpentMicros,
			estimatedTokens, l.windowSec * 2, l.concTTLSec, reserveMicros, slotID, 3600, operationID,
		}

		gKeys := globalAcquireKeys(nowMin)
		if hasGlobal {
			gKeys = append(gKeys, globalQuotaRecoveryReceiptKey(operationID, "applied"), globalQuotaRecoveryReceiptKey(operationID, "decision"))
		}
		recoverySteps := legacyQuotaRecoverySteps(idCtx, estimatedTokens, slotID, operationID, keys, gKeys, hasGlobal, gRPM, gTPM, gConc)
		journalID := ""
		if l.quotaRecoveryMode == QuotaRecoveryModeAll || (l.quotaRecoveryMode == QuotaRecoveryModeMultiStage && hasGlobal) {
			var recoveryErr error
			journalID, recoveryErr = l.beginQuotaRecovery(ctx, operationID, requestID, idCtx.OrgID, recoverySteps)
			if recoveryErr != nil {
				return nil, nil, nil, recoveryErr
			}
		}

		res, err := l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
			rCtx, cancel := l.withRedisTimeout(ctx)
			defer cancel()
			return l.checkScript.Run(rCtx, rdb, keys, argv...).Slice()
		})
		if err == nil {
			if slice, ok := res.([]any); ok && len(slice) >= 2 {
				allowed, _ := slice[0].(int64)
				reason, _ := slice[1].(string)
				if allowed == 0 {
					if completeErr := l.completeQuotaRecovery(ctx, journalID); completeErr != nil {
						return nil, nil, nil, completeErr
					}
					return nil, nil, nil, parseLuaDenyError(reason, slice, now)
				}
				meta := parseLuaAllowMeta(slice)

				rollbackOrg := func() error {
					rbKeys := append(rollbackKeys(keys),
						quotaRecoveryReceiptKey(idCtx.OrgID, operationID, "legacy:applied"),
						quotaRecoveryReceiptKey(idCtx.OrgID, operationID, "legacy:compensated"))
					rbArgv := append([]any{
						estimatedTokens, slotID,
						idCtx.TeamRPMLimit, idCtx.TeamTPMLimit, idCtx.TeamMaxConcurrent,
						idCtx.UserRPMLimit, idCtx.UserTPMLimit, idCtx.UserMaxConcurrent,
						idCtx.OrgRPMLimit, idCtx.OrgTPMLimit, idCtx.OrgMaxConcurrent,
					}, operationID)
					_, err := l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
						rCtx, cancel := l.withRedisTimeout(context.Background())
						defer cancel()
						return l.rollbackScr.Run(rCtx, rdb, rbKeys, rbArgv...).Result()
					})
					return err
				}
				if hasGlobal {
					gRes, gErr := l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
						rCtx, cancel := l.withRedisTimeout(ctx)
						defer cancel()
						return l.checkGlobalScript.Run(rCtx, rdb, gKeys, gRPM, gTPM, gConc, estimatedTokens, l.windowSec*2, l.concTTLSec, slotID, operationID).Slice()
					})
					if gErr != nil {
						_ = rollbackOrg()
						if fallbackLocal {
							return l.acquireLocal(idCtx, estimatedTokens, reserveMicros, slotID, nowMin, gRPM, gTPM, gConc)
						}
						return nil, nil, nil, limiterUnavailableError()
					}
					if gSlice, ok := gRes.([]any); ok && len(gSlice) >= 2 {
						gAllowed, _ := gSlice[0].(int64)
						gReason, _ := gSlice[1].(string)
						if gAllowed == 0 {
							if rollbackOrg() == nil {
								if completeErr := l.completeQuotaRecovery(ctx, journalID); completeErr != nil {
									return nil, nil, nil, completeErr
								}
							}
							return nil, nil, nil, parseLuaDenyError(gReason, gSlice, now)
						}
						meta = MergeRateLimitMetadata(meta, parseLuaAllowMeta(gSlice))
					} else {
						_ = rollbackOrg()
						if fallbackLocal {
							return l.acquireLocal(idCtx, estimatedTokens, reserveMicros, slotID, nowMin, gRPM, gTPM, gConc)
						}
						return nil, nil, nil, limiterUnavailableError()
					}
				}

				var settledOrRolledBack sync.Once
				rollbackAll := func() {
					settledOrRolledBack.Do(func() {
						_ = rollbackOrg()
						if hasGlobal {
							_, _ = l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
								rCtx, cancel := l.withRedisTimeout(context.Background())
								defer cancel()
								return l.rollbackGlobalScr.Run(rCtx, rdb, append(slices.Clone(gKeys[:4]), globalQuotaRecoveryReceiptKey(operationID, "compensated")), gRPM, gTPM, gConc, estimatedTokens, slotID, operationID).Result()
							})
						}
					})
				}
				if completeErr := l.completeQuotaRecovery(ctx, journalID); completeErr != nil {
					rollbackAll()
					return nil, nil, nil, completeErr
				}
				return func(actualTokens int, actualCostMicros int64) {
					settledOrRolledBack.Do(func() {
						delta := actualTokens - estimatedTokens
						resKeys := append(reconcileKeys(keys), quotaRecoveryReceiptKey(idCtx.OrgID, operationID, "legacy:settled"))
						settle := []any{delta, l.windowSec * 2, slotID, actualCostMicros, reserveMicros, "1"}
						if actualTokens < 0 {
							settle[3] = int64(-1)
						} else if reserveMicros > 0 {
							// Keep the reservation available to the durable spend worker unless
							// the fast path can settle it in the committed budget epoch.
							settle[3] = int64(-2)
							if actualCostMicros >= 0 && settlementID != "" {
								settleCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
								current, err := l.currentSpendKeys(settleCtx, idCtx.VirtualKeyID, idCtx.TeamID, idCtx.UserID, idCtx.OrgID)
								cancel()
								if err == nil {
									copy(resKeys[20:24], current[:4])
									tag := orgHashTag(idCtx.OrgID)
									resKeys = append(resKeys, fmt.Sprintf("gw:spend:applied:%s:%s", tag, settlementID))
									settle[3] = actualCostMicros
								}
							}
						}
						_, _ = l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
							rCtx, cancel := l.withRedisTimeout(context.Background())
							defer cancel()
							return l.reconcileScr.Run(rCtx, rdb, resKeys, settle...).Result()
						})
						if hasGlobal {
							_, _ = l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
								rCtx, cancel := l.withRedisTimeout(context.Background())
								defer cancel()
								return l.reconcileGlobalScr.Run(rCtx, rdb, []string{gKeys[2], gKeys[1], globalQuotaRecoveryReceiptKey(operationID, "settled")}, delta, l.windowSec*2, gTPM, gConc, slotID).Result()
							})
						}
					})
				}, rollbackAll, meta, nil
			}
		}
	}

	if fallbackLocal {
		return l.acquireLocal(idCtx, estimatedTokens, reserveMicros, slotID, nowMin, gRPM, gTPM, gConc)
	}
	if hasConfiguredLimits(idCtx) || hasGlobal {
		return nil, nil, nil, limiterUnavailableError()
	}
	return func(int, int64) {}, func() {}, nil, nil
}

type localBudgetScope struct {
	key     string
	maxB    int64
	dbFloor int64
	errCode string
}

type localQuotaCheck struct {
	bucket  map[string]int
	key     string
	delta   int
	limit   int
	errCode string
	always  bool
}

func (l *Limiter) acquireLocal(idCtx *domain.IdentityContext, estimatedTokens int, reserveMicros int64, requestID string, nowMin int64, gRPM, gTPM, gConc int) (func(int, int64), func(), *domain.RateLimitHeaderMetadata, error) {
	l.localMu.Lock()
	defer l.localMu.Unlock()

	if l.localWindowMin != nowMin {
		l.localWindowMin = nowMin
		clear(l.localRPM)
		clear(l.localTPM)
	}

	bScopes := buildLocalBudgetScopes(idCtx)
	if err := l.validateLocalBudgetsLocked(bScopes, reserveMicros, requestID); err != nil {
		return nil, nil, nil, err
	}

	checks := l.buildLocalQuotaChecks(idCtx, estimatedTokens, gRPM, gTPM, gConc)
	now := l.nowUTC()
	retryMin := int(l.windowRetrySeconds(now))
	for _, qc := range checks {
		if qc.limit > 0 && qc.bucket[qc.key]+qc.delta > qc.limit {
			return nil, nil, nil, buildQuotaDenyError(qc.errCode, int64(qc.bucket[qc.key]), int64(qc.limit), int64(retryMin), now)
		}
	}

	for _, qc := range checks {
		if qc.always || qc.limit > 0 {
			qc.bucket[qc.key] += qc.delta
		}
	}

	meta := computeLocalQuotaMetaLocked(checks, retryMin)
	l.recordLocalBudgetReservationsLocked(bScopes, reserveMicros, requestID)

	var once sync.Once
	rollbackLocal := func() {
		once.Do(func() {
			l.rollbackLocalAcquired(checks, bScopes, requestID, nowMin)
		})
	}
	releaseLocal := func(actualTokens int, actualCostMicros int64) {
		once.Do(func() {
			l.releaseLocalAcquired(idCtx, bScopes, estimatedTokens, requestID, nowMin, actualTokens, actualCostMicros)
		})
	}
	return releaseLocal, rollbackLocal, &meta, nil
}

func buildLocalBudgetScopes(idCtx *domain.IdentityContext) []localBudgetScope {
	return []localBudgetScope{
		{key: "key:" + idCtx.VirtualKeyID, maxB: idCtx.KeyMaxBudgetMicros, dbFloor: idCtx.KeySpentMicros, errCode: "KEY_BUDGET_EXCEEDED"},
		{key: "team:" + idCtx.TeamID, maxB: idCtx.TeamMaxBudgetMicros, dbFloor: idCtx.TeamSpentMicros, errCode: "TEAM_BUDGET_EXCEEDED"},
		{key: "user:" + idCtx.UserID, maxB: idCtx.UserMaxBudgetMicros, dbFloor: idCtx.UserSpentMicros, errCode: "USER_BUDGET_EXCEEDED"},
		{key: "org:" + idCtx.OrgID, maxB: idCtx.OrgMaxBudgetMicros, dbFloor: idCtx.OrgSpentMicros, errCode: "ORG_BUDGET_EXCEEDED"},
	}
}

func (l *Limiter) buildLocalQuotaChecks(idCtx *domain.IdentityContext, estimatedTokens, gRPM, gTPM, gConc int) []localQuotaCheck {
	return []localQuotaCheck{
		{l.localRPM, "key:" + idCtx.VirtualKeyID, 1, idCtx.KeyRPMLimit, "KEY_RPM_EXCEEDED", true},
		{l.localTPM, "key:" + idCtx.VirtualKeyID, estimatedTokens, idCtx.KeyTPMLimit, "KEY_TPM_EXCEEDED", true},
		{l.localConc, "key:" + idCtx.VirtualKeyID, 1, idCtx.KeyMaxConcurrent, "KEY_CONCURRENCY_EXCEEDED", true},
		{l.localRPM, "team:" + idCtx.TeamID, 1, idCtx.TeamRPMLimit, "TEAM_RPM_EXCEEDED", false},
		{l.localTPM, "team:" + idCtx.TeamID, estimatedTokens, idCtx.TeamTPMLimit, "TEAM_TPM_EXCEEDED", false},
		{l.localConc, "team:" + idCtx.TeamID, 1, idCtx.TeamMaxConcurrent, "TEAM_CONCURRENCY_EXCEEDED", false},
		{l.localRPM, "user:" + idCtx.UserID, 1, idCtx.UserRPMLimit, "USER_RPM_EXCEEDED", false},
		{l.localTPM, "user:" + idCtx.UserID, estimatedTokens, idCtx.UserTPMLimit, "USER_TPM_EXCEEDED", false},
		{l.localConc, "user:" + idCtx.UserID, 1, idCtx.UserMaxConcurrent, "USER_CONCURRENCY_EXCEEDED", false},
		{l.localRPM, "org:" + idCtx.OrgID, 1, idCtx.OrgRPMLimit, "ORG_RPM_EXCEEDED", false},
		{l.localTPM, "org:" + idCtx.OrgID, estimatedTokens, idCtx.OrgTPMLimit, "ORG_TPM_EXCEEDED", false},
		{l.localConc, "org:" + idCtx.OrgID, 1, idCtx.OrgMaxConcurrent, "ORG_CONCURRENCY_EXCEEDED", false},
		{l.localRPM, "global", 1, gRPM, "GLOBAL_RPM_EXCEEDED", false},
		{l.localTPM, "global", estimatedTokens, gTPM, "GLOBAL_TPM_EXCEEDED", false},
		{l.localConc, "global", 1, gConc, "GLOBAL_CONCURRENCY_EXCEEDED", false},
	}
}

func (l *Limiter) validateLocalBudgetsLocked(bScopes []localBudgetScope, reserveMicros int64, requestID string) error {
	for _, bs := range bScopes {
		if bs.dbFloor > l.localSpent[bs.key] {
			l.localSpent[bs.key] = bs.dbFloor
		}
		if bs.maxB <= 0 {
			continue
		}
		if reserveMicros <= 0 || requestID == "" {
			return toQuotaError("BUDGET_ESTIMATE_REQUIRED")
		}
		resMap := l.localReservations[bs.key]
		if resMap != nil {
			if _, exists := resMap[requestID]; exists {
				return toQuotaError("BUDGET_RESERVATION_CONFLICT")
			}
		}
		var reserved int64
		for _, amt := range resMap {
			reserved += amt
		}
		if l.localSpent[bs.key]+reserved+reserveMicros > bs.maxB {
			return toQuotaError(bs.errCode)
		}
	}
	return nil
}

func computeLocalQuotaMetaLocked(checks []localQuotaCheck, retryMin int) domain.RateLimitHeaderMetadata {
	var meta domain.RateLimitHeaderMetadata
	for _, qc := range checks {
		if qc.limit <= 0 {
			continue
		}
		rem := max(qc.limit-qc.bucket[qc.key], 0)
		if strings.HasSuffix(qc.errCode, "_RPM_EXCEEDED") {
			if meta.LimitRequests == 0 || rem < meta.RemainingRequests {
				meta.LimitRequests = qc.limit
				meta.RemainingRequests = rem
				meta.ResetRequestsSeconds = retryMin
			}
		} else if strings.HasSuffix(qc.errCode, "_TPM_EXCEEDED") {
			if meta.LimitTokens == 0 || rem < meta.RemainingTokens {
				meta.LimitTokens = qc.limit
				meta.RemainingTokens = rem
				meta.ResetTokensSeconds = retryMin
			}
		}
	}
	return meta
}

func (l *Limiter) recordLocalBudgetReservationsLocked(bScopes []localBudgetScope, reserveMicros int64, requestID string) {
	if reserveMicros <= 0 || requestID == "" {
		return
	}
	for _, bs := range bScopes {
		if bs.maxB > 0 {
			if l.localReservations[bs.key] == nil {
				l.localReservations[bs.key] = make(map[string]int64)
			}
			l.localReservations[bs.key][requestID] = reserveMicros
		}
	}
}

func (l *Limiter) rollbackLocalAcquired(checks []localQuotaCheck, bScopes []localBudgetScope, requestID string, nowMin int64) {
	l.localMu.Lock()
	defer l.localMu.Unlock()

	for _, qc := range checks {
		if !qc.always && qc.limit <= 0 {
			continue
		}
		isConc := strings.HasSuffix(qc.errCode, "_CONCURRENCY_EXCEEDED")
		if isConc || l.localWindowMin == nowMin {
			qc.bucket[qc.key] = max(qc.bucket[qc.key]-qc.delta, 0)
		}
	}
	if requestID == "" {
		return
	}
	for _, bs := range bScopes {
		if resMap := l.localReservations[bs.key]; resMap != nil {
			delete(resMap, requestID)
		}
	}
}

func (l *Limiter) releaseLocalAcquired(
	idCtx *domain.IdentityContext,
	bScopes []localBudgetScope,
	estimatedTokens int,
	requestID string,
	nowMin int64,
	actualTokens int,
	actualCostMicros int64,
) {
	l.localMu.Lock()
	defer l.localMu.Unlock()

	scopeKeys := []string{
		"key:" + idCtx.VirtualKeyID,
		"team:" + idCtx.TeamID,
		"user:" + idCtx.UserID,
		"org:" + idCtx.OrgID,
		"global",
	}
	for _, ck := range scopeKeys {
		if l.localConc[ck] > 0 {
			l.localConc[ck]--
		}
	}
	if l.localWindowMin == nowMin && actualTokens >= 0 {
		delta := actualTokens - estimatedTokens
		for _, tk := range scopeKeys {
			if _, ok := l.localTPM[tk]; ok {
				l.localTPM[tk] = max(l.localTPM[tk]+delta, 0)
			}
		}
	}
	if requestID == "" {
		return
	}
	for _, bs := range bScopes {
		if resMap := l.localReservations[bs.key]; resMap != nil {
			delete(resMap, requestID)
		}
		if actualTokens >= 0 && actualCostMicros > 0 {
			l.localSpent[bs.key] += actualCostMicros
		}
	}
}

func hasConfiguredLimits(idCtx *domain.IdentityContext) bool {
	return idCtx != nil && (idCtx.KeyRPMLimit > 0 || idCtx.KeyTPMLimit > 0 || idCtx.KeyMaxConcurrent > 0 || idCtx.KeyMaxBudgetMicros > 0 ||
		idCtx.TeamRPMLimit > 0 || idCtx.TeamTPMLimit > 0 || idCtx.TeamMaxConcurrent > 0 || idCtx.TeamMaxBudgetMicros > 0 ||
		idCtx.UserRPMLimit > 0 || idCtx.UserTPMLimit > 0 || idCtx.UserMaxConcurrent > 0 || idCtx.UserMaxBudgetMicros > 0 ||
		idCtx.OrgRPMLimit > 0 || idCtx.OrgTPMLimit > 0 || idCtx.OrgMaxConcurrent > 0 || idCtx.OrgMaxBudgetMicros > 0)
}

func limiterUnavailableError() *domain.GatewayError {
	return &domain.GatewayError{StatusCode: http.StatusServiceUnavailable, Type: domain.ErrorTypeRateLimit, Code: "rate_limiter_unavailable", Message: "Distributed rate limiter is unavailable; request rejected to preserve configured quotas", RetryAfterSec: 5}
}

func hasBudget(idCtx *domain.IdentityContext) bool {
	return idCtx != nil && (idCtx.KeyMaxBudgetMicros > 0 || idCtx.TeamMaxBudgetMicros > 0 || idCtx.UserMaxBudgetMicros > 0 || idCtx.OrgMaxBudgetMicros > 0)
}

func budgetUnavailableError() *domain.GatewayError {
	return &domain.GatewayError{StatusCode: http.StatusServiceUnavailable, Type: domain.ErrorTypeBudgetExceeded, Code: "budget_reservation_unavailable", Message: "A safe distributed budget reservation could not be made before dispatch", RetryAfterSec: 5}
}

// RecordSpendIncrement updates real-time spend counters in Redis so subsequent admissions observe completed spend.
func (l *Limiter) RecordSpendIncrement(ctx context.Context, keyID, teamID, orgID string, costMicros int64) {
	_ = l.RecordSpendIncrementForEvent(ctx, "", "", keyID, teamID, orgID, costMicros)
}

// RecordSpendIncrementForRequest atomically replaces a matching request's
// outstanding reservations with its actual cost and updates all spend scopes.
func (l *Limiter) RecordSpendIncrementForRequest(ctx context.Context, requestID, keyID, teamID, orgID string, costMicros int64) error {
	return l.RecordSpendIncrementForEvent(ctx, "", requestID, keyID, teamID, orgID, costMicros)
}

// RecordSpendIncrementForEvent idempotently applies spend for eventID (falling back to requestID)
// and atomically removes any matching request reservations across key, team, and org scopes.
func (l *Limiter) RecordSpendIncrementForEvent(ctx context.Context, eventID, requestID, keyID, teamID, orgID string, costMicros int64) error {
	return l.RecordSpendIncrementForUserEvent(ctx, eventID, requestID, keyID, teamID, "", orgID, costMicros)
}

// RecordSpendIncrementForUserEvent idempotently applies spend for eventID (falling back to requestID)
// and atomically removes any matching request reservations across key, team, user, and org scopes.
func (l *Limiter) RecordSpendIncrementForUserEvent(ctx context.Context, eventID, requestID, keyID, teamID, userID, orgID string, costMicros int64) error {
	if costMicros <= 0 && requestID == "" {
		return nil
	}
	if l.redis == nil || l.redis.Client() == nil {
		return nil
	}
	keys, argv, err := l.buildSpendEventArgs(ctx, SpendIncrementEvent{
		EventID:      eventID,
		RequestID:    requestID,
		VirtualKeyID: keyID,
		TeamID:       teamID,
		UserID:       userID,
		OrgID:        orgID,
		CostMicros:   costMicros,
	})
	if err != nil {
		return err
	}
	_, err = l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
		rCtx, cancel := l.withRedisTimeout(ctx)
		defer cancel()
		return l.spendScr.Run(rCtx, rdb, keys, argv...).Result()
	})
	return err
}

func (l *Limiter) buildSpendEventArgs(ctx context.Context, ev SpendIncrementEvent) ([]string, []any, error) {
	effectiveEventID := ev.EventID
	if effectiveEventID == "" {
		effectiveEventID = ev.RequestID
	}
	keys, err := l.currentSpendKeys(ctx, ev.VirtualKeyID, ev.TeamID, ev.UserID, ev.OrgID)
	if err != nil {
		return nil, nil, err
	}
	if effectiveEventID != "" {
		tag := orgHashTag(ev.OrgID)
		keys = append(keys, fmt.Sprintf("gw:spend:applied:%s:%s", tag, effectiveEventID))
	}
	return keys, []any{ev.RequestID, ev.CostMicros, effectiveEventID}, nil
}

// RecordSpendIncrementsBatch pipelines multiple spend settlement scripts over Redis
// and returns a per-event error slice matching the input order.
func (l *Limiter) RecordSpendIncrementsBatch(ctx context.Context, events []SpendIncrementEvent) []error {
	errs := make([]error, len(events))
	if len(events) == 0 || l == nil || l.redis == nil || l.redis.Client() == nil {
		return errs
	}
	type spendArgs struct {
		keys []string
		args []any
	}
	calls := make([]spendArgs, len(events))
	for i, event := range events {
		if event.CostMicros <= 0 && event.RequestID == "" {
			continue
		}
		calls[i].keys, calls[i].args, errs[i] = l.buildSpendEventArgs(ctx, event)
	}
	_, execErr := l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
		rCtx, cancel := l.withRedisTimeout(ctx)
		defer cancel()
		if err := l.spendScr.Load(rCtx, rdb).Err(); err != nil {
			return nil, err
		}
		cmds := make([]*redis.Cmd, len(events))
		_, pipeErr := rdb.Pipelined(rCtx, func(pipe redis.Pipeliner) error {
			for i, call := range calls {
				if len(call.keys) == 0 {
					continue
				}
				cmds[i] = l.spendScr.EvalSha(rCtx, pipe, call.keys, call.args...)
			}
			return nil
		})
		for i, cmd := range cmds {
			if cmd == nil {
				continue
			}
			if err := cmd.Err(); err != nil {
				if strings.Contains(err.Error(), "NOSCRIPT") {
					call := calls[i]
					errs[i] = l.spendScr.Run(rCtx, rdb, call.keys, call.args...).Err()
					continue
				}
				errs[i] = err
			} else if pipeErr != nil {
				errs[i] = pipeErr
			}
		}
		return nil, pipeErr
	})
	if execErr != nil {
		for i, ev := range events {
			if (ev.CostMicros > 0 || ev.RequestID != "") && errs[i] == nil {
				errs[i] = execErr
			}
		}
	}
	return errs
}

// RenewReservationLease extends the expiration of active budget reservations
// matching requestID across key, team, user, and org reservation sorted sets.
func (l *Limiter) RenewReservationLease(ctx context.Context, idCtx *domain.IdentityContext, requestID string, ttlSec int) error {
	if idCtx == nil || requestID == "" {
		return nil
	}
	if ttlSec <= 0 {
		ttlSec = 3600
	}
	if l.redis == nil || l.redis.Client() == nil {
		if hasBudget(idCtx) {
			return limiterUnavailableError()
		}
		return nil
	}
	tag := orgHashTag(idCtx.OrgID)
	keyResZ, keyResS, keyResA := reservationTuple(fmt.Sprintf("gw:budget:%s:reservations:key:%s", tag, idCtx.VirtualKeyID))
	teamResZ, teamResS, teamResA := reservationTuple(fmt.Sprintf("gw:budget:%s:reservations:team:%s", tag, idCtx.TeamID))
	userResZ, userResS, userResA := reservationTuple(fmt.Sprintf("gw:budget:%s:reservations:user:%s", tag, idCtx.UserID))
	orgResZ, orgResS, orgResA := reservationTuple(fmt.Sprintf("gw:budget:%s:reservations:org:%s", tag, idCtx.OrgID))
	keys := []string{
		keyResZ, keyResS, keyResA,
		teamResZ, teamResS, teamResA,
		userResZ, userResS, userResA,
		orgResZ, orgResS, orgResA,
	}
	_, err := l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
		rCtx, cancel := l.withRedisTimeout(ctx)
		defer cancel()
		return l.renewScr.Run(rCtx, rdb, keys, requestID, ttlSec).Result()
	})
	return err
}

// ResetSpendCounters deletes live Redis spend counters for the given entity IDs
// after their budget reset period rolls over.
func (l *Limiter) ResetSpendCounters(ctx context.Context, events []storage.BudgetResetEvent) error {
	if l == nil || len(events) == 0 {
		return nil
	}
	for _, event := range events {
		if event.ID == "" || event.EntityID == "" || event.OrgID == "" {
			return fmt.Errorf("invalid budget reset event")
		}
		switch event.Scope {
		case "org", "team", "user", "key":
		default:
			return fmt.Errorf("invalid budget reset scope %q", event.Scope)
		}
	}

	l.localMu.Lock()
	if l.localResetEvents == nil {
		l.localResetEvents = make(map[string]storage.BudgetResetEvent)
	}
	for _, event := range events {
		key := event.Scope + ":" + event.EntityID
		last := l.localResetEvents[key]
		if last.ID == event.ID || (!event.ResetAt.IsZero() && !event.ResetAt.After(last.ResetAt)) {
			continue
		}
		delete(l.localSpent, key)
		l.localResetEvents[key] = event
	}
	l.localMu.Unlock()

	if l.redis == nil || l.redis.Client() == nil {
		return nil
	}
	_, err := l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
		for _, event := range events {
			scope := event.Scope
			tag := orgHashTag(event.OrgID)
			spendKey := fmt.Sprintf("gw:spend:%s:%s:%s", tag, scope, event.EntityID)
			markerKey := fmt.Sprintf("gw:spend-reset:%s:%s:%s:%s", tag, scope, event.EntityID, event.ID)
			if _, err := func() (any, error) {
				rCtx, cancel := l.withRedisTimeout(ctx)
				defer cancel()
				return l.resetBudgetScr.Run(rCtx, rdb, []string{spendKey, markerKey}, event.ID, 7776000).Result()
			}(); err != nil {
				return nil, err
			}
		}
		return nil, nil
	})
	return err
}

func toQuotaError(code string) *domain.GatewayError {
	if code == "BUDGET_ESTIMATE_REQUIRED" {
		return budgetUnavailableError()
	}
	if strings.Contains(code, "BUDGET") {
		return &domain.GatewayError{
			StatusCode:    http.StatusTooManyRequests,
			Type:          domain.ErrorTypeBudgetExceeded,
			Code:          strings.ToLower(code),
			Message:       fmt.Sprintf("Configured financial spend budget exceeded (%s)", code),
			RetryAfterSec: 60,
		}
	}
	return &domain.GatewayError{
		StatusCode:    http.StatusTooManyRequests,
		Type:          domain.ErrorTypeRateLimit,
		Code:          strings.ToLower(code),
		Message:       fmt.Sprintf("Rate limit or quota exceeded (%s)", code),
		RetryAfterSec: 15,
	}
}

// MergeRateLimitMetadata combines two RateLimitHeaderMetadata values, retaining the tightest
// remaining request and token windows across multiple quota passes.
func MergeRateLimitMetadata(a, b *domain.RateLimitHeaderMetadata) *domain.RateLimitHeaderMetadata {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	out := *a
	if b.LimitRequests > 0 && (out.LimitRequests == 0 || b.RemainingRequests < out.RemainingRequests) {
		out.LimitRequests = b.LimitRequests
		out.RemainingRequests = b.RemainingRequests
		out.ResetRequestsSeconds = b.ResetRequestsSeconds
	}
	if b.LimitTokens > 0 && (out.LimitTokens == 0 || b.RemainingTokens < out.RemainingTokens) {
		out.LimitTokens = b.LimitTokens
		out.RemainingTokens = b.RemainingTokens
		out.ResetTokensSeconds = b.ResetTokensSeconds
	}
	return &out
}

// ClearEntitySpend directly clears Redis and local live spend counters when an operator resets spend.
func (l *Limiter) ClearEntitySpend(ctx context.Context, scope storage.EntitySpendScope, orgID, entityID, secondaryID string) error {
	if l == nil || orgID == "" || entityID == "" {
		return nil
	}
	tag := orgHashTag(orgID)
	var keys []string
	switch scope {
	case storage.EntitySpendScopeKey:
		epochs, err := l.budgetSpendEpochs(ctx, orgID, entityID, "", "")
		if err != nil {
			return err
		}
		keys = []string{
			spendEpochKey(fmt.Sprintf("gw:spend:%s:key:%s", tag, entityID), epochs.Key),
			fmt.Sprintf("gw:dq:%s:spend:key:%s", tag, entityID),
		}
		l.localMu.Lock()
		delete(l.localSpent, "key:"+entityID)
		delete(l.localDescSpent, tag+":key:"+entityID)
		l.localMu.Unlock()
	case storage.EntitySpendScopeTeamMember:
		scopeID := entityID + ":" + secondaryID
		keys = []string{
			fmt.Sprintf("gw:dq:%s:spend:team_member:%s", tag, scopeID),
		}
		l.localMu.Lock()
		delete(l.localDescSpent, tag+":team_member:"+scopeID)
		l.localMu.Unlock()
	default:
		return fmt.Errorf("unsupported spend scope %q", scope)
	}
	if len(keys) == 0 || l.redis == nil || l.redis.Client() == nil {
		return nil
	}
	_, err := l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
		rCtx, cancel := l.withRedisTimeout(ctx)
		defer cancel()
		return rdb.Del(rCtx, keys...).Result()
	})
	return err
}

// MarkUpstream429Throttle sets a brief org/key-scoped soft throttle hint when upstream providers return 429.
func (l *Limiter) MarkUpstream429Throttle(ctx context.Context, orgID, keyID string, cooldown time.Duration) {
	if l == nil || l.redis == nil || l.redis.Client() == nil || orgID == "" || keyID == "" {
		return
	}
	if cooldown <= 0 {
		cooldown = 2 * time.Second
	}
	if cooldown > 15*time.Second {
		cooldown = 15 * time.Second
	}
	k := fmt.Sprintf("gw:rl:%s:dyn_throttle:%s", orgHashTag(orgID), keyID)
	_, _ = l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
		rCtx, cancel := l.withRedisTimeout(ctx)
		defer cancel()
		return rdb.Set(rCtx, k, "1", cooldown).Result()
	})
}

// CheckUpstream429Throttle returns (retryAfterSec, true) if the key is temporarily in dynamic 429 cooldown.
func (l *Limiter) CheckUpstream429Throttle(ctx context.Context, orgID, keyID string) (int, bool) {
	if l == nil || l.redis == nil || l.redis.Client() == nil || orgID == "" || keyID == "" {
		return 0, false
	}
	k := fmt.Sprintf("gw:rl:%s:dyn_throttle:%s", orgHashTag(orgID), keyID)
	res, err := l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
		rCtx, cancel := l.withRedisTimeout(ctx)
		defer cancel()
		return rdb.TTL(rCtx, k).Result()
	})
	if err != nil {
		return 0, false
	}
	ttl, ok := res.(time.Duration)
	if !ok || ttl <= 0 {
		return 0, false
	}
	sec := int(ttl.Seconds())
	if sec <= 0 {
		sec = 1
	}
	return sec, true
}

func parseLuaAllowMeta(slice []any) *domain.RateLimitHeaderMetadata {
	if len(slice) < 8 {
		return nil
	}
	limReq, _ := slice[2].(int64)
	remReq, _ := slice[3].(int64)
	resReq, _ := slice[4].(int64)
	limTok, _ := slice[5].(int64)
	remTok, _ := slice[6].(int64)
	resTok, _ := slice[7].(int64)
	if limReq <= 0 && limTok <= 0 {
		return nil
	}
	return &domain.RateLimitHeaderMetadata{
		LimitRequests:        int(limReq),
		RemainingRequests:    int(remReq),
		ResetRequestsSeconds: int(resReq),
		LimitTokens:          int(limTok),
		RemainingTokens:      int(remTok),
		ResetTokensSeconds:   int(resTok),
	}
}

func parseLuaDenyError(code string, slice []any, now time.Time) *domain.GatewayError {
	var cur, lim, retryAfter int64
	if len(slice) >= 3 {
		cur, _ = slice[2].(int64)
	}
	if len(slice) >= 4 {
		lim, _ = slice[3].(int64)
	}
	if len(slice) >= 5 {
		retryAfter, _ = slice[4].(int64)
	}
	return buildQuotaDenyError(code, cur, lim, retryAfter, now)
}

func buildQuotaDenyError(code string, current, limit, retryAfter int64, now time.Time) *domain.GatewayError {
	gwErr := toQuotaError(code)
	if retryAfter > 0 {
		gwErr.RetryAfterSec = int(retryAfter)
	}
	if code == "BUDGET_ESTIMATE_REQUIRED" {
		return gwErr
	}
	scope, limitType := parseScopeAndLimitType(code)
	resetSec := gwErr.RetryAfterSec
	meta := &domain.RateLimitHeaderMetadata{
		Scope:     scope,
		LimitType: limitType,
		ResetAt:   now.UTC().Add(time.Duration(resetSec) * time.Second).Format(time.RFC3339),
	}
	rem := int(limit - current)
	if rem < 0 {
		rem = 0
	}
	switch limitType {
	case "rpm", "rpd":
		meta.LimitRequests = int(limit)
		meta.RemainingRequests = rem
		meta.ResetRequestsSeconds = resetSec
	case "tpm", "itpm", "otpm", "tpd":
		meta.LimitTokens = int(limit)
		meta.RemainingTokens = rem
		meta.ResetTokensSeconds = resetSec
	}
	gwErr.RateLimitMeta = meta
	return gwErr
}

func parseScopeAndLimitType(code string) (string, string) {
	upper := strings.ToUpper(strings.TrimSpace(code))
	suffixes := []struct {
		suffix string
		typ    string
	}{
		{"_RPM_EXCEEDED", "rpm"},
		{"_RPD_EXCEEDED", "rpd"},
		{"_TPM_EXCEEDED", "tpm"},
		{"_ITPM_EXCEEDED", "itpm"},
		{"_OTPM_EXCEEDED", "otpm"},
		{"_TPD_EXCEEDED", "tpd"},
		{"_CONCURRENCY_EXCEEDED", "concurrency"},
		{"_ITERATIONS_EXCEEDED", "iterations"},
		{"_BUDGET_EXCEEDED", "budget"},
	}
	for _, s := range suffixes {
		if strings.HasSuffix(upper, s.suffix) {
			scope := strings.ToLower(strings.TrimSuffix(upper, s.suffix))
			return scope, s.typ
		}
	}
	return "", ""
}
