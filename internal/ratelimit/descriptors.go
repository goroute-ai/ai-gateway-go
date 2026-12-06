package ratelimit

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
)

//go:embed scripts/check_descriptors.lua
var checkDescriptorsLua string

//go:embed scripts/reconcile_descriptors.lua
var reconcileDescriptorsLua string

//go:embed scripts/renew_descriptors.lua
var renewDescriptorsLua string

//go:embed scripts/rollback_descriptors.lua
var rollbackDescriptorsLua string

const (
	defaultDescriptorTPDTTLSec         = 86400 * 2
	defaultDescriptorIterationTTLSec   = 3600
	defaultDescriptorReservationTTLSec = 3600
	rolling24hWindowMs                 = int64(86_400_000)
)

type localIterCounter struct {
	count     int
	expiresAt time.Time
}

type localReservationEntry struct {
	amount    int64
	expiresAt time.Time
}

type localRollingSpendEntry struct {
	id     string
	tsMs   int64
	amount int64
}

// descriptorKeySet holds all Redis Cluster slot-aligned keys for a single descriptor.
type descriptorKeySet struct {
	rpm         string
	rpd         string
	tpm         string
	itpm        string
	otpm        string
	tpd         string
	conc        string
	iter        string
	spend       string
	resZSet     string
	resSum      string
	resAmounts  string
	r24hBuckets string
}

func descriptorEntityKey(d domain.RateLimitDescriptor) string {
	scope := strings.ToLower(strings.TrimSpace(string(d.ScopeType)))
	scopeID := strings.TrimSpace(d.ScopeID)
	modelPattern := strings.TrimSpace(d.ModelPattern)
	base := fmt.Sprintf("%s:%s", scope, scopeID)
	if modelPattern != "" && modelPattern != "*" {
		base = fmt.Sprintf("%s:model:%s", base, modelPattern)
	}
	if wt := strings.ToLower(strings.TrimSpace(string(d.WindowType))); wt != "" {
		base = fmt.Sprintf("%s:win:%s", base, wt)
	}
	if d.BudgetEpoch > 0 {
		base = fmt.Sprintf("%s:epoch:%d", base, d.BudgetEpoch)
	}
	return base
}

func buildDescriptorKeySet(orgID string, d domain.RateLimitDescriptor, nowMin int64, utcDay string) descriptorKeySet {
	tag := orgHashTag(orgID)
	entity := descriptorEntityKey(d)
	resBase := fmt.Sprintf("gw:dq:%s:res:%s", tag, entity)
	resZ, resS, resA := reservationTuple(resBase)
	return descriptorKeySet{
		rpm:         fmt.Sprintf("gw:dq:%s:rpm:%s:%d", tag, entity, nowMin),
		rpd:         fmt.Sprintf("gw:dq:%s:rpd:%s:%s", tag, entity, utcDay),
		tpm:         fmt.Sprintf("gw:dq:%s:tpm:%s:%d", tag, entity, nowMin),
		itpm:        fmt.Sprintf("gw:dq:%s:itpm:%s:%d", tag, entity, nowMin),
		otpm:        fmt.Sprintf("gw:dq:%s:otpm:%s:%d", tag, entity, nowMin),
		tpd:         fmt.Sprintf("gw:dq:%s:tpd:%s:%s", tag, entity, utcDay),
		conc:        fmt.Sprintf("gw:dq:%s:zconc:%s", tag, entity),
		iter:        fmt.Sprintf("gw:dq:%s:iter:%s", tag, entity),
		spend:       fmt.Sprintf("gw:dq:%s:spend:%s", tag, entity),
		resZSet:     resZ,
		resSum:      resS,
		resAmounts:  resA,
		r24hBuckets: fmt.Sprintf("gw:dq:%s:roll24h:v2:%s:buckets", tag, entity),
	}
}

func descriptorCheckKeys(orgID string, descriptors []domain.RateLimitDescriptor, now time.Time, windowSec int64) []string {
	nowUTC := now.UTC()
	if windowSec <= 0 {
		windowSec = 60
	}
	nowMin := nowUTC.Unix() / windowSec
	utcDay := nowUTC.Format("20060102")
	keys := make([]string, 0, len(descriptors)*13)
	for _, d := range descriptors {
		ks := buildDescriptorKeySet(orgID, d, nowMin, utcDay)
		keys = append(keys,
			ks.rpm,
			ks.tpm,
			ks.itpm,
			ks.otpm,
			ks.tpd,
			ks.conc,
			ks.iter,
			ks.spend,
			ks.resZSet,
			ks.resSum,
			ks.resAmounts,
			ks.r24hBuckets,
			ks.rpd,
		)
	}
	return keys
}

func descriptorReconcileKeys(orgID string, descriptors []domain.RateLimitDescriptor, now time.Time, windowSec int64) []string {
	nowUTC := now.UTC()
	if windowSec <= 0 {
		windowSec = 60
	}
	nowMin := nowUTC.Unix() / windowSec
	utcDay := nowUTC.Format("20060102")
	keys := make([]string, 0, len(descriptors)*10)
	for _, d := range descriptors {
		ks := buildDescriptorKeySet(orgID, d, nowMin, utcDay)
		keys = append(keys,
			ks.tpm,
			ks.itpm,
			ks.otpm,
			ks.tpd,
			ks.conc,
			ks.spend,
			ks.resZSet,
			ks.resSum,
			ks.resAmounts,
			ks.r24hBuckets,
		)
	}
	return keys
}

// budgetOnlyDescriptors strips every non-monetary quota dimension so budget
// enforcement can continue when rate limiting is globally disabled.
func budgetOnlyDescriptors(descriptors []domain.RateLimitDescriptor) []domain.RateLimitDescriptor {
	if len(descriptors) == 0 {
		return nil
	}
	out := make([]domain.RateLimitDescriptor, 0, len(descriptors))
	for _, d := range descriptors {
		d.RPMLimit = 0
		d.RPDLimit = 0
		d.TPMLimit = 0
		d.ITPMLimit = 0
		d.OTPMLimit = 0
		d.TPDLimit = 0
		d.MaxConcurrent = 0
		d.MaxIterations = 0
		if d.MaxBudgetMicros > 0 {
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeDescriptors(orgID string, descriptors []domain.RateLimitDescriptor) ([]domain.RateLimitDescriptor, error) {
	if len(descriptors) == 0 {
		return nil, nil
	}
	active := make([]domain.RateLimitDescriptor, 0, len(descriptors))
	for i, d := range descriptors {
		if !d.HasLimits() {
			continue
		}
		d.ScopeType = domain.QuotaScopeType(strings.ToLower(strings.TrimSpace(string(d.ScopeType))))
		if d.ScopeType == "" {
			return nil, fmt.Errorf("descriptor[%d] scope_type is required", i)
		}
		d.ScopeID = strings.TrimSpace(d.ScopeID)
		if d.ScopeID == "" && d.ScopeType == domain.QuotaScopeOrg && strings.TrimSpace(orgID) != "" {
			d.ScopeID = strings.TrimSpace(orgID)
		}
		if d.ScopeID == "" {
			return nil, fmt.Errorf("descriptor[%d] scope_id is required", i)
		}
		d.ModelPattern = strings.TrimSpace(d.ModelPattern)
		if d.ModelPattern == "" {
			d.ModelPattern = "*"
		}
		active = append(active, d)
	}
	return active, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (l *Limiter) nowUTC() time.Time {
	if l == nil {
		return time.Now().UTC()
	}
	l.mu.RLock()
	fn := l.nowFunc
	l.mu.RUnlock()
	if fn != nil {
		return fn().UTC()
	}
	return time.Now().UTC()
}

func (l *Limiter) rollingWindowLoader() RollingWindowSpendLoader {
	if l == nil {
		return nil
	}
	l.mu.RLock()
	loader := l.rollingLoader
	l.mu.RUnlock()
	return loader
}

func quotaPolicyUnavailableError() *domain.GatewayError {
	return &domain.GatewayError{
		StatusCode:    http.StatusServiceUnavailable,
		Type:          domain.ErrorTypeRateLimit,
		Code:          "quota_policy_unavailable",
		Message:       "Unable to evaluate configured quota policies",
		RetryAfterSec: 5,
	}
}

func buildCheckDescriptorArgv(
	estInput int,
	estOutput int,
	reserveMicros int64,
	reqID string,
	windowTTL int,
	concTTL int,
	now time.Time,
	active []domain.RateLimitDescriptor,
) []any {
	nowMs := now.UTC().UnixMilli()
	argv := make([]any, 0, 10+len(active)*14)
	argv = append(argv,
		len(active),
		estInput,
		estOutput,
		reserveMicros,
		reqID,
		windowTTL,
		defaultDescriptorTPDTTLSec,
		concTTL,
		defaultDescriptorReservationTTLSec,
		nowMs,
	)
	var trailingInit []any
	for _, d := range active {
		isRolling := d.WindowType == domain.BudgetWindowRolling24h
		hasInit := isRolling && d.RollingHistoryLoaded
		argv = append(argv,
			strings.ToUpper(string(d.ScopeType)),
			d.RPMLimit,
			d.TPMLimit,
			d.ITPMLimit,
			d.OTPMLimit,
			d.TPDLimit,
			d.MaxConcurrent,
			d.MaxIterations,
			descriptorIterTTL(d),
			d.MaxBudgetMicros,
			d.SpentFloorMicros,
			boolToInt(isRolling),
			boolToInt(hasInit),
			d.RPDLimit,
		)
		if hasInit {
			trailingInit = append(trailingInit, len(d.RollingEntries))
			for _, entry := range d.RollingEntries {
				eid := entry.ID
				if eid == "" {
					eid = "db"
				}
				trailingInit = append(trailingInit, eid, entry.TimestampMs, entry.AmountMicros)
			}
		}
	}
	if len(trailingInit) > 0 {
		argv = append(argv, trailingInit...)
	}
	return argv
}

func populateColdRollingDescriptors(
	ctx context.Context,
	loader RollingWindowSpendLoader,
	orgID string,
	descriptors []domain.RateLimitDescriptor,
	indices []int,
	now time.Time,
) error {
	nowMs := now.UTC().UnixMilli()
	for _, idx := range indices {
		d := &descriptors[idx]
		if d.WindowType != domain.BudgetWindowRolling24h || d.RollingHistoryLoaded {
			continue
		}
		if loader == nil {
			if d.SpentFloorMicros > 0 {
				d.RollingEntries = []domain.RollingSpendEntry{{
					ID:           "seed",
					TimestampMs:  nowMs,
					AmountMicros: d.SpentFloorMicros,
				}}
			}
			d.RollingHistoryLoaded = true
			continue
		}
		entries, err := loader(ctx, orgID, *d, now)
		if err != nil {
			return quotaPolicyUnavailableError()
		}
		d.RollingEntries = entries
		d.RollingHistoryLoaded = true
	}
	return nil
}

func descriptorIterTTL(d domain.RateLimitDescriptor) int {
	if d.WindowTTLSec > 0 {
		return d.WindowTTLSec
	}
	return defaultDescriptorIterationTTLSec
}

func toDescriptorQuotaError(code string, current, limit, retryAfter int64) *domain.GatewayError {
	gwErr := buildQuotaDenyError(code, current, limit, retryAfter, time.Now().UTC())
	if code != "BUDGET_ESTIMATE_REQUIRED" && limit > 0 {
		if strings.Contains(code, "BUDGET") {
			gwErr.Message = fmt.Sprintf("Configured financial spend budget exceeded (%s: current=%d, limit=%d)", code, current, limit)
		} else {
			gwErr.Message = fmt.Sprintf("Rate limit or quota exceeded (%s: current=%d, limit=%d)", code, current, limit)
		}
	}
	return gwErr
}

// AcquireDescriptors atomically evaluates all configured quota descriptors for an
// organization in a single all-or-nothing operation.
func (l *Limiter) AcquireDescriptors(
	ctx context.Context,
	orgID string,
	reqID string,
	estInput int,
	estOutput int,
	reserveMicros int64,
	descriptors []domain.RateLimitDescriptor,
) (func(actualInput, actualOutput int, actualCostMicros int64), error) {
	return l.AcquireDescriptorsWithSettlementID(ctx, orgID, reqID, "", estInput, estOutput, reserveMicros, descriptors)
}

// AcquireDescriptorsWithSettlementID shares a spend event ID with durable quota history.
func (l *Limiter) AcquireDescriptorsWithSettlementID(
	ctx context.Context,
	orgID string,
	reqID string,
	settlementID string,
	estInput int,
	estOutput int,
	reserveMicros int64,
	descriptors []domain.RateLimitDescriptor,
) (func(actualInput, actualOutput int, actualCostMicros int64), error) {
	rel, _, err := l.AcquireDescriptorsWithSettlementIDAndMeta(ctx, orgID, reqID, settlementID, estInput, estOutput, reserveMicros, descriptors)
	return rel, err
}

// AcquireDescriptorsWithMeta behaves like AcquireDescriptors and also returns tightest-scope
// rate-limit telemetry headers for emission on 2xx responses.
func (l *Limiter) AcquireDescriptorsWithMeta(
	ctx context.Context,
	orgID string,
	reqID string,
	estInput int,
	estOutput int,
	reserveMicros int64,
	descriptors []domain.RateLimitDescriptor,
) (func(actualInput, actualOutput int, actualCostMicros int64), *domain.RateLimitHeaderMetadata, error) {
	return l.AcquireDescriptorsWithSettlementIDAndMeta(ctx, orgID, reqID, "", estInput, estOutput, reserveMicros, descriptors)
}

// AcquireDescriptorsWithSettlementIDAndMeta combines shared settlement IDs with 2xx rate-limit header metadata.
func (l *Limiter) AcquireDescriptorsWithSettlementIDAndMeta(
	ctx context.Context,
	orgID string,
	reqID string,
	settlementID string,
	estInput int,
	estOutput int,
	reserveMicros int64,
	descriptors []domain.RateLimitDescriptor,
) (func(actualInput, actualOutput int, actualCostMicros int64), *domain.RateLimitHeaderMetadata, error) {
	noop := func(int, int, int64) {}
	if l == nil {
		return noop, nil, nil
	}
	enabled, fallbackLocal, _, _, _, _ := l.configSnapshot()
	if reserveMicros < 0 {
		return nil, nil, fmt.Errorf("budget reservation requires a non-negative amount")
	}
	if estInput < 0 {
		estInput = 0
	}
	if estOutput < 0 {
		estOutput = 0
	}

	active, err := normalizeDescriptors(orgID, descriptors)
	if err != nil {
		return nil, nil, err
	}
	if !enabled {
		// rate_limit.enabled only disables RPM/TPM/RPD/TPD/concurrency/iterations.
		// Monetary descriptor budgets must still be enforced.
		active = budgetOnlyDescriptors(active)
	}
	if len(active) == 0 {
		return noop, nil, nil
	}

	slotID := reqID
	if slotID == "" && reserveMicros == 0 {
		slotID = uuid.NewString()
	}

	rollingID := "s:" + reqID
	if settlementID != "" {
		rollingID = "db:" + settlementID
	}
	now := l.nowUTC()
	windowTTL := l.windowSec * 2
	if windowTTL <= 0 {
		windowTTL = 120
	}
	concTTL := l.concTTLSec
	if concTTL <= 0 {
		concTTL = 300
	}

	if l.redis != nil && l.redis.Client() != nil {
		admissionKey := "gw:quota:" + orgHashTag(orgID) + ":admission:" + uuid.NewString()
		keys := descriptorCheckKeys(orgID, active, now, l.windowSecValue())
		// Last key stores a per-admission receipt so Redis retries do not double-admit.
		keys = append(keys, admissionKey, admissionKey+":decision")
		loader := l.rollingWindowLoader()
		var rollingIndices []int
		for i, d := range active {
			if d.WindowType == domain.BudgetWindowRolling24h && d.MaxBudgetMicros > 0 {
				rollingIndices = append(rollingIndices, i)
			}
		}

		operationID := ""
		if l.quotaRecoveryMode == QuotaRecoveryModeAll {
			operationID = "quota-recovery-" + uuid.NewString()
			var recoveryErr error
			operationID, recoveryErr = l.beginQuotaRecovery(ctx, operationID, reqID, orgID, []storage.QuotaCompensation{
				descriptorQuotaRecoveryStep(orgID, active, now, l.windowSecValue(), slotID, operationID, admissionKey, estInput, estOutput),
			})
			if recoveryErr != nil {
				return nil, nil, recoveryErr
			}
		}

		for attempt := 0; attempt < 2; attempt++ {
			argv := buildCheckDescriptorArgv(estInput, estOutput, reserveMicros, slotID, windowTTL, concTTL, now, active)

			res, execErr := l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
				rCtx, cancel := l.withRedisTimeout(ctx)
				defer cancel()
				return l.checkDescriptorsScr.Run(rCtx, rdb, keys, argv...).Slice()
			})
			if execErr != nil {
				break
			}
			slice, ok := res.([]any)
			if !ok || len(slice) < 2 {
				break
			}
			allowed, _ := slice[0].(int64)
			reason, _ := slice[1].(string)
			if allowed == 0 {
				if reason == "ROLLING_WINDOW_COLD" && attempt == 0 && len(rollingIndices) > 0 {
					if loadErr := populateColdRollingDescriptors(ctx, loader, orgID, active, rollingIndices, now); loadErr != nil {
						return nil, nil, loadErr
					}
					continue
				}
				var current, limit, retryAfter int64
				if len(slice) >= 3 {
					current, _ = slice[2].(int64)
				}
				if len(slice) >= 4 {
					limit, _ = slice[3].(int64)
				}
				if len(slice) >= 5 {
					retryAfter, _ = slice[4].(int64)
				}
				if operationID != "" {
					if completeErr := l.completeQuotaRecovery(ctx, operationID); completeErr != nil {
						return nil, nil, completeErr
					}
				}
				return nil, nil, toDescriptorQuotaError(reason, current, limit, retryAfter)
			}
			meta := parseLuaAllowMeta(slice)

			recKeys := append(descriptorReconcileKeys(orgID, active, now, l.windowSecValue()), admissionKey, admissionKey+":settled")
			flags := make([]any, 0, len(active)*7)
			for _, d := range active {
				flags = append(flags,
					boolToInt(d.TPMLimit > 0),
					boolToInt(d.ITPMLimit > 0),
					boolToInt(d.OTPMLimit > 0),
					boolToInt(d.TPDLimit > 0),
					boolToInt(d.MaxConcurrent > 0),
					boolToInt(d.MaxBudgetMicros > 0),
					boolToInt(d.WindowType == domain.BudgetWindowRolling24h),
				)
			}

			if operationID != "" {
				if completeErr := l.completeQuotaRecovery(ctx, operationID); completeErr != nil {
					return nil, nil, completeErr
				}
			}
			var once sync.Once
			return func(actualInput, actualOutput int, actualCostMicros int64) {
				once.Do(func() {
					if actualInput < 0 {
						actualInput = 0
					}
					if actualOutput < 0 {
						actualOutput = 0
					}
					inputDelta := actualInput - estInput
					outputDelta := actualOutput - estOutput
					totalDelta := (actualInput + actualOutput) - (estInput + estOutput)

					recArgv := make([]any, 0, 10+len(flags))
					recArgv = append(recArgv,
						len(active),
						inputDelta,
						outputDelta,
						totalDelta,
						windowTTL,
						defaultDescriptorTPDTTLSec,
						slotID,
						actualCostMicros,
						l.nowUTC().UnixMilli(),
						rollingID,
					)
					recArgv = append(recArgv, flags...)
					recArgv = append(recArgv, "settled", "1")

					_, _ = l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
						rCtx, cancel := l.withRedisTimeout(context.Background())
						defer cancel()
						return l.reconcileDescriptorsScr.Run(rCtx, rdb, recKeys, recArgv...).Result()
					})
				})
			}, meta, nil
		}

		if !fallbackLocal {
			return nil, nil, limiterUnavailableError()
		}
	}

	if !fallbackLocal {
		return nil, nil, limiterUnavailableError()
	}

	return l.acquireDescriptorsLocal(ctx, orgID, reqID, rollingID, estInput, estOutput, reserveMicros, active, now)
}

func (l *Limiter) ensureLocalDescMapsLocked() {
	if l.localDescRPM == nil {
		l.localDescRPM = make(map[string]int)
	}
	if l.localDescTPM == nil {
		l.localDescTPM = make(map[string]int)
	}
	if l.localDescITPM == nil {
		l.localDescITPM = make(map[string]int)
	}
	if l.localDescOTPM == nil {
		l.localDescOTPM = make(map[string]int)
	}
	if l.localDescTPD == nil {
		l.localDescTPD = make(map[string]int64)
	}
	if l.localDescRPD == nil {
		l.localDescRPD = make(map[string]int64)
	}
	if l.localDescConc == nil {
		l.localDescConc = make(map[string]int)
	}
	if l.localDescIter == nil {
		l.localDescIter = make(map[string]localIterCounter)
	}
	if l.localDescSpent == nil {
		l.localDescSpent = make(map[string]int64)
	}
	if l.localDescReservations == nil {
		l.localDescReservations = make(map[string]map[string]localReservationEntry)
	}
	if l.localDescRolling == nil {
		l.localDescRolling = make(map[string]localRollingWindow)
	}
}

type localRollingWindow struct {
	initialized bool
	entries     []localRollingSpendEntry
}

func mergeLocalRollingHistory(entries []localRollingSpendEntry, history []domain.RollingSpendEntry, cutoffMs int64) []localRollingSpendEntry {
	restored := make(map[string]struct{}, len(history))
	merged := make([]localRollingSpendEntry, 0, len(entries)+len(history))
	for _, entry := range history {
		if entry.TimestampMs <= cutoffMs || entry.AmountMicros <= 0 {
			continue
		}
		if _, exists := restored[entry.ID]; !exists {
			restored[entry.ID] = struct{}{}
			merged = append(merged, localRollingSpendEntry{entry.ID, entry.TimestampMs, entry.AmountMicros})
		}
	}
	for _, entry := range entries {
		if _, exists := restored[entry.id]; !exists {
			merged = append(merged, entry)
		}
	}
	return merged
}

func pruneLocalRollingEntries(entries []localRollingSpendEntry, cutoffMs int64) ([]localRollingSpendEntry, int64) {
	if len(entries) == 0 {
		return entries, 0
	}
	pruned := make([]localRollingSpendEntry, 0, len(entries))
	var sum int64
	for _, entry := range entries {
		if entry.tsMs > cutoffMs && entry.amount > 0 {
			pruned = append(pruned, entry)
			sum += entry.amount
		}
	}
	return pruned, sum
}

type localDescPendingState struct {
	rolling map[string]localRollingWindow
	rpm     map[string]int
	tpm     map[string]int
	itpm    map[string]int
	otpm    map[string]int
	tpd     map[string]int64
	rpd     map[string]int64
	conc    map[string]int
	iter    map[string]int
	res     map[string]bool
}

func newLocalDescPendingState() *localDescPendingState {
	return &localDescPendingState{
		rolling: make(map[string]localRollingWindow),
		rpm:     make(map[string]int),
		tpm:     make(map[string]int),
		itpm:    make(map[string]int),
		otpm:    make(map[string]int),
		tpd:     make(map[string]int64),
		rpd:     make(map[string]int64),
		conc:    make(map[string]int),
		iter:    make(map[string]int),
		res:     make(map[string]bool),
	}
}

func (l *Limiter) acquireDescriptorsLocal(
	ctx context.Context,
	orgID string,
	reqID string,
	rollingID string,
	estInput int,
	estOutput int,
	reserveMicros int64,
	descriptors []domain.RateLimitDescriptor,
	now time.Time,
) (func(actualInput, actualOutput int, actualCostMicros int64), *domain.RateLimitHeaderMetadata, error) {
	tag := orgHashTag(orgID)
	localKeys := make([]string, len(descriptors))
	for i, d := range descriptors {
		localKeys[i] = tag + ":" + descriptorEntityKey(d)
	}

	if err := l.warmColdLocalRollingDescriptors(ctx, orgID, descriptors, localKeys, now); err != nil {
		return nil, nil, err
	}

	l.localMu.Lock()
	defer l.localMu.Unlock()

	l.ensureLocalDescMapsLocked()

	nowUTC := now.UTC()
	nowSec := nowUTC.Unix()
	windowSec := l.windowSecValue()
	nowMin := nowSec / windowSec
	utcDay := nowUTC.Format("20060102")
	estTotal := estInput + estOutput
	retryMin := positiveWindowRetry(windowSec-(nowSec%windowSec), windowSec)
	retryDay := positiveWindowRetry(86400-(nowSec%86400), 86400)

	l.rotateLocalDescriptorWindowsLocked(nowMin, utcDay)

	pending := newLocalDescPendingState()
	cutoffMs := nowUTC.UnixMilli() - rolling24hWindowMs
	for i, d := range descriptors {
		if err := l.validateLocalDescriptorLocked(d, localKeys[i], reqID, estInput, estOutput, estTotal, reserveMicros, retryMin, retryDay, nowUTC, cutoffMs, pending); err != nil {
			return nil, nil, err
		}
	}

	meta := l.applyLocalDescriptorsLocked(descriptors, localKeys, reqID, estInput, estOutput, estTotal, reserveMicros, retryMin, nowUTC, pending.rolling)

	var once sync.Once
	return func(actualInput, actualOutput int, actualCostMicros int64) {
		once.Do(func() {
			l.releaseDescriptorsLocal(descriptors, localKeys, reqID, rollingID, nowMin, utcDay, estInput, estOutput, actualInput, actualOutput, actualCostMicros)
		})
	}, &meta, nil
}

func positiveWindowRetry(rem, fallback int64) int64 {
	if rem <= 0 {
		return fallback
	}
	return rem
}

func (l *Limiter) warmColdLocalRollingDescriptors(
	ctx context.Context,
	orgID string,
	descriptors []domain.RateLimitDescriptor,
	localKeys []string,
	now time.Time,
) error {
	loader := l.rollingWindowLoader()
	var coldIndices []int
	l.localMu.Lock()
	l.ensureLocalDescMapsLocked()
	for i, d := range descriptors {
		if d.MaxBudgetMicros > 0 && d.WindowType == domain.BudgetWindowRolling24h && !d.RollingHistoryLoaded {
			if !l.localDescRolling[localKeys[i]].initialized {
				coldIndices = append(coldIndices, i)
			}
		}
	}
	l.localMu.Unlock()
	if len(coldIndices) == 0 {
		return nil
	}
	return populateColdRollingDescriptors(ctx, loader, orgID, descriptors, coldIndices, now)
}

func (l *Limiter) rotateLocalDescriptorWindowsLocked(nowMin int64, utcDay string) {
	if l.localDescWindowMin != nowMin {
		l.localDescWindowMin = nowMin
		clear(l.localDescRPM)
		clear(l.localDescTPM)
		clear(l.localDescITPM)
		clear(l.localDescOTPM)
	}
	if l.localDescDay != utcDay {
		l.localDescDay = utcDay
		clear(l.localDescTPD)
		clear(l.localDescRPD)
	}
}

func (l *Limiter) validateLocalDescriptorLocked(
	d domain.RateLimitDescriptor,
	lk, reqID string,
	estInput, estOutput, estTotal int,
	reserveMicros, retryMin, retryDay int64,
	nowUTC time.Time,
	cutoffMs int64,
	pending *localDescPendingState,
) error {
	scope := strings.ToUpper(string(d.ScopeType))
	if err := l.validateLocalDescRateLimitsLocked(d, lk, scope, estInput, estOutput, estTotal, retryMin, retryDay, pending); err != nil {
		return err
	}
	if err := l.validateLocalDescConcurrencyAndIterLocked(d, lk, scope, nowUTC, pending); err != nil {
		return err
	}
	if d.MaxBudgetMicros > 0 {
		return l.validateLocalDescBudgetLocked(d, lk, scope, reqID, reserveMicros, nowUTC, cutoffMs, pending)
	}
	return nil
}

func (l *Limiter) validateLocalDescRateLimitsLocked(
	d domain.RateLimitDescriptor,
	lk, scope string,
	estInput, estOutput, estTotal int,
	retryMin, retryDay int64,
	pending *localDescPendingState,
) error {
	if err := l.validateLocalDescWindowLimitsLocked(d, lk, scope, estInput, estOutput, estTotal, retryMin, pending); err != nil {
		return err
	}
	return l.validateLocalDescDailyLimitsLocked(d, lk, scope, estTotal, retryDay, pending)
}

func (l *Limiter) validateLocalDescWindowLimitsLocked(
	d domain.RateLimitDescriptor,
	lk, scope string,
	estInput, estOutput, estTotal int,
	retryMin int64,
	pending *localDescPendingState,
) error {
	if d.RPMLimit > 0 {
		cur := l.localDescRPM[lk] + pending.rpm[lk]
		if cur+1 > d.RPMLimit {
			return toDescriptorQuotaError(scope+"_RPM_EXCEEDED", int64(cur), int64(d.RPMLimit), retryMin)
		}
		pending.rpm[lk]++
	}
	if d.TPMLimit > 0 {
		cur := l.localDescTPM[lk] + pending.tpm[lk]
		if cur+estTotal > d.TPMLimit || (estTotal == 0 && cur >= d.TPMLimit) {
			return toDescriptorQuotaError(scope+"_TPM_EXCEEDED", int64(cur), int64(d.TPMLimit), retryMin)
		}
		pending.tpm[lk] += estTotal
	}
	if d.ITPMLimit > 0 {
		cur := l.localDescITPM[lk] + pending.itpm[lk]
		if cur+estInput > d.ITPMLimit || (estInput == 0 && cur >= d.ITPMLimit) {
			return toDescriptorQuotaError(scope+"_ITPM_EXCEEDED", int64(cur), int64(d.ITPMLimit), retryMin)
		}
		pending.itpm[lk] += estInput
	}
	if d.OTPMLimit > 0 {
		cur := l.localDescOTPM[lk] + pending.otpm[lk]
		if cur+estOutput > d.OTPMLimit || (estOutput == 0 && cur >= d.OTPMLimit) {
			return toDescriptorQuotaError(scope+"_OTPM_EXCEEDED", int64(cur), int64(d.OTPMLimit), retryMin)
		}
		pending.otpm[lk] += estOutput
	}
	return nil
}

func (l *Limiter) validateLocalDescDailyLimitsLocked(
	d domain.RateLimitDescriptor,
	lk, scope string,
	estTotal int,
	retryDay int64,
	pending *localDescPendingState,
) error {
	if d.TPDLimit > 0 {
		cur := l.localDescTPD[lk] + pending.tpd[lk]
		if cur+int64(estTotal) > d.TPDLimit || (estTotal == 0 && cur >= d.TPDLimit) {
			return toDescriptorQuotaError(scope+"_TPD_EXCEEDED", cur, d.TPDLimit, retryDay)
		}
		pending.tpd[lk] += int64(estTotal)
	}
	if d.RPDLimit > 0 {
		cur := l.localDescRPD[lk] + pending.rpd[lk]
		if cur+1 > d.RPDLimit {
			return toDescriptorQuotaError(scope+"_RPD_EXCEEDED", cur, d.RPDLimit, retryDay)
		}
		pending.rpd[lk]++
	}
	return nil
}

func (l *Limiter) validateLocalDescConcurrencyAndIterLocked(
	d domain.RateLimitDescriptor,
	lk, scope string,
	nowUTC time.Time,
	pending *localDescPendingState,
) error {
	if d.MaxConcurrent > 0 {
		cur := l.localDescConc[lk] + pending.conc[lk]
		if cur+1 > d.MaxConcurrent {
			return toDescriptorQuotaError(scope+"_CONCURRENCY_EXCEEDED", int64(cur), int64(d.MaxConcurrent), 5)
		}
		pending.conc[lk]++
	}
	if d.MaxIterations > 0 {
		var cur int
		retryIter := int64(descriptorIterTTL(d))
		if entry, ok := l.localDescIter[lk]; ok && nowUTC.Before(entry.expiresAt) {
			cur = entry.count
			if rem := int64(entry.expiresAt.Sub(nowUTC).Seconds()); rem > 0 {
				retryIter = rem
			}
		}
		cur += pending.iter[lk]
		if cur+1 > d.MaxIterations {
			return toDescriptorQuotaError(scope+"_ITERATIONS_EXCEEDED", int64(cur), int64(d.MaxIterations), retryIter)
		}
		pending.iter[lk]++
	}
	return nil
}

func (l *Limiter) validateLocalDescBudgetLocked(
	d domain.RateLimitDescriptor,
	lk, scope, reqID string,
	reserveMicros int64,
	nowUTC time.Time,
	cutoffMs int64,
	pending *localDescPendingState,
) error {
	curSpent, err := l.resolveLocalDescCurrentSpendLocked(d, lk, cutoffMs, pending)
	if err != nil {
		return err
	}
	if reserveMicros <= 0 || reqID == "" {
		return toDescriptorQuotaError("BUDGET_ESTIMATE_REQUIRED", curSpent, d.MaxBudgetMicros, 5)
	}
	if pending.res[lk] {
		return toDescriptorQuotaError("BUDGET_RESERVATION_CONFLICT", curSpent, d.MaxBudgetMicros, 5)
	}
	activeReserved, conflict := sumLocalActiveDescReservations(l.localDescReservations[lk], reqID, nowUTC)
	if conflict {
		return toDescriptorQuotaError("BUDGET_RESERVATION_CONFLICT", curSpent, d.MaxBudgetMicros, 5)
	}
	if curSpent+activeReserved+reserveMicros > d.MaxBudgetMicros {
		return toDescriptorQuotaError(scope+"_BUDGET_EXCEEDED", curSpent+activeReserved, d.MaxBudgetMicros, 60)
	}
	pending.res[lk] = true
	return nil
}

func (l *Limiter) resolveLocalDescCurrentSpendLocked(
	d domain.RateLimitDescriptor,
	lk string,
	cutoffMs int64,
	pending *localDescPendingState,
) (int64, error) {
	if d.WindowType != domain.BudgetWindowRolling24h {
		return max(l.localDescSpent[lk], d.SpentFloorMicros), nil
	}
	window := l.localDescRolling[lk]
	entries := window.entries
	if !window.initialized {
		if !d.RollingHistoryLoaded {
			return 0, quotaPolicyUnavailableError()
		}
		entries = mergeLocalRollingHistory(entries, d.RollingEntries, cutoffMs)
	}
	pruned, sum := pruneLocalRollingEntries(entries, cutoffMs)
	pending.rolling[lk] = localRollingWindow{initialized: true, entries: pruned}
	return sum, nil
}

func sumLocalActiveDescReservations(resMap map[string]localReservationEntry, reqID string, nowUTC time.Time) (int64, bool) {
	var activeReserved int64
	for rid, entry := range resMap {
		if !nowUTC.Before(entry.expiresAt) {
			continue
		}
		if rid == reqID {
			return 0, true
		}
		activeReserved += entry.amount
	}
	return activeReserved, false
}

func (l *Limiter) applyLocalDescriptorsLocked(
	descriptors []domain.RateLimitDescriptor,
	localKeys []string,
	reqID string,
	estInput, estOutput, estTotal int,
	reserveMicros, retryMin int64,
	nowUTC time.Time,
	pendingRolling map[string]localRollingWindow,
) domain.RateLimitHeaderMetadata {
	var meta domain.RateLimitHeaderMetadata
	resExpiry := nowUTC.Add(defaultDescriptorReservationTTLSec * time.Second)
	for i, d := range descriptors {
		lk := localKeys[i]
		l.applySingleDescriptorCountersLocked(d, lk, estInput, estOutput, estTotal, retryMin, nowUTC, &meta)
		if d.MaxBudgetMicros > 0 {
			l.applySingleDescriptorBudgetLocked(d, lk, reqID, reserveMicros, nowUTC, resExpiry, pendingRolling)
		}
	}
	return meta
}

func (l *Limiter) applySingleDescriptorCountersLocked(
	d domain.RateLimitDescriptor,
	lk string,
	estInput, estOutput, estTotal int,
	retryMin int64,
	nowUTC time.Time,
	meta *domain.RateLimitHeaderMetadata,
) {
	if d.RPMLimit > 0 {
		l.localDescRPM[lk]++
		updateRequestRateLimitMeta(meta, d.RPMLimit, d.RPMLimit-l.localDescRPM[lk], int(retryMin))
	}
	if d.TPMLimit > 0 && estTotal > 0 {
		l.localDescTPM[lk] += estTotal
		updateTokenRateLimitMeta(meta, d.TPMLimit, d.TPMLimit-l.localDescTPM[lk], int(retryMin))
	}
	if d.ITPMLimit > 0 && estInput > 0 {
		l.localDescITPM[lk] += estInput
	}
	if d.OTPMLimit > 0 && estOutput > 0 {
		l.localDescOTPM[lk] += estOutput
	}
	if d.TPDLimit > 0 && estTotal > 0 {
		l.localDescTPD[lk] += int64(estTotal)
	}
	if d.RPDLimit > 0 {
		l.localDescRPD[lk]++
	}
	if d.MaxConcurrent > 0 {
		l.localDescConc[lk]++
	}
	if d.MaxIterations > 0 {
		l.incrementLocalDescIterLocked(d, lk, nowUTC)
	}
}

func updateRequestRateLimitMeta(meta *domain.RateLimitHeaderMetadata, limit, rem, retrySec int) {
	rem = max(rem, 0)
	if meta.LimitRequests == 0 || rem < meta.RemainingRequests {
		meta.LimitRequests = limit
		meta.RemainingRequests = rem
		meta.ResetRequestsSeconds = retrySec
	}
}

func updateTokenRateLimitMeta(meta *domain.RateLimitHeaderMetadata, limit, rem, retrySec int) {
	rem = max(rem, 0)
	if meta.LimitTokens == 0 || rem < meta.RemainingTokens {
		meta.LimitTokens = limit
		meta.RemainingTokens = rem
		meta.ResetTokensSeconds = retrySec
	}
}

func (l *Limiter) incrementLocalDescIterLocked(d domain.RateLimitDescriptor, lk string, nowUTC time.Time) {
	entry, ok := l.localDescIter[lk]
	if !ok || !nowUTC.Before(entry.expiresAt) {
		entry = localIterCounter{
			count:     0,
			expiresAt: nowUTC.Add(time.Duration(descriptorIterTTL(d)) * time.Second),
		}
	}
	entry.count++
	l.localDescIter[lk] = entry
}

func (l *Limiter) applySingleDescriptorBudgetLocked(
	d domain.RateLimitDescriptor,
	lk, reqID string,
	reserveMicros int64,
	nowUTC, resExpiry time.Time,
	pendingRolling map[string]localRollingWindow,
) {
	if d.WindowType == domain.BudgetWindowRolling24h {
		l.localDescRolling[lk] = pendingRolling[lk]
	} else if d.SpentFloorMicros > l.localDescSpent[lk] {
		l.localDescSpent[lk] = d.SpentFloorMicros
	}
	resMap := l.localDescReservations[lk]
	if resMap == nil {
		resMap = make(map[string]localReservationEntry)
		l.localDescReservations[lk] = resMap
	} else {
		for rid, entry := range resMap {
			if !nowUTC.Before(entry.expiresAt) {
				delete(resMap, rid)
			}
		}
	}
	if reserveMicros > 0 && reqID != "" {
		resMap[reqID] = localReservationEntry{amount: reserveMicros, expiresAt: resExpiry}
	}
}

func (l *Limiter) releaseDescriptorsLocal(
	descriptors []domain.RateLimitDescriptor,
	localKeys []string,
	reqID, rollingID string,
	nowMin int64,
	utcDay string,
	estInput, estOutput, actualInput, actualOutput int,
	actualCostMicros int64,
) {
	actualInput = max(actualInput, 0)
	actualOutput = max(actualOutput, 0)
	inputDelta := actualInput - estInput
	outputDelta := actualOutput - estOutput
	totalDelta := (actualInput + actualOutput) - (estInput + estOutput)

	l.localMu.Lock()
	defer l.localMu.Unlock()

	for i, d := range descriptors {
		lk := localKeys[i]
		if d.MaxConcurrent > 0 && l.localDescConc[lk] > 0 {
			l.localDescConc[lk]--
		}
		if l.localDescWindowMin == nowMin {
			adjustLocalDescCounter(l.localDescTPM, lk, d.TPMLimit > 0, totalDelta)
			adjustLocalDescCounter(l.localDescITPM, lk, d.ITPMLimit > 0, inputDelta)
			adjustLocalDescCounter(l.localDescOTPM, lk, d.OTPMLimit > 0, outputDelta)
		}
		if l.localDescDay == utcDay && d.TPDLimit > 0 && totalDelta != 0 {
			l.localDescTPD[lk] = max(l.localDescTPD[lk]+int64(totalDelta), 0)
		}
		if d.MaxBudgetMicros > 0 && reqID != "" && actualCostMicros != -2 {
			l.settleLocalDescBudgetLocked(d, lk, reqID, rollingID, actualCostMicros)
		}
	}
}

func adjustLocalDescCounter(m map[string]int, lk string, enabled bool, delta int) {
	if !enabled || delta == 0 {
		return
	}
	m[lk] = max(m[lk]+delta, 0)
}

func (l *Limiter) settleLocalDescBudgetLocked(d domain.RateLimitDescriptor, lk, reqID, rollingID string, actualCostMicros int64) {
	resMap := l.localDescReservations[lk]
	if resMap == nil {
		return
	}
	if _, existed := resMap[reqID]; !existed {
		return
	}
	delete(resMap, reqID)
	if actualCostMicros <= 0 {
		return
	}
	if d.WindowType != domain.BudgetWindowRolling24h {
		l.localDescSpent[lk] += actualCostMicros
		return
	}
	window := l.localDescRolling[lk]
	existing := slices.ContainsFunc(window.entries, func(entry localRollingSpendEntry) bool {
		return strings.HasPrefix(rollingID, "db:") && entry.id == rollingID
	})
	if !existing {
		window.entries = append(window.entries, localRollingSpendEntry{
			id:     rollingID,
			tsMs:   l.nowUTC().UTC().UnixMilli(),
			amount: actualCostMicros,
		})
		l.localDescRolling[lk] = window
	}
}

// ResetBudgetWindowSpend clears live Redis and local descriptor spend counters
// for expired multi-window budget limits that have been reset in durable storage.
func (l *Limiter) ResetBudgetWindowSpend(ctx context.Context, windows []*domain.BudgetWindowLimit) error {
	if l == nil || len(windows) == 0 {
		return nil
	}
	now := l.nowUTC()
	nowMin := l.windowIndex(now)
	utcDay := now.Format("20060102")

	redisKeysByOrg := make(map[string][]string)
	l.localMu.Lock()
	for _, w := range windows {
		if w == nil || w.OrgID == "" || w.ScopeID == "" || w.WindowType == "" {
			continue
		}
		desc := w.ToDescriptor()
		if desc.BudgetEpoch > 0 {
			// New admissions use a fresh key immediately. Older reservations
			// settle against their original epoch and Redis expires its keys.
			continue
		}
		lk := orgHashTag(w.OrgID) + ":" + descriptorEntityKey(desc)
		delete(l.localDescSpent, lk)
		delete(l.localDescRolling, lk)
		ks := buildDescriptorKeySet(w.OrgID, desc, nowMin, utcDay)
		redisKeysByOrg[w.OrgID] = append(redisKeysByOrg[w.OrgID], ks.spend, ks.r24hBuckets)
	}
	l.localMu.Unlock()

	if len(redisKeysByOrg) == 0 || l.redis == nil || l.redis.Client() == nil {
		return nil
	}
	_, err := l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
		for _, keys := range redisKeysByOrg {
			rCtx, cancel := l.withRedisTimeout(ctx)
			err := rdb.Del(rCtx, keys...).Err()
			cancel()
			if err != nil {
				return nil, err
			}
		}
		return nil, nil
	})
	return err
}

// RenewDescriptorLeases extends active budget reservation leases for all budgeted
// descriptors matching requestID in both Redis and local fallback tracking.
func (l *Limiter) RenewDescriptorLeases(
	ctx context.Context,
	orgID string,
	descriptors []domain.RateLimitDescriptor,
	requestID string,
	ttlSec int,
) error {
	if l == nil || requestID == "" || len(descriptors) == 0 {
		return nil
	}
	if ttlSec <= 0 {
		ttlSec = defaultDescriptorReservationTTLSec
	}
	active, err := normalizeDescriptors(orgID, descriptors)
	if err != nil {
		return err
	}
	var budgeted []domain.RateLimitDescriptor
	for _, d := range active {
		if d.MaxBudgetMicros > 0 {
			budgeted = append(budgeted, d)
		}
	}
	if len(budgeted) == 0 {
		return nil
	}

	now := l.nowUTC()
	newExpiry := now.Add(time.Duration(ttlSec) * time.Second)
	tag := orgHashTag(orgID)
	l.localMu.Lock()
	for _, d := range budgeted {
		lk := tag + ":" + descriptorEntityKey(d)
		if resMap := l.localDescReservations[lk]; resMap != nil {
			if entry, ok := resMap[requestID]; ok {
				entry.expiresAt = newExpiry
				resMap[requestID] = entry
			}
		}
	}
	l.localMu.Unlock()

	if l.redis == nil || l.redis.Client() == nil {
		return nil
	}
	nowMin := l.windowIndex(now)
	utcDay := now.Format("20060102")
	keys := make([]string, 0, len(budgeted)*3)
	for _, d := range budgeted {
		ks := buildDescriptorKeySet(orgID, d, nowMin, utcDay)
		keys = append(keys, ks.resZSet, ks.resSum, ks.resAmounts)
	}
	_, execErr := l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
		rCtx, cancel := l.withRedisTimeout(ctx)
		defer cancel()
		return l.renewDescriptorsScr.Run(rCtx, rdb, keys, len(budgeted), requestID, ttlSec).Result()
	})
	return execErr
}

// RollbackDescriptorAcquire reverts a descriptor admission acquired only for
// preflight verification so RPM, RPD, token, concurrency, iteration, and budget
// reservation state never leak from fallback probing.
func (l *Limiter) RollbackDescriptorAcquire(ctx context.Context, orgID, requestID string, estInput, estOutput int, descriptors []domain.RateLimitDescriptor) error {
	if l == nil || requestID == "" || len(descriptors) == 0 {
		return nil
	}
	if estInput < 0 {
		estInput = 0
	}
	if estOutput < 0 {
		estOutput = 0
	}
	active, err := normalizeDescriptors(orgID, descriptors)
	if err != nil {
		return err
	}
	if len(active) == 0 {
		return nil
	}

	now := l.nowUTC()
	tag := orgHashTag(orgID)
	l.localMu.Lock()
	for _, d := range active {
		lk := tag + ":" + descriptorEntityKey(d)
		decrInt := func(m map[string]int, delta int) {
			if delta <= 0 {
				return
			}
			if m[lk] >= delta {
				m[lk] -= delta
			} else {
				m[lk] = 0
			}
		}
		decrInt64 := func(m map[string]int64, delta int64) {
			if delta <= 0 {
				return
			}
			if m[lk] >= delta {
				m[lk] -= delta
			} else {
				m[lk] = 0
			}
		}
		if d.RPMLimit > 0 {
			decrInt(l.localDescRPM, 1)
		}
		if d.RPDLimit > 0 {
			decrInt64(l.localDescRPD, 1)
		}
		if d.TPMLimit > 0 {
			decrInt(l.localDescTPM, estInput+estOutput)
		}
		if d.ITPMLimit > 0 {
			decrInt(l.localDescITPM, estInput)
		}
		if d.OTPMLimit > 0 {
			decrInt(l.localDescOTPM, estOutput)
		}
		if d.TPDLimit > 0 {
			decrInt64(l.localDescTPD, int64(estInput+estOutput))
		}
		if d.MaxConcurrent > 0 {
			decrInt(l.localDescConc, 1)
		}
		if d.MaxIterations > 0 {
			if entry, ok := l.localDescIter[lk]; ok {
				if entry.count > 0 {
					entry.count--
				}
				if entry.count == 0 {
					delete(l.localDescIter, lk)
				} else {
					l.localDescIter[lk] = entry
				}
			}
		}
		if resMap := l.localDescReservations[lk]; resMap != nil {
			delete(resMap, requestID)
		}
	}
	l.localMu.Unlock()

	if l.redis == nil || l.redis.Client() == nil {
		return nil
	}

	nowMin := l.windowIndex(now)
	utcDay := now.Format("20060102")
	keys := make([]string, 0, len(active)*11)
	flags := make([]any, 0, len(active)*9)
	for _, d := range active {
		ks := buildDescriptorKeySet(orgID, d, nowMin, utcDay)
		keys = append(keys,
			ks.rpm, ks.rpd, ks.tpm, ks.itpm, ks.otpm, ks.tpd,
			ks.conc, ks.iter, ks.resZSet, ks.resSum, ks.resAmounts,
		)
		flags = append(flags,
			boolToInt(d.RPMLimit > 0),
			boolToInt(d.RPDLimit > 0),
			boolToInt(d.TPMLimit > 0),
			boolToInt(d.ITPMLimit > 0),
			boolToInt(d.OTPMLimit > 0),
			boolToInt(d.TPDLimit > 0),
			boolToInt(d.MaxConcurrent > 0),
			boolToInt(d.MaxIterations > 0),
			boolToInt(d.MaxBudgetMicros > 0),
		)
	}
	argv := make([]any, 0, 4+len(flags))
	argv = append(argv, len(active), estInput, estOutput, requestID)
	argv = append(argv, flags...)
	_, execErr := l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
		rCtx, cancel := l.withRedisTimeout(ctx)
		defer cancel()
		return l.rollbackDescriptorsScr.Run(rCtx, rdb, keys, argv...).Result()
	})
	_, fallbackLocal, _, _, _, _ := l.configSnapshot()
	if execErr != nil && !fallbackLocal {
		return limiterUnavailableError()
	}
	return nil
}

// CheckDescriptorBudgetReserve verifies whether active budgeted descriptors can afford reserveMicros
// without deducting or holding duplicate quota on fallback hops.
func (l *Limiter) CheckDescriptorBudgetReserve(
	ctx context.Context,
	orgID string,
	descriptors []domain.RateLimitDescriptor,
	reserveMicros int64,
	requestID string,
) error {
	if l == nil || reserveMicros <= 0 || len(descriptors) == 0 {
		return nil
	}
	_, fallbackLocal, _, _, _, _ := l.configSnapshot()
	active, err := normalizeDescriptors(orgID, descriptors)
	if err != nil {
		return err
	}
	var budgeted []domain.RateLimitDescriptor
	for _, d := range active {
		if d.MaxBudgetMicros > 0 {
			budgeted = append(budgeted, d)
		}
	}
	if len(budgeted) == 0 {
		return nil
	}
	now := l.nowUTC()
	nowMin := l.windowIndex(now)
	utcDay := now.Format("20060102")
	tag := orgHashTag(orgID)

	if l.redis != nil && l.redis.Client() != nil {
		res, execErr := l.redis.ExecuteMutation(func(rdb redis.UniversalClient) (any, error) {
			rCtx, cancel := l.withRedisTimeout(ctx)
			defer cancel()
			pipe := rdb.Pipeline()
			type cmds struct {
				spend  *redis.StringCmd
				resSum *redis.StringCmd
				reqRes *redis.StringCmd
				desc   domain.RateLimitDescriptor
			}
			entries := make([]cmds, 0, len(budgeted))
			for _, d := range budgeted {
				ks := buildDescriptorKeySet(orgID, d, nowMin, utcDay)
				c := cmds{
					spend:  pipe.Get(rCtx, ks.spend),
					resSum: pipe.Get(rCtx, ks.resSum),
					desc:   d,
				}
				if requestID != "" {
					c.reqRes = pipe.HGet(rCtx, ks.resAmounts, requestID)
				}
				entries = append(entries, c)
			}
			if _, pErr := pipe.Exec(rCtx); pErr != nil && !errors.Is(pErr, redis.Nil) {
				return nil, pErr
			}
			for _, e := range entries {
				spent := e.desc.SpentFloorMicros
				if val, err := e.spend.Int64(); err == nil && val > spent {
					spent = val
				}
				var resSum int64
				if val, err := e.resSum.Int64(); err == nil && val > 0 {
					resSum = val
				}
				var reqRes int64
				if e.reqRes != nil {
					if val, err := e.reqRes.Int64(); err == nil && val > 0 {
						reqRes = val
					}
				}
				otherRes := resSum - reqRes
				if otherRes < 0 {
					otherRes = 0
				}
				if spent+otherRes+reserveMicros > e.desc.MaxBudgetMicros {
					scope := strings.ToUpper(string(e.desc.ScopeType))
					return toQuotaError(scope + "_BUDGET_EXCEEDED"), nil
				}
			}
			return nil, nil
		})
		if execErr == nil {
			if qErr, ok := res.(error); ok && qErr != nil {
				return qErr
			}
			return nil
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
	for _, d := range budgeted {
		lk := tag + ":" + descriptorEntityKey(d)
		spent := d.SpentFloorMicros
		if localVal := l.localDescSpent[lk]; localVal > spent {
			spent = localVal
		}
		var otherRes int64
		for rk, entry := range l.localDescReservations[lk] {
			if rk == requestID {
				continue
			}
			if !entry.expiresAt.After(now) {
				continue
			}
			otherRes += entry.amount
		}
		if spent+otherRes+reserveMicros > d.MaxBudgetMicros {
			return toQuotaError(strings.ToUpper(string(d.ScopeType)) + "_BUDGET_EXCEEDED")
		}
	}
	return nil
}
