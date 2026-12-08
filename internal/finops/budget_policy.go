package finops

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
)

const (
	defaultSoftBudgetCooldownSec = 3600
	defaultWebhookTimeout        = 5 * time.Second
	defaultRedisDedupTimeout     = 200 * time.Millisecond
)

// SoftBudgetAlert describes a soft-budget threshold crossing event.
type SoftBudgetAlert struct {
	Scope            string    `json:"scope"`
	EntityID         string    `json:"entity_id"`
	OrgID            string    `json:"org_id"`
	SoftBudgetMicros int64     `json:"soft_budget_micros"`
	MaxBudgetMicros  int64     `json:"max_budget_micros"`
	SpentMicros      int64     `json:"spent_micros"`
	ResetPeriod      string    `json:"reset_period"`
	TriggeredAt      time.Time `json:"triggered_at"`
}

// BudgetNotifierStore is the narrow storage contract required by SoftBudgetNotifier.
type BudgetNotifierStore interface {
	GetVirtualKeyByID(ctx context.Context, id string) (*domain.VirtualKey, error)
	GetTeam(ctx context.Context, id string) (*domain.Team, error)
	GetOrganization(ctx context.Context, id string) (*domain.Organization, error)
	ListUsers(ctx context.Context, orgID string) ([]*domain.User, error)
	RecordAuditLog(ctx context.Context, log *domain.AuditLog) error
}

// SoftBudgetNotifier emits deduplicated AuditLog entries and async SSRF-checked
// webhook notifications when settled entity spend reaches or exceeds soft_budget_micros.
type SoftBudgetNotifier struct {
	repo        BudgetNotifierStore
	redis       *storage.RedisFabric
	httpClient  *http.Client
	webhookURL  string
	cooldownSec int

	localMu    sync.Mutex
	localDedup map[string]time.Time
	wg         sync.WaitGroup
}

// NewSoftBudgetNotifier constructs a SoftBudgetNotifier using network.NewHTTPClient(netPolicy)
// for outbound webhook delivery.
func NewSoftBudgetNotifier(
	repo BudgetNotifierStore,
	redisFabric *storage.RedisFabric,
	netPolicy *network.Policy,
	webhookURL string,
	cooldownSec int,
) *SoftBudgetNotifier {
	if netPolicy == nil {
		if pol, err := network.NewPolicy(config.OutboundSSRFConfig{}); err == nil {
			netPolicy = pol
		}
	}
	if cooldownSec <= 0 {
		cooldownSec = defaultSoftBudgetCooldownSec
	}
	return &SoftBudgetNotifier{
		repo:        repo,
		redis:       redisFabric,
		httpClient:  network.NewNoRedirectHTTPClient(netPolicy),
		webhookURL:  strings.TrimSpace(webhookURL),
		cooldownSec: cooldownSec,
		localDedup:  make(map[string]time.Time),
	}
}

// SoftBudgetAlertKey returns the cluster-slot-aligned Redis deduplication key
// for a soft-budget alert scoped by (org, scope, entity, reset_period).
func SoftBudgetAlertKey(orgID, scope, entityID, resetPeriod string) string {
	orgTag := strings.TrimSpace(orgID)
	if orgTag == "" {
		orgTag = "default"
	}
	period := strings.TrimSpace(resetPeriod)
	if period == "" {
		period = string(domain.BudgetResetMonthly)
	}
	return fmt.Sprintf("gw:budget:soft_alert:{org:%s}:%s:%s:%s", orgTag, strings.TrimSpace(scope), strings.TrimSpace(entityID), period)
}

// CheckAndNotifyForEvents inspects settled entities touched by events and triggers
// soft-budget alerts for any scope whose settled spend >= soft_budget_micros.
func (n *SoftBudgetNotifier) CheckAndNotifyForEvents(ctx context.Context, events []domain.SpendEvent) {
	if n == nil || n.repo == nil || len(events) == 0 {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}

	seenKeys := make(map[string]struct{})
	seenUsers := make(map[string]string) // userID -> orgID
	seenTeams := make(map[string]struct{})
	seenOrgs := make(map[string]struct{})

	for _, ev := range events {
		if ev.CostMicros <= 0 {
			continue
		}
		if ev.VirtualKeyID != "" {
			seenKeys[ev.VirtualKeyID] = struct{}{}
		}
		if ev.UserID != "" {
			seenUsers[ev.UserID] = ev.OrgID
		}
		if ev.TeamID != "" {
			seenTeams[ev.TeamID] = struct{}{}
		}
		if ev.OrgID != "" {
			seenOrgs[ev.OrgID] = struct{}{}
		}
	}

	for keyID := range seenKeys {
		vk, err := n.repo.GetVirtualKeyByID(ctx, keyID)
		if err != nil || vk == nil || vk.SoftBudgetMicros <= 0 || vk.SpentMicros < vk.SoftBudgetMicros {
			continue
		}
		n.NotifyIfExceeded(ctx, SoftBudgetAlert{
			Scope:            "key",
			EntityID:         vk.ID,
			OrgID:            vk.OrgID,
			SoftBudgetMicros: vk.SoftBudgetMicros,
			MaxBudgetMicros:  vk.MaxBudgetMicros,
			SpentMicros:      vk.SpentMicros,
			ResetPeriod:      string(vk.BudgetResetPeriod),
		})
	}

	for userID, orgID := range seenUsers {
		user := n.lookupUser(ctx, orgID, userID)
		if user == nil || user.SoftBudgetMicros <= 0 || user.SpentMicros < user.SoftBudgetMicros {
			continue
		}
		n.NotifyIfExceeded(ctx, SoftBudgetAlert{
			Scope:            "user",
			EntityID:         user.ID,
			OrgID:            user.OrgID,
			SoftBudgetMicros: user.SoftBudgetMicros,
			MaxBudgetMicros:  user.MaxBudgetMicros,
			SpentMicros:      user.SpentMicros,
			ResetPeriod:      string(user.BudgetResetPeriod),
		})
	}

	for teamID := range seenTeams {
		team, err := n.repo.GetTeam(ctx, teamID)
		if err != nil || team == nil || team.SoftBudgetMicros <= 0 || team.SpentMicros < team.SoftBudgetMicros {
			continue
		}
		n.NotifyIfExceeded(ctx, SoftBudgetAlert{
			Scope:            "team",
			EntityID:         team.ID,
			OrgID:            team.OrgID,
			SoftBudgetMicros: team.SoftBudgetMicros,
			MaxBudgetMicros:  team.MaxBudgetMicros,
			SpentMicros:      team.SpentMicros,
			ResetPeriod:      string(team.BudgetResetPeriod),
		})
	}

	for orgID := range seenOrgs {
		org, err := n.repo.GetOrganization(ctx, orgID)
		if err != nil || org == nil || org.SoftBudgetMicros <= 0 || org.SpentMicros < org.SoftBudgetMicros {
			continue
		}
		n.NotifyIfExceeded(ctx, SoftBudgetAlert{
			Scope:            "org",
			EntityID:         org.ID,
			OrgID:            org.ID,
			SoftBudgetMicros: org.SoftBudgetMicros,
			MaxBudgetMicros:  org.MaxBudgetMicros,
			SpentMicros:      org.SpentMicros,
			ResetPeriod:      string(org.BudgetResetPeriod),
		})
	}
}

func (n *SoftBudgetNotifier) lookupUser(ctx context.Context, orgID, userID string) *domain.User {
	if ul, ok := n.repo.(storage.UserLookupRepository); ok {
		if u, err := ul.GetUser(ctx, userID); err == nil && u != nil {
			return u
		}
	}
	if orgID != "" {
		if users, err := n.repo.ListUsers(ctx, orgID); err == nil {
			for _, u := range users {
				if u != nil && u.ID == userID {
					return u
				}
			}
		}
	}
	return nil
}

// NotifyIfExceeded emits an AuditLog entry and async webhook notification when
// alert.SoftBudgetMicros > 0 and alert.SpentMicros >= alert.SoftBudgetMicros,
// subject to per-(scope, entity_id, reset_period) cooldown deduplication.
// Returns true if an alert was newly emitted.
func (n *SoftBudgetNotifier) NotifyIfExceeded(ctx context.Context, alert SoftBudgetAlert) bool {
	if n == nil || alert.SoftBudgetMicros <= 0 || alert.SpentMicros < alert.SoftBudgetMicros {
		return false
	}
	if alert.Scope == "" || alert.EntityID == "" {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if alert.ResetPeriod == "" {
		alert.ResetPeriod = string(domain.BudgetResetMonthly)
	}
	if alert.TriggeredAt.IsZero() {
		alert.TriggeredAt = time.Now().UTC()
	}

	dedupKey := SoftBudgetAlertKey(alert.OrgID, alert.Scope, alert.EntityID, alert.ResetPeriod)
	if !n.acquireCooldown(ctx, dedupKey) {
		return false
	}

	if n.repo != nil {
		if err := n.repo.RecordAuditLog(ctx, &domain.AuditLog{
			OrgID:      alert.OrgID,
			ActorID:    "system:finops",
			Action:     "budget.soft_limit_reached",
			Resource:   auditResourceForScope(alert.Scope),
			ResourceID: alert.EntityID,
			Details: map[string]any{
				"scope":              alert.Scope,
				"soft_budget_micros": alert.SoftBudgetMicros,
				"max_budget_micros":  alert.MaxBudgetMicros,
				"spent_micros":       alert.SpentMicros,
				"reset_period":       alert.ResetPeriod,
				"webhook_configured": n.webhookURL != "",
			},
			CreatedAt: alert.TriggeredAt,
		}); err != nil {
			logger.Warn("Failed to record soft budget audit log",
				slog.String("component", "finops"),
				slog.String("scope", alert.Scope),
				slog.String("entity_id", alert.EntityID),
				slog.String("error", err.Error()),
			)
		}
	}

	if n.webhookURL != "" && n.httpClient != nil {
		payload, err := json.Marshal(alert)
		if err != nil {
			logger.Warn("Failed to marshal soft budget webhook payload",
				slog.String("component", "finops"),
				slog.String("error", err.Error()),
			)
			return true
		}
		n.wg.Add(1)
		go func(body []byte, a SoftBudgetAlert) {
			defer n.wg.Done()
			reqCtx, cancel := context.WithTimeout(context.Background(), defaultWebhookTimeout)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, n.webhookURL, bytes.NewReader(body))
			if err != nil {
				logger.Warn("Failed to build soft budget webhook request",
					slog.String("component", "finops"),
					slog.String("scope", a.Scope),
					slog.String("entity_id", a.EntityID),
					slog.String("error", err.Error()),
				)
				return
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := n.httpClient.Do(req)
			if err != nil {
				logger.Warn("Soft budget webhook delivery failed",
					slog.String("component", "finops"),
					slog.String("scope", a.Scope),
					slog.String("entity_id", a.EntityID),
					slog.String("error", err.Error()),
				)
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode >= http.StatusBadRequest {
				logger.Warn("Soft budget webhook returned non-success status",
					slog.String("component", "finops"),
					slog.String("scope", a.Scope),
					slog.String("entity_id", a.EntityID),
					slog.Int("status_code", resp.StatusCode),
				)
			}
		}(payload, alert)
	}

	return true
}

// ClearCooldown removes the deduplication marker for a scope after a budget period reset.
func (n *SoftBudgetNotifier) ClearCooldown(ctx context.Context, orgID, scope, entityID, resetPeriod string) {
	if n == nil || scope == "" || entityID == "" {
		return
	}
	dedupKey := SoftBudgetAlertKey(orgID, scope, entityID, resetPeriod)
	n.localMu.Lock()
	delete(n.localDedup, dedupKey)
	n.localMu.Unlock()
	if n.redis != nil && n.redis.Client() != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		_, _ = n.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
			rCtx, cancel := context.WithTimeout(ctx, defaultRedisDedupTimeout)
			defer cancel()
			return rdb.Del(rCtx, dedupKey).Result()
		})
	}
}

// Wait blocks until all in-flight async webhook deliveries complete or ctx expires.
func (n *SoftBudgetNotifier) Wait(ctx context.Context) error {
	if n == nil {
		return nil
	}
	done := make(chan struct{})
	go func() {
		n.wg.Wait()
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

func (n *SoftBudgetNotifier) acquireCooldown(ctx context.Context, dedupKey string) bool {
	ttl := time.Duration(n.cooldownSec) * time.Second
	if n.redis != nil && n.redis.Client() != nil {
		res, err := n.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
			rCtx, cancel := context.WithTimeout(ctx, defaultRedisDedupTimeout)
			defer cancel()
			return rdb.SetNX(rCtx, dedupKey, "1", ttl).Result()
		})
		if err == nil {
			if acquired, ok := res.(bool); ok {
				return acquired
			}
		}
	}

	now := time.Now().UTC()
	n.localMu.Lock()
	defer n.localMu.Unlock()
	if exp, exists := n.localDedup[dedupKey]; exists && now.Before(exp) {
		return false
	}
	if len(n.localDedup) >= 16384 {
		for k, exp := range n.localDedup {
			if !now.Before(exp) {
				delete(n.localDedup, k)
			}
		}
	}
	n.localDedup[dedupKey] = now.Add(ttl)
	return true
}

func auditResourceForScope(scope string) string {
	switch scope {
	case "org":
		return "organization"
	case "key":
		return "virtual_key"
	default:
		return scope
	}
}

func scaleThrottleLimit(limit int, throttlePct float64) int { // nosemgrep: goroute-finops-float64 -- RPM/TPM rate-limit throttle ratio, not monetary accounting
	if limit <= 0 {
		return 0
	}
	scaled := int(float64(limit) * throttlePct) // nosemgrep: goroute-finops-float64 -- RPM/TPM rate-limit throttle ratio, not monetary accounting
	if scaled < 1 {
		return 1
	}
	return scaled
}

func shouldThrottleScope(enabled bool, maxBudget, spent int64) bool {
	return enabled && maxBudget > 0 && spent >= maxBudget
}

// ApplyBudgetThrottle scales RPM and TPM limits down to max(1, int(float64(limit)*throttlePct))
// for any scope where ThrottleOnBudgetExceeded is enabled and SpentMicros >= MaxBudgetMicros
// (with MaxBudgetMicros > 0). MaxBudgetMicros is cleared only when a positive throttled
// RPM or TPM limit actually exists; a budget-only scope keeps its ceiling so exhaustion
// stays denied instead of silently becoming unlimited.
func ApplyBudgetThrottle(idCtx *domain.IdentityContext, throttlePct float64) (*domain.IdentityContext, bool) { // nosemgrep: goroute-finops-float64 -- RPM/TPM rate-limit throttle ratio, not monetary accounting
	if idCtx == nil {
		return nil, false
	}
	if throttlePct < 0 {
		throttlePct = 0
	} else if throttlePct > 1 {
		throttlePct = 1
	}

	keyThrottle := shouldThrottleScope(idCtx.KeyThrottleOnBudgetExceeded, idCtx.KeyMaxBudgetMicros, idCtx.KeySpentMicros)
	teamThrottle := shouldThrottleScope(idCtx.TeamThrottleOnBudgetExceeded, idCtx.TeamMaxBudgetMicros, idCtx.TeamSpentMicros)
	userThrottle := shouldThrottleScope(idCtx.UserThrottleOnBudgetExceeded, idCtx.UserMaxBudgetMicros, idCtx.UserSpentMicros)
	orgThrottle := shouldThrottleScope(idCtx.OrgThrottleOnBudgetExceeded, idCtx.OrgMaxBudgetMicros, idCtx.OrgSpentMicros)

	if !keyThrottle && !teamThrottle && !userThrottle && !orgThrottle {
		return idCtx, false
	}

	eff := *idCtx
	applied := false
	throttleScope := func(enabled bool, maxBudget *int64, rpm *int, tpm *int) {
		if !enabled {
			return
		}
		throttledRPM := scaleThrottleLimit(*rpm, throttlePct)
		throttledTPM := scaleThrottleLimit(*tpm, throttlePct)
		if throttledRPM <= 0 && throttledTPM <= 0 {
			// Budget-only scope: there is no rate limit to replace the monetary
			// ceiling with, so preserve the budget and keep the scope denied.
			return
		}
		*maxBudget = 0
		*rpm = throttledRPM
		*tpm = throttledTPM
		applied = true
	}
	throttleScope(keyThrottle, &eff.KeyMaxBudgetMicros, &eff.KeyRPMLimit, &eff.KeyTPMLimit)
	throttleScope(teamThrottle, &eff.TeamMaxBudgetMicros, &eff.TeamRPMLimit, &eff.TeamTPMLimit)
	throttleScope(userThrottle, &eff.UserMaxBudgetMicros, &eff.UserRPMLimit, &eff.UserTPMLimit)
	throttleScope(orgThrottle, &eff.OrgMaxBudgetMicros, &eff.OrgRPMLimit, &eff.OrgTPMLimit)
	if !applied {
		return idCtx, false
	}
	return &eff, true
}

// WithoutBudgetLimits returns a shallow copy of idCtx with all legacy and
// scoped monetary budget ceilings cleared while preserving RPM, TPM,
// concurrency, RBAC, and identity metadata. Used for budget-neutral admission
// of attested all-zero-rate models.
func WithoutBudgetLimits(idCtx *domain.IdentityContext) *domain.IdentityContext {
	if idCtx == nil {
		return nil
	}
	cp := *idCtx
	cp.KeyMaxBudgetMicros = 0
	cp.TeamMaxBudgetMicros = 0
	cp.UserMaxBudgetMicros = 0
	cp.OrgMaxBudgetMicros = 0
	cp.ProjectMaxBudgetMicros = 0
	cp.TeamMemberMaxBudgetMicros = 0
	return &cp
}

// WithoutDescriptorBudgets returns a copy of descriptors with MaxBudgetMicros
// cleared on every entry, keeping only descriptors that still enforce at least
// one non-budget quota dimension (RPM, RPD, TPM, ITPM, OTPM, TPD, concurrency,
// or iterations).
func WithoutDescriptorBudgets(descriptors []domain.RateLimitDescriptor) []domain.RateLimitDescriptor {
	if len(descriptors) == 0 {
		return nil
	}
	out := make([]domain.RateLimitDescriptor, 0, len(descriptors))
	for _, d := range descriptors {
		d.MaxBudgetMicros = 0
		if d.HasLimits() {
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// BudgetCheckFunc checks whether candidateModel is within budget for the current request.
// Returning nil means candidateModel can be admitted.
type BudgetCheckFunc func(ctx context.Context, candidateModel string) error

// ResolveBudgetFallbackModel inspects BudgetFallbacks[requestedModel] in Key -> Team -> User -> Org
// precedence order and returns the first candidate model for which budgetCheckFn returns nil.
func ResolveBudgetFallbackModel(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	requestedModel string,
	budgetCheckFn BudgetCheckFunc,
) (string, bool) {
	if idCtx == nil || budgetCheckFn == nil {
		return "", false
	}
	requested := strings.TrimSpace(requestedModel)
	if requested == "" {
		return "", false
	}

	scopeMaps := []map[string][]string{
		idCtx.KeyBudgetFallbacks,
		idCtx.TeamBudgetFallbacks,
		idCtx.UserBudgetFallbacks,
		idCtx.OrgBudgetFallbacks,
	}

	seen := map[string]struct{}{
		requested: {},
	}
	for _, m := range scopeMaps {
		if len(m) == 0 {
			continue
		}
		for _, rawCandidate := range m[requested] {
			candidate := strings.TrimSpace(rawCandidate)
			if candidate == "" {
				continue
			}
			if _, dup := seen[candidate]; dup {
				continue
			}
			seen[candidate] = struct{}{}
			if err := budgetCheckFn(ctx, candidate); err == nil {
				return candidate, true
			}
		}
	}
	return "", false
}
