package admission

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

const (
	defaultMaxSessionsPerKey = 64
	maxQuotaAttributeLen     = 128

	// MaxRoutingTags caps the number of distinct routing/quota tags per request.
	MaxRoutingTags = 64
	// MaxRoutingTagBytes caps the byte length of a single routing/quota tag.
	MaxRoutingTagBytes = 128
)

func maxSessionsPerKey() int {
	raw := strings.TrimSpace(os.Getenv("GATEWAY_RATE_LIMIT_MAX_SESSIONS_PER_KEY"))
	if raw == "" {
		return defaultMaxSessionsPerKey
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed <= 0 {
		return defaultMaxSessionsPerKey
	}
	return parsed
}

// NormalizeAndDeduplicateTags validates tag count/byte bounds and deduplicates
// case-insensitively in O(n) so caller-supplied tags cannot trigger O(n^2) scans.
func NormalizeAndDeduplicateTags(tags []string) ([]string, *domain.GatewayError) {
	out := make([]string, 0, min(len(tags), MaxRoutingTags))
	seen := make(map[string]struct{}, len(tags))
	for _, raw := range tags {
		tag := strings.TrimSpace(raw)
		if tag == "" {
			continue
		}
		if len(tag) > MaxRoutingTagBytes {
			return nil, &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "routing_tag_too_long",
				Message:    fmt.Sprintf("routing tag exceeds %d bytes", MaxRoutingTagBytes),
			}
		}
		key := strings.ToLower(tag)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, tag)
	}
	if len(out) > MaxRoutingTags {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "too_many_routing_tags",
			Message:    fmt.Sprintf("at most %d routing tags are allowed", MaxRoutingTags),
		}
	}
	return out, nil
}

// RoutingTagCollector accumulates validated, deduplicated routing/quota tags up to MaxRoutingTags.
type RoutingTagCollector struct {
	Tags []string
	seen map[string]struct{}
}

// NewRoutingTagCollector initializes a RoutingTagCollector seeded with initial tags.
func NewRoutingTagCollector(initial []string) *RoutingTagCollector {
	c := &RoutingTagCollector{seen: make(map[string]struct{}, min(len(initial)+1, MaxRoutingTags+1))}
	for _, tag := range initial {
		_ = c.Add(tag)
	}
	return c
}

// Add validates and appends raw if not already present (case-insensitively).
func (c *RoutingTagCollector) Add(raw string) *domain.GatewayError {
	tag := strings.TrimSpace(raw)
	if tag == "" {
		return nil
	}
	if len(tag) > MaxRoutingTagBytes {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "routing_tag_too_long",
			Message:    fmt.Sprintf("routing tag exceeds %d bytes", MaxRoutingTagBytes),
		}
	}
	key := strings.ToLower(tag)
	if _, dup := c.seen[key]; dup {
		return nil
	}
	if len(c.Tags) >= MaxRoutingTags {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "too_many_routing_tags",
			Message:    fmt.Sprintf("at most %d routing tags are allowed", MaxRoutingTags),
		}
	}
	c.seen[key] = struct{}{}
	c.Tags = append(c.Tags, tag)
	return nil
}

type requestQuotaStateContextKey struct{}

// RequestQuotaState carries per-request quota scope attributes and shared
// reservation/settlement identifiers through a request context.
type RequestQuotaState struct {
	ProjectID             string
	EndUserID             string
	Tags                  []string
	TagCandidates         []string
	SessionID             string
	ModelAccessGroupIDs   []string
	MatchedQuotaPolicyIDs []string
	SettlementID          string
	SettlementRequestID   string
	SettlementAt          time.Time
	MaxOutputTokens       int
	PrimaryReserveMicros  int64
}

// WithRequestQuotaStateValue attaches an existing RequestQuotaState to ctx.
func WithRequestQuotaStateValue(ctx context.Context, state *RequestQuotaState) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, requestQuotaStateContextKey{}, state)
}

// RequestQuotaStateFromContext extracts the RequestQuotaState bound to ctx, if any.
func RequestQuotaStateFromContext(ctx context.Context) *RequestQuotaState {
	if ctx == nil {
		return nil
	}
	state, _ := ctx.Value(requestQuotaStateContextKey{}).(*RequestQuotaState)
	return state
}

func appendUniqueQuotaStr(dst []string, vals ...string) []string {
	if len(vals) == 0 {
		return dst
	}
	capHint := min(len(dst)+len(vals), MaxRoutingTags)
	if dst == nil {
		dst = make([]string, 0, min(len(vals), MaxRoutingTags))
	}
	seen := make(map[string]struct{}, capHint)
	for _, existing := range dst {
		seen[strings.ToLower(strings.TrimSpace(existing))] = struct{}{}
	}
	for _, raw := range vals {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		dst = append(dst, trimmed)
	}
	return dst
}

func appendCSVQuotaTags(dst []string, raw string) []string {
	for part := range strings.SplitSeq(raw, ",") {
		dst = appendUniqueQuotaStr(dst, part)
	}
	return dst
}

func extractMetadataTagParts(md map[string]string, explicit, candidates []string) ([]string, []string) {
	for k, v := range md {
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		if key == "" || val == "" {
			continue
		}
		switch strings.ToLower(key) {
		case "tags":
			explicit = appendCSVQuotaTags(explicit, val)
			candidates = appendCSVQuotaTags(candidates, val)
		case "tag":
			explicit = appendUniqueQuotaStr(explicit, val)
			candidates = appendUniqueQuotaStr(candidates, val)
		default:
			candidates = appendUniqueQuotaStr(candidates, key+":"+val)
		}
	}
	return explicit, candidates
}

func validateQuotaAttribute(name, value string) error {
	if value == "" {
		return nil
	}
	if len(value) > maxQuotaAttributeLen {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_" + name,
			Message:    fmt.Sprintf("%s exceeds maximum length of %d bytes", name, maxQuotaAttributeLen),
		}
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_" + name,
				Message:    name + " contains control characters",
			}
		}
	}
	return nil
}

// WithRequestQuotaState extracts end-user, tag, and session quota attributes
// from the request headers, identity context, and parsed request payload,
// attaching them to ctx.
func WithRequestQuotaState(
	ctx context.Context,
	r *http.Request,
	id *domain.IdentityContext,
	bodyUser string,
	bodyMetadata map[string]string,
	ext *domain.GoRouteExtensions,
) (context.Context, *RequestQuotaState, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	state := &RequestQuotaState{
		EndUserID: strings.TrimSpace(bodyUser),
	}
	if id != nil && id.ProjectID != "" {
		state.ProjectID = id.ProjectID
	}
	if ext != nil {
		state.SessionID = strings.TrimSpace(ext.SessionID)
		state.Tags = appendUniqueQuotaStr(state.Tags, ext.Tags...)
	}
	if err := collectHeaderQuotaState(r, state); err != nil {
		return ctx, nil, err
	}
	if err := validateQuotaAttribute("end_user_id", state.EndUserID); err != nil {
		return ctx, nil, err
	}
	if err := validateQuotaAttribute("session_id", state.SessionID); err != nil {
		return ctx, nil, err
	}
	if err := finalizeQuotaStateTags(state, id, bodyMetadata); err != nil {
		return ctx, nil, err
	}
	return WithRequestQuotaStateValue(ctx, state), state, nil
}

func collectHeaderQuotaState(r *http.Request, state *RequestQuotaState) error {
	if r == nil {
		return nil
	}
	if state.SessionID == "" {
		state.SessionID = strings.TrimSpace(r.Header.Get("X-Gateway-Session-Id"))
	}
	headerTags := NewRoutingTagCollector(nil)
	for _, raw := range r.Header.Values("X-Gateway-Tags") {
		for part := range strings.SplitSeq(raw, ",") {
			if gwErr := headerTags.Add(part); gwErr != nil {
				return gwErr
			}
		}
	}
	state.Tags = appendUniqueQuotaStr(state.Tags, headerTags.Tags...)
	return nil
}

func finalizeQuotaStateTags(state *RequestQuotaState, id *domain.IdentityContext, bodyMetadata map[string]string) error {
	if id != nil {
		state.Tags = appendUniqueQuotaStr(state.Tags, id.KeyTags...)
	}
	state.TagCandidates = appendUniqueQuotaStr(state.TagCandidates, state.Tags...)
	state.Tags, state.TagCandidates = extractMetadataTagParts(bodyMetadata, state.Tags, state.TagCandidates)
	if id != nil {
		state.Tags, state.TagCandidates = extractMetadataTagParts(id.KeyMetadata, state.Tags, state.TagCandidates)
	}
	normalizedTags, tagErr := NormalizeAndDeduplicateTags(state.Tags)
	if tagErr != nil {
		return tagErr
	}
	state.Tags = normalizedTags
	normalizedCandidates, candErr := NormalizeAndDeduplicateTags(state.TagCandidates)
	if candErr != nil {
		return candErr
	}
	state.TagCandidates = normalizedCandidates
	return nil
}

// EnrichSpendEventFromContext copies request-scoped quota attribution and
// settlement identifiers from ctx onto ev.
func EnrichSpendEventFromContext(ctx context.Context, ev domain.SpendEvent) domain.SpendEvent {
	state := RequestQuotaStateFromContext(ctx)
	if state == nil {
		return ev
	}
	if state.SettlementID != "" && ev.RequestID == state.SettlementRequestID {
		ev.ID = state.SettlementID
		if !state.SettlementAt.IsZero() {
			ev.CreatedAt = state.SettlementAt
		}
	}
	if ev.ProjectID == "" && state.ProjectID != "" {
		ev.ProjectID = state.ProjectID
	}
	if ev.EndUserID == "" && state.EndUserID != "" {
		ev.EndUserID = state.EndUserID
	}
	if len(ev.Tags) == 0 && len(state.Tags) > 0 {
		ev.Tags = slices.Clone(state.Tags)
	}
	if ev.SessionID == "" && state.SessionID != "" {
		ev.SessionID = state.SessionID
	}
	if len(ev.ModelAccessGroupIDs) == 0 && len(state.ModelAccessGroupIDs) > 0 {
		ev.ModelAccessGroupIDs = slices.Clone(state.ModelAccessGroupIDs)
	}
	if len(ev.MatchedQuotaPolicyIDs) == 0 && len(state.MatchedQuotaPolicyIDs) > 0 {
		ev.MatchedQuotaPolicyIDs = slices.Clone(state.MatchedQuotaPolicyIDs)
	}
	return ev
}

// ApplyEffectiveTempBudgets returns a shallow copy of id with active temporary
// budget boosts applied to key, team, user, and org limits when now < expires_at.
// Temporary boost fields are cleared on the copy so repeated calls are idempotent.
func ApplyEffectiveTempBudgets(id *domain.IdentityContext, now time.Time) *domain.IdentityContext {
	if id == nil {
		return nil
	}
	cp := *id
	cp.KeyMaxBudgetMicros = domain.EffectiveMaxBudgetMicros(id.KeyMaxBudgetMicros, id.KeyTempBudgetIncreaseMicros, id.KeyTempBudgetExpiresAt, now)
	cp.KeyTempBudgetIncreaseMicros = 0
	cp.KeyTempBudgetExpiresAt = nil
	cp.TeamMaxBudgetMicros = domain.EffectiveMaxBudgetMicros(id.TeamMaxBudgetMicros, id.TeamTempBudgetIncreaseMicros, id.TeamTempBudgetExpiresAt, now)
	cp.TeamTempBudgetIncreaseMicros = 0
	cp.TeamTempBudgetExpiresAt = nil
	cp.UserMaxBudgetMicros = domain.EffectiveMaxBudgetMicros(id.UserMaxBudgetMicros, id.UserTempBudgetIncreaseMicros, id.UserTempBudgetExpiresAt, now)
	cp.UserTempBudgetIncreaseMicros = 0
	cp.UserTempBudgetExpiresAt = nil
	cp.OrgMaxBudgetMicros = domain.EffectiveMaxBudgetMicros(id.OrgMaxBudgetMicros, id.OrgTempBudgetIncreaseMicros, id.OrgTempBudgetExpiresAt, now)
	cp.OrgTempBudgetIncreaseMicros = 0
	cp.OrgTempBudgetExpiresAt = nil
	return &cp
}

// TeamMemberScopeID formats the composite scope ID for a team member.
func TeamMemberScopeID(teamID, userID string) string {
	teamID = strings.TrimSpace(teamID)
	userID = strings.TrimSpace(userID)
	if teamID == "" || userID == "" {
		return ""
	}
	return teamID + ":" + userID
}

// MatchesQuotaScope reports whether id belongs to the given (scopeType, scopeID).
func MatchesQuotaScope(id *domain.IdentityContext, scopeType domain.QuotaScopeType, scopeID string) bool {
	if id == nil || scopeID == "" {
		return false
	}
	switch scopeType {
	case domain.QuotaScopeOrg, domain.QuotaScopeModelPerOrg:
		return id.OrgID != "" && scopeID == id.OrgID
	case domain.QuotaScopeTeam, domain.QuotaScopeModelPerTeam:
		return id.TeamID != "" && scopeID == id.TeamID
	case domain.QuotaScopeTeamMember:
		tmID := TeamMemberScopeID(id.TeamID, id.UserID)
		return tmID != "" && scopeID == tmID
	case domain.QuotaScopeProject, domain.QuotaScopeModelPerProject:
		return id.ProjectID != "" && scopeID == id.ProjectID
	case domain.QuotaScopeUser, domain.QuotaScopeModelPerUser:
		return id.UserID != "" && scopeID == id.UserID
	case domain.QuotaScopeKey, domain.QuotaScopeModelPerKey:
		return id.VirtualKeyID != "" && scopeID == id.VirtualKeyID
	default:
		return false
	}
}

// MatchesQuotaModelPattern checks whether requestedModel matches pattern.
func MatchesQuotaModelPattern(pattern, requestedModel string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" || pattern == "*" {
		return true
	}
	requestedModel = strings.TrimSpace(requestedModel)
	if requestedModel == "" {
		return false
	}
	if auth.MatchesModelPattern(pattern, requestedModel) {
		return true
	}
	if !strings.Contains(pattern, "/") {
		_, bareModel, _ := config.ParseProviderModel(requestedModel)
		if bareModel != "" && auth.MatchesModelPattern(pattern, bareModel) {
			return true
		}
	}
	return false
}

func (s *Service) quotaModelCandidates(ctx context.Context, orgID, model string) []string {
	candidates := appendUniqueQuotaStr(nil, model)
	if s == nil || s.deps.Store == nil || orgID == "" {
		return candidates
	}
	mg, err := s.deps.Store.GetModelGroupByAlias(ctx, orgID, model)
	if err != nil || mg == nil {
		return candidates
	}
	deps, err := s.deps.Store.ListDeploymentsByGroup(ctx, mg.ID)
	if err != nil {
		return candidates
	}
	for _, dep := range deps {
		if dep == nil || dep.Status == domain.DeploymentStatusDisabled {
			continue
		}
		gm := dep.GlobalModel
		if gm == nil && dep.GlobalModelID != "" {
			gm, _ = s.deps.Store.GetGlobalModel(ctx, dep.GlobalModelID)
		}
		if gm == nil {
			continue
		}
		candidates = appendUniqueQuotaStr(candidates, gm.ModelName, gm.ID)
	}
	return candidates
}

func matchesQuotaModelCandidates(pattern string, candidates []string) bool {
	for _, candidate := range candidates {
		if MatchesQuotaModelPattern(pattern, candidate) {
			return true
		}
	}
	return false
}

func matchesQuotaModelListCandidates(allowed, candidates []string) bool {
	for _, pat := range allowed {
		if matchesQuotaModelCandidates(pat, candidates) {
			return true
		}
	}
	return false
}

// BuildExtendedQuotaDescriptors compiles all descriptors not covered by the
// legacy 4-scope limiter: team_member, project, agent_session, end_user, tag,
// model_access_group, active QuotaPolicy entries, and BudgetWindowLimit entries
// across daily, weekly, monthly, and rolling_24h windows.
func (s *Service) BuildExtendedQuotaDescriptors(ctx context.Context, effID *domain.IdentityContext, model string, now time.Time) ([]domain.RateLimitDescriptor, error) {
	if effID == nil {
		return nil, nil
	}
	state := RequestQuotaStateFromContext(ctx)
	resetQuotaStateMatches(state, effID)

	out := appendIdentityScopeDescriptors(effID, nil)
	var err error
	out, err = s.appendAgentSessionDescriptor(ctx, effID, state, out)
	if err != nil {
		return nil, err
	}
	if s == nil || s.deps.Store == nil || effID.OrgID == "" {
		return MergeExtendedDescriptors(out), nil
	}

	modelCandidates := s.quotaModelCandidates(ctx, effID.OrgID, model)

	out, err = s.appendEndUserDescriptor(ctx, effID, state, model, modelCandidates, out)
	if err != nil {
		return nil, err
	}
	out, err = s.appendTagDescriptors(ctx, effID, state, model, modelCandidates, out)
	if err != nil {
		return nil, err
	}
	matchingGroups, out, err := s.appendModelAccessGroupDescriptors(ctx, effID, state, model, out)
	if err != nil {
		return nil, err
	}
	out, err = s.appendQuotaPolicyDescriptors(ctx, effID, state, modelCandidates, matchingGroups, out)
	if err != nil {
		return nil, err
	}
	out, err = s.appendBudgetWindowDescriptors(ctx, effID, state, matchingGroups, now, out)
	if err != nil {
		return nil, err
	}
	return MergeExtendedDescriptors(out), nil
}

func resetQuotaStateMatches(state *RequestQuotaState, effID *domain.IdentityContext) {
	if state == nil {
		return
	}
	state.ModelAccessGroupIDs = nil
	state.MatchedQuotaPolicyIDs = nil
	if state.ProjectID == "" && effID.ProjectID != "" {
		state.ProjectID = effID.ProjectID
	}
}

func appendIdentityScopeDescriptors(effID *domain.IdentityContext, out []domain.RateLimitDescriptor) []domain.RateLimitDescriptor {
	if tmID := TeamMemberScopeID(effID.TeamID, effID.UserID); tmID != "" {
		d := domain.RateLimitDescriptor{
			ScopeType:        domain.QuotaScopeTeamMember,
			ScopeID:          tmID,
			ModelPattern:     "*",
			RPMLimit:         effID.TeamMemberRPMLimit,
			TPMLimit:         effID.TeamMemberTPMLimit,
			MaxBudgetMicros:  effID.TeamMemberMaxBudgetMicros,
			SpentFloorMicros: effID.TeamMemberSpentMicros,
		}
		if d.HasLimits() {
			out = append(out, d)
		}
	}
	if effID.ProjectID != "" {
		d := domain.RateLimitDescriptor{
			ScopeType:        domain.QuotaScopeProject,
			ScopeID:          effID.ProjectID,
			ModelPattern:     "*",
			RPMLimit:         effID.ProjectRPMLimit,
			TPMLimit:         effID.ProjectTPMLimit,
			MaxBudgetMicros:  effID.ProjectMaxBudgetMicros,
			SpentFloorMicros: effID.ProjectSpentMicros,
		}
		if d.HasLimits() {
			out = append(out, d)
		}
	}
	return out
}

func (s *Service) appendAgentSessionDescriptor(
	ctx context.Context,
	effID *domain.IdentityContext,
	state *RequestQuotaState,
	out []domain.RateLimitDescriptor,
) ([]domain.RateLimitDescriptor, error) {
	if state == nil || state.SessionID == "" {
		return out, nil
	}
	if s != nil && s.deps.Limiter != nil {
		if err := s.deps.Limiter.RegisterSession(ctx, effID.OrgID, effID.VirtualKeyID, state.SessionID, maxSessionsPerKey(), 24*time.Hour); err != nil {
			return nil, err
		}
	}
	maxIter := minPositiveInt(effID.KeyMaxIterations, effID.TeamMaxIterations, effID.OrgMaxIterations)
	maxSessBudget := minPositiveInt64(effID.KeyMaxBudgetPerSessionMicros, effID.TeamMaxBudgetPerSessionMicros, effID.OrgMaxBudgetPerSessionMicros)
	cfg := s.config()
	if maxIter == 0 && cfg.DefaultAgentSessionMaxIterations > 0 {
		maxIter = cfg.DefaultAgentSessionMaxIterations
	}
	if maxSessBudget == 0 && cfg.DefaultAgentSessionMaxBudgetMicros > 0 {
		maxSessBudget = cfg.DefaultAgentSessionMaxBudgetMicros
	}
	sessDesc := domain.RateLimitDescriptor{
		ScopeType:       domain.QuotaScopeAgentSession,
		ScopeID:         state.SessionID,
		ModelPattern:    "*",
		MaxIterations:   maxIter,
		MaxBudgetMicros: maxSessBudget,
		WindowTTLSec:    cfg.DefaultAgentSessionTTLSec,
	}
	if sessDesc.HasLimits() {
		out = append(out, sessDesc)
	}
	return out, nil
}

func (s *Service) appendEndUserDescriptor(
	ctx context.Context,
	effID *domain.IdentityContext,
	state *RequestQuotaState,
	model string,
	modelCandidates []string,
	out []domain.RateLimitDescriptor,
) ([]domain.RateLimitDescriptor, error) {
	if state == nil || state.EndUserID == "" {
		return out, nil
	}
	var (
		eu  *domain.EndUser
		err error
	)
	if s.deps.RBAC != nil {
		eu, err = s.deps.RBAC.GetOrCreateCachedEndUser(ctx, effID.OrgID, state.EndUserID)
	} else if euRepo := s.capabilities().EndUser; euRepo != nil {
		eu, err = euRepo.GetOrCreateEndUser(ctx, effID.OrgID, state.EndUserID)
	}
	if err != nil {
		return nil, err
	}
	if eu == nil {
		return out, nil
	}
	if !eu.IsActive {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "end_user_blocked",
			Message:    fmt.Sprintf("End user %q is blocked", eu.EndUserID),
		}
	}
	if len(eu.AllowedModels) > 0 && !matchesQuotaModelListCandidates(eu.AllowedModels, modelCandidates) {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "end_user_model_restricted",
			Message:    fmt.Sprintf("End user %q is not authorized to use model %q", eu.EndUserID, model),
		}
	}
	if d := eu.ToDescriptor(); d.HasLimits() {
		out = append(out, d)
	}
	return out, nil
}

func (s *Service) appendTagDescriptors(
	ctx context.Context,
	effID *domain.IdentityContext,
	state *RequestQuotaState,
	model string,
	modelCandidates []string,
	out []domain.RateLimitDescriptor,
) ([]domain.RateLimitDescriptor, error) {
	if state == nil || len(state.TagCandidates) == 0 {
		return out, nil
	}
	var (
		tags []*domain.Tag
		err  error
	)
	if s.deps.RBAC != nil {
		tags, err = s.deps.RBAC.GetCachedTags(ctx, effID.OrgID)
	} else if tagRepo := s.capabilities().Tag; tagRepo != nil {
		tags, err = tagRepo.ListTags(ctx, storage.TagFilter{OrgID: effID.OrgID, ActiveOnly: true})
	}
	if err != nil {
		return nil, err
	}
	for _, t := range tags {
		if t == nil || !t.IsActive || t.OrgID != effID.OrgID || !slices.Contains(state.TagCandidates, t.Tag) {
			continue
		}
		state.Tags = appendUniqueQuotaStr(state.Tags, t.Tag)
		if len(t.AllowedModels) > 0 && !matchesQuotaModelListCandidates(t.AllowedModels, modelCandidates) {
			return nil, &domain.GatewayError{
				StatusCode: http.StatusForbidden,
				Type:       domain.ErrorTypePermission,
				Code:       "tag_model_restricted",
				Message:    fmt.Sprintf("Tag %q is not authorized to use model %q", t.Tag, model),
			}
		}
		if d := t.ToDescriptor(); d.HasLimits() {
			out = append(out, d)
		}
	}
	return out, nil
}

func (s *Service) appendModelAccessGroupDescriptors(
	ctx context.Context,
	effID *domain.IdentityContext,
	state *RequestQuotaState,
	model string,
	out []domain.RateLimitDescriptor,
) ([]*domain.ModelAccessGroup, []domain.RateLimitDescriptor, error) {
	var (
		magEval auth.ModelAccessGroupEvaluation
		err     error
	)
	if s.deps.RBAC != nil {
		magEval, err = s.deps.RBAC.EvaluateModelAccessGroupsWithCache(ctx, effID, model, effID.AccessGroups)
	} else if magRepo := s.capabilities().ModelAccessGroup; magRepo != nil {
		magEval, err = auth.EvaluateModelAccessGroups(ctx, magRepo, effID, model, effID.AccessGroups)
	}
	if err != nil {
		return nil, nil, err
	}
	for _, g := range magEval.MatchingGroups {
		if g == nil {
			continue
		}
		if state != nil {
			state.ModelAccessGroupIDs = appendUniqueQuotaStr(state.ModelAccessGroupIDs, g.ID)
		}
		if d := g.ToDescriptor(); d.HasLimits() {
			out = append(out, d)
		}
	}
	return magEval.MatchingGroups, out, nil
}

func (s *Service) appendQuotaPolicyDescriptors(
	ctx context.Context,
	effID *domain.IdentityContext,
	state *RequestQuotaState,
	modelCandidates []string,
	matchingGroups []*domain.ModelAccessGroup,
	out []domain.RateLimitDescriptor,
) ([]domain.RateLimitDescriptor, error) {
	var (
		policies []*domain.QuotaPolicy
		err      error
	)
	if s.deps.RBAC != nil {
		policies, err = s.deps.RBAC.GetCachedQuotaPolicies(ctx, effID.OrgID)
	} else if qRepo := s.capabilities().QuotaPolicy; qRepo != nil {
		policies, err = qRepo.ListQuotaPolicies(ctx, storage.QuotaPolicyFilter{OrgID: effID.OrgID, ActiveOnly: true})
	}
	if err != nil {
		return nil, err
	}
	defaultSessionTTL := s.config().DefaultAgentSessionTTLSec
	for _, qp := range policies {
		if qp == nil || !qp.IsActive || !matchesQuotaModelCandidates(qp.ModelPattern, modelCandidates) {
			continue
		}
		desc := qp.ToDescriptor()
		if !ResolveScopeDescriptorID(effID, state, matchingGroups, &desc) {
			continue
		}
		if desc.ScopeType == domain.QuotaScopeAgentSession && desc.WindowTTLSec <= 0 && defaultSessionTTL > 0 {
			desc.WindowTTLSec = defaultSessionTTL
		}
		if state != nil && qp.ID != "" {
			state.MatchedQuotaPolicyIDs = appendUniqueQuotaStr(state.MatchedQuotaPolicyIDs, qp.ID)
		}
		if desc.HasLimits() {
			out = append(out, desc)
		}
	}
	return out, nil
}

func (s *Service) appendBudgetWindowDescriptors(
	ctx context.Context,
	effID *domain.IdentityContext,
	state *RequestQuotaState,
	matchingGroups []*domain.ModelAccessGroup,
	now time.Time,
	out []domain.RateLimitDescriptor,
) ([]domain.RateLimitDescriptor, error) {
	caps := s.capabilities()
	bwRepo := caps.BudgetWindow
	if bwRepo == nil {
		return out, nil
	}
	windows, err := bwRepo.ListBudgetWindowLimits(ctx, storage.BudgetWindowFilter{
		OrgID:            effID.OrgID,
		SkipRollingSpend: caps.RollingSpendHistory != nil,
	})
	if err != nil {
		return nil, err
	}
	for _, bw := range windows {
		if bw == nil || bw.MaxBudgetMicros <= 0 {
			continue
		}
		desc := bw.ToDescriptor()
		if !ResolveScopeDescriptorID(effID, state, matchingGroups, &desc) {
			continue
		}
		if bw.WindowType != domain.BudgetWindowRolling24h && !bw.WindowResetAt.IsZero() && !now.Before(bw.WindowResetAt) {
			// Periodic window has expired and is awaiting background reset.
			desc.SpentFloorMicros = 0
		}
		if desc.HasLimits() {
			out = append(out, desc)
		}
	}
	return out, nil
}

// ResolveScopeDescriptorID binds wildcard or named descriptor scope IDs to the
// concrete identity/request attributes on effID and state.
func ResolveScopeDescriptorID(
	effID *domain.IdentityContext,
	state *RequestQuotaState,
	groups []*domain.ModelAccessGroup,
	desc *domain.RateLimitDescriptor,
) bool {
	if desc == nil {
		return false
	}
	switch desc.ScopeType {
	case domain.QuotaScopeEndUser, domain.QuotaScopeModelPerEndUser:
		return resolveWildcardStateScope(state, desc, func(st *RequestQuotaState) string { return st.EndUserID })
	case domain.QuotaScopeTag:
		return resolveTagScope(state, desc)
	case domain.QuotaScopeModelAccessGroup:
		return resolveModelAccessGroupScope(state, groups, desc)
	case domain.QuotaScopeAgentSession:
		return resolveWildcardStateScope(state, desc, func(st *RequestQuotaState) string { return st.SessionID })
	default:
		return MatchesQuotaScope(effID, desc.ScopeType, desc.ScopeID)
	}
}

func resolveWildcardStateScope(state *RequestQuotaState, desc *domain.RateLimitDescriptor, getter func(*RequestQuotaState) string) bool {
	if state == nil {
		return false
	}
	val := getter(state)
	if val == "" || (desc.ScopeID != "*" && desc.ScopeID != val) {
		return false
	}
	desc.ScopeID = val
	return true
}

func resolveTagScope(state *RequestQuotaState, desc *domain.RateLimitDescriptor) bool {
	if state == nil || !slices.Contains(state.TagCandidates, desc.ScopeID) {
		return false
	}
	state.Tags = appendUniqueQuotaStr(state.Tags, desc.ScopeID)
	return true
}

func resolveModelAccessGroupScope(state *RequestQuotaState, groups []*domain.ModelAccessGroup, desc *domain.RateLimitDescriptor) bool {
	for _, g := range groups {
		if g != nil && (desc.ScopeID == g.ID || desc.ScopeID == g.Name) {
			desc.ScopeID = g.ID
			if state != nil {
				state.ModelAccessGroupIDs = appendUniqueQuotaStr(state.ModelAccessGroupIDs, g.ID)
			}
			return true
		}
	}
	return false
}

func minPositiveInt(vals ...int) int {
	best := 0
	for _, v := range vals {
		if v > 0 && (best == 0 || v < best) {
			best = v
		}
	}
	return best
}

func minPositiveInt64(vals ...int64) int64 {
	best := int64(0)
	for _, v := range vals {
		if v > 0 && (best == 0 || v < best) {
			best = v
		}
	}
	return best
}

type descriptorMergeKey struct {
	ScopeType    domain.QuotaScopeType
	ScopeID      string
	ModelPattern string
	WindowType   domain.BudgetWindowType
}

// MergeExtendedDescriptors deduplicates descriptors sharing the same
// (ScopeType, ScopeID, ModelPattern, WindowType) tuple by taking the tightest
// positive ceiling and highest spent floor.
func MergeExtendedDescriptors(descriptors []domain.RateLimitDescriptor) []domain.RateLimitDescriptor {
	if len(descriptors) <= 1 {
		return descriptors
	}
	out := make([]domain.RateLimitDescriptor, 0, len(descriptors))
	indexByKey := make(map[descriptorMergeKey]int, len(descriptors))
	for _, d := range descriptors {
		if !d.HasLimits() {
			continue
		}
		if d.ModelPattern == "" {
			d.ModelPattern = "*"
		}
		key := descriptorMergeKey{
			ScopeType:    d.ScopeType,
			ScopeID:      d.ScopeID,
			ModelPattern: d.ModelPattern,
			WindowType:   d.WindowType,
		}
		if idx, exists := indexByKey[key]; exists {
			mergeDescriptorInto(&out[idx], d)
			continue
		}
		indexByKey[key] = len(out)
		out = append(out, d)
	}
	return out
}

func mergeDescriptorInto(existing *domain.RateLimitDescriptor, d domain.RateLimitDescriptor) {
	existing.RPMLimit = minPositiveInt(existing.RPMLimit, d.RPMLimit)
	existing.TPMLimit = minPositiveInt(existing.TPMLimit, d.TPMLimit)
	existing.ITPMLimit = minPositiveInt(existing.ITPMLimit, d.ITPMLimit)
	existing.OTPMLimit = minPositiveInt(existing.OTPMLimit, d.OTPMLimit)
	existing.TPDLimit = minPositiveInt64(existing.TPDLimit, d.TPDLimit)
	existing.MaxConcurrent = minPositiveInt(existing.MaxConcurrent, d.MaxConcurrent)
	existing.MaxIterations = minPositiveInt(existing.MaxIterations, d.MaxIterations)
	existing.MaxBudgetMicros = minPositiveInt64(existing.MaxBudgetMicros, d.MaxBudgetMicros)
	if d.SpentFloorMicros > existing.SpentFloorMicros {
		existing.SpentFloorMicros = d.SpentFloorMicros
	}
	if d.WindowTTLSec > existing.WindowTTLSec {
		existing.WindowTTLSec = d.WindowTTLSec
	}
}

// DescriptorsHaveBudget reports whether any descriptor enforces a monetary cap.
func DescriptorsHaveBudget(descriptors []domain.RateLimitDescriptor) bool {
	for _, d := range descriptors {
		if d.MaxBudgetMicros > 0 {
			return true
		}
	}
	return false
}

// HasLegacyBudget reports whether id carries any of the 4 legacy budget ceilings.
func HasLegacyBudget(id *domain.IdentityContext) bool {
	return id != nil && (id.KeyMaxBudgetMicros > 0 || id.TeamMaxBudgetMicros > 0 || id.UserMaxBudgetMicros > 0 || id.OrgMaxBudgetMicros > 0)
}

// RequestHasBudget reports whether either legacy identity budgets or extended
// quota descriptors enforce a monetary cap for (id, model).
func (s *Service) RequestHasBudget(ctx context.Context, id *domain.IdentityContext, model string) bool {
	if IdentityHasBudget(id) {
		return true
	}
	if s == nil || id == nil {
		return false
	}
	ext, err := s.BuildExtendedQuotaDescriptors(ctx, id, model, s.nowUTC())
	if err != nil {
		return false
	}
	return DescriptorsHaveBudget(ext)
}

// IncrementBudgetWindowSpendBestEffort updates persistent multi-window and
// extended-scope spend counters when SpendWorker is disabled.
func (s *Service) IncrementBudgetWindowSpendBestEffort(reqCtx context.Context, id *domain.IdentityContext, deltaMicros int64) {
	if s == nil || s.deps.Store == nil || id == nil || id.OrgID == "" || deltaMicros <= 0 {
		return
	}
	state := RequestQuotaStateFromContext(reqCtx)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	caps := s.capabilities()
	if bwRepo := caps.BudgetWindow; bwRepo != nil {
		incrementBudgetWindowScopes(ctx, bwRepo, id, state, deltaMicros)
	}
	if state != nil {
		incrementStateScopeSpend(ctx, caps, id.OrgID, state, deltaMicros)
	}
}

func incrementStateScopeSpend(ctx context.Context, caps storage.Capabilities, orgID string, state *RequestQuotaState, deltaMicros int64) {
	if state.EndUserID != "" && caps.EndUser != nil {
		_ = caps.EndUser.IncrementEndUserSpend(ctx, orgID, state.EndUserID, deltaMicros)
	}
	if caps.Tag != nil {
		for _, tag := range state.Tags {
			_ = caps.Tag.IncrementTagSpend(ctx, orgID, tag, deltaMicros)
		}
	}
	if caps.ModelAccessGroup != nil {
		for _, magID := range state.ModelAccessGroupIDs {
			_ = caps.ModelAccessGroup.IncrementModelAccessGroupSpend(ctx, magID, deltaMicros)
		}
	}
}

func incrementBudgetWindowScopes(ctx context.Context, bwRepo storage.BudgetWindowRepository, id *domain.IdentityContext, state *RequestQuotaState, deltaMicros int64) {
	_ = bwRepo.IncrementBudgetWindowSpend(ctx, id.OrgID, domain.QuotaScopeOrg, id.OrgID, deltaMicros)
	if id.TeamID != "" {
		_ = bwRepo.IncrementBudgetWindowSpend(ctx, id.OrgID, domain.QuotaScopeTeam, id.TeamID, deltaMicros)
	}
	if id.UserID != "" {
		_ = bwRepo.IncrementBudgetWindowSpend(ctx, id.OrgID, domain.QuotaScopeUser, id.UserID, deltaMicros)
	}
	if id.VirtualKeyID != "" {
		_ = bwRepo.IncrementBudgetWindowSpend(ctx, id.OrgID, domain.QuotaScopeKey, id.VirtualKeyID, deltaMicros)
	}
	if id.ProjectID != "" {
		_ = bwRepo.IncrementBudgetWindowSpend(ctx, id.OrgID, domain.QuotaScopeProject, id.ProjectID, deltaMicros)
	}
	if tmID := TeamMemberScopeID(id.TeamID, id.UserID); tmID != "" {
		_ = bwRepo.IncrementBudgetWindowSpend(ctx, id.OrgID, domain.QuotaScopeTeamMember, tmID, deltaMicros)
	}
	if state == nil {
		return
	}
	if state.EndUserID != "" {
		_ = bwRepo.IncrementBudgetWindowSpend(ctx, id.OrgID, domain.QuotaScopeEndUser, state.EndUserID, deltaMicros)
	}
	for _, tag := range state.Tags {
		_ = bwRepo.IncrementBudgetWindowSpend(ctx, id.OrgID, domain.QuotaScopeTag, tag, deltaMicros)
	}
	for _, magID := range state.ModelAccessGroupIDs {
		_ = bwRepo.IncrementBudgetWindowSpend(ctx, id.OrgID, domain.QuotaScopeModelAccessGroup, magID, deltaMicros)
	}
}
