package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"golang.org/x/sync/singleflight"
)

const defaultMaxCacheMissFlights = 512

// RequestCacheOptions captures normalized per-request cache control directives parsed from
// HTTP Cache-Control, X-Gateway-Cache-Control, and X-Gateway-Cache-Similarity headers.
type RequestCacheOptions struct {
	Bypass             bool
	Force              bool
	Enabled            bool
	SimilarityOverride float64
}

// ParseCacheControl parses standard Cache-Control, X-Gateway-Cache-Control, and optional
// X-Gateway-Cache-Similarity headers case-insensitively. Disabling directives always win.
func ParseCacheControl(cacheControl, gatewayCacheControl, similarityHeader string) RequestCacheOptions {
	var opts RequestCacheOptions
	combined := strings.TrimSpace(cacheControl)
	if gw := strings.TrimSpace(gatewayCacheControl); gw != "" {
		if combined != "" {
			combined += "," + gw
		} else {
			combined = gw
		}
	}
	if combined != "" {
		for _, rawPart := range strings.Split(combined, ",") {
			part := strings.ToLower(strings.TrimSpace(rawPart))
			switch part {
			case "":
				continue
			case "no-cache", "no-store", "bypass", "max-age=0":
				opts.Bypass = true
				opts.Force = false
				opts.Enabled = false
				return opts
			case "force":
				opts.Force = true
				opts.Enabled = true
			case "enabled":
				opts.Enabled = true
			}
		}
	}
	if simStr := strings.TrimSpace(similarityHeader); simStr != "" {
		if f, err := strconv.ParseFloat(simStr, 64); err == nil && f > 0 && f <= 1.0 {
			opts.SimilarityOverride = f
		}
	}
	return opts
}

// PrincipalScope identifies the exact tenant principal a cache entry belongs to.
// Semantic and exact chat cache keys bind every field so users, projects, or
// virtual keys on the same team can never cross-hit each other's entries.
type PrincipalScope struct {
	OrgID        string
	TeamID       string
	ProjectID    string
	UserID       string
	VirtualKeyID string
}

// ChatLookupResult captures the outcome of a chat cache lookup, carrying pre-computed keys
// and (for semantic mode) the prompt embedding so a miss can be stored with zero extra embeds.
type ChatLookupResult struct {
	Eligible   bool
	Hit        bool
	CacheType  string // "exact" or "semantic"
	Similarity float64
	Response   *domain.CanonicalChatResponse

	exactKey        string
	requestedModel  string
	scopeHash       string
	prompt          string
	embedding       []float32
	semanticAllowed bool
}

// MetricsSnapshot captures backend-agnostic response cache counters and local occupancy stats.
type MetricsSnapshot struct {
	BackendType  string
	Hits         uint64
	Misses       uint64
	SemanticHits uint64
	Errors       uint64
	Entries      int
	Capacity     int
	Evictions    uint64
}

// ResponseCache provides tenant-isolated response caching backed by one explicit Backend
// ("local", "redis", or "redis-semantic").
type ResponseCache struct {
	enabled     bool
	ttl         time.Duration
	backend     Backend
	semantic    SemanticBackend
	excluded    map[string]bool
	maxMessages int

	revision     atomic.Int64
	hits         atomic.Uint64
	misses       atomic.Uint64
	semanticHits atomic.Uint64
	errors       atomic.Uint64

	missFlights   singleflight.Group
	missInFlight  atomic.Int64
	maxMissFlight int64
}

// NewResponseCacheFromConfig constructs a ResponseCache with the configured backend type
// ("local", "redis", or "redis-semantic").
func NewResponseCacheFromConfig(cfg config.CacheConfig, redisFabric *storage.RedisFabric, embedFn EmbedFunc) *ResponseCache {
	ttl := cfg.DefaultTTL
	if ttl <= 0 {
		ttl = time.Hour
	}
	maxEntries := cfg.MaxEntries
	if maxEntries <= 0 && cfg.MaxL1Entries > 0 {
		maxEntries = cfg.MaxL1Entries
	}
	if maxEntries <= 0 {
		maxEntries = defaultLocalMaxEntries
	}
	maxItemBytes := cfg.MaxItemBytes
	if maxItemBytes <= 0 {
		maxItemBytes = defaultLocalMaxItemBytes
	}
	cacheType := strings.ToLower(strings.TrimSpace(cfg.Type))
	if cacheType == "" {
		cacheType = config.CacheTypeLocal
	}

	var backend Backend
	var semBackend SemanticBackend
	switch cacheType {
	case config.CacheTypeRedis:
		if redisFabric != nil && redisFabric.Client() != nil {
			backend = NewRedisBackend(redisFabric, cfg.Namespace, maxItemBytes)
		} else {
			slog.Warn("Redis cache configured without active Redis client; falling back to local in-memory cache",
				slog.String("component", "cache"),
				slog.String("configured_type", "redis"),
			)
			backend = NewLocalBackend(maxEntries, maxItemBytes)
		}
	case config.CacheTypeRedisSemantic:
		if redisFabric != nil && redisFabric.Client() != nil {
			sb := NewRedisSemanticBackend(redisFabric, cfg.Namespace, maxItemBytes, cfg.Semantic, embedFn)
			backend = sb
			semBackend = sb
		} else {
			slog.Warn("Redis semantic cache configured without active Redis client; falling back to local in-memory cache",
				slog.String("component", "cache"),
				slog.String("configured_type", "redis-semantic"),
			)
			backend = NewLocalBackend(maxEntries, maxItemBytes)
		}
	default:
		backend = NewLocalBackend(maxEntries, maxItemBytes)
	}

	excluded := make(map[string]bool, len(cfg.ExcludedCallTypes))
	for _, ct := range cfg.ExcludedCallTypes {
		if norm := normalizeCallType(ct); norm != "" {
			excluded[norm] = true
		}
	}

	return &ResponseCache{
		enabled:       cfg.Enabled,
		ttl:           ttl,
		backend:       backend,
		semantic:      semBackend,
		excluded:      excluded,
		maxMessages:   cfg.Semantic.MaxMessages,
		maxMissFlight: defaultMaxCacheMissFlights,
	}
}

// NewResponseCacheWithBackend creates a ResponseCache around an explicit Backend (useful for tests).
func NewResponseCacheWithBackend(enabled bool, ttl time.Duration, backend Backend, excludedCallTypes []string, maxMessages int) *ResponseCache {
	if ttl <= 0 {
		ttl = time.Hour
	}
	excluded := make(map[string]bool, len(excludedCallTypes))
	for _, ct := range excludedCallTypes {
		if norm := normalizeCallType(ct); norm != "" {
			excluded[norm] = true
		}
	}
	sem, _ := backend.(SemanticBackend)
	return &ResponseCache{
		enabled:       enabled,
		ttl:           ttl,
		backend:       backend,
		semantic:      sem,
		excluded:      excluded,
		maxMessages:   maxMessages,
		maxMissFlight: defaultMaxCacheMissFlights,
	}
}

// NewLocalResponseCache creates an in-memory ResponseCache with default settings.
func NewLocalResponseCache(enabled bool, ttl time.Duration, maxEntries int) *ResponseCache {
	return NewResponseCacheWithBackend(enabled, ttl, NewLocalBackend(maxEntries, defaultLocalMaxItemBytes), []string{"embedding"}, 4)
}

func normalizeCallType(ct string) string {
	switch strings.ToLower(strings.TrimSpace(ct)) {
	case "chat", "chat_completion", "completion_chat", "messages", "responses":
		return "chat"
	case "completion", "text_completion", "legacy_completion":
		return "completion"
	case "embedding", "embeddings", "aembedding":
		return "embedding"
	default:
		return strings.ToLower(strings.TrimSpace(ct))
	}
}

func (c *ResponseCache) isCallTypeExcluded(callType string) bool {
	if c == nil || len(c.excluded) == 0 {
		return false
	}
	return c.excluded[normalizeCallType(callType)]
}

// Enabled reports whether response caching is enabled.
func (c *ResponseCache) Enabled() bool {
	return c != nil && c.enabled
}

// Type returns the active backend type ("local", "redis", or "redis-semantic").
func (c *ResponseCache) Type() string {
	if c == nil || c.backend == nil {
		return config.CacheTypeLocal
	}
	return c.backend.Type()
}

// IsCacheable reports whether a synchronous ChatCompletion request is eligible for caching.
func (c *ResponseCache) IsCacheable(req *domain.CanonicalChatRequest, opts RequestCacheOptions) bool {
	if c == nil || !c.enabled || req == nil || req.Stream || c.isCallTypeExcluded("chat") {
		return false
	}
	if opts.Bypass {
		return false
	}
	if opts.Enabled || opts.Force {
		return true
	}
	// Semantic cache is explicitly enabled to match paraphrased prompts (unless bypassed or streaming);
	// exact-match cache requires temperature == 0 or a non-nil seed by default for deterministic outputs.
	if c.semantic != nil {
		return req.Temperature == nil || *req.Temperature == 0 || hasNonNilExtraParam(req.ExtraParams, "seed")
	}
	return (req.Temperature != nil && *req.Temperature == 0) || hasNonNilExtraParam(req.ExtraParams, "seed")
}

func hasNonNilExtraParam(extra map[string]any, key string) bool {
	if len(extra) == 0 {
		return false
	}
	v, ok := extra[key]
	return ok && v != nil
}

// LookupChat checks the configured backend (exact or semantic) for a cached chat response.
func (c *ResponseCache) LookupChat(
	ctx context.Context,
	orgID, teamID, allowedModelScope string,
	req *domain.CanonicalChatRequest,
	opts RequestCacheOptions,
) ChatLookupResult {
	return c.LookupChatWithPrincipal(ctx, PrincipalScope{OrgID: orgID, TeamID: teamID}, allowedModelScope, req, opts)
}

// LookupChatWithPrincipal behaves like LookupChat and binds the full principal identity
// (project, user, and virtual key) into both exact and semantic cache scopes.
func (c *ResponseCache) LookupChatWithPrincipal(
	ctx context.Context,
	principal PrincipalScope,
	allowedModelScope string,
	req *domain.CanonicalChatRequest,
	opts RequestCacheOptions,
) ChatLookupResult {
	if !c.IsCacheable(req, opts) {
		return ChatLookupResult{}
	}

	orgID := principal.OrgID
	exactKey := c.ComputeKeyWithPrincipal(principal, allowedModelScope, req)
	if exactKey == "" {
		return ChatLookupResult{}
	}
	res := ChatLookupResult{
		Eligible:       true,
		exactKey:       exactKey,
		requestedModel: req.Model,
	}

	// Semantic matching is strictly forbidden for tool-bearing requests: it could
	// replay a parameterized tool invocation onto a paraphrased prompt.
	semanticAllowed := !requestHasTools(req)

	// Semantic mode: attempt exact KV fast-path first (zero embedding cost on identical repeat),
	// then fall back to Redis Vector Similarity Search if eligible by max_messages.
	if c.semantic != nil {
		return c.lookupChatSemanticMode(ctx, principal, allowedModelScope, req, opts, res, semanticAllowed)
	}

	// Exact-match mode ("local" or "redis").
	raw, hit, err := c.backend.Get(ctx, orgID, exactKey)
	if err != nil {
		c.errors.Add(1)
		c.misses.Add(1)
		slog.WarnContext(ctx, "Exact cache lookup failed; failing open",
			slog.String("component", "cache"),
			slog.String("backend", c.Type()),
			slog.String("org_id", orgID),
			slog.String("error", err.Error()),
		)
		return res
	}
	if !hit || len(raw) == 0 {
		c.misses.Add(1)
		return res
	}
	var resp domain.CanonicalChatResponse
	if json.Unmarshal(raw, &resp) != nil {
		c.misses.Add(1)
		return res
	}
	c.hits.Add(1)
	res.Hit = true
	res.CacheType = CacheHitTypeExact
	res.Response = cloneResponse(&resp)
	return res
}

// StoreChat persists a chat response in the active backend, reusing any embedding computed
// during LookupChat so semantic cache writes never trigger a duplicate embedding API call.
func (c *ResponseCache) StoreChat(ctx context.Context, lookup ChatLookupResult, orgID string, resp *domain.CanonicalChatResponse) {
	if c == nil || !c.enabled || !lookup.Eligible || lookup.exactKey == "" || resp == nil {
		return
	}
	raw, err := json.Marshal(cloneResponse(resp))
	if err != nil {
		return
	}
	meta := EntryMeta{
		OrgID:          orgID,
		Model:          resp.Model,
		RequestedModel: lookup.requestedModel,
		Modality:       "chat",
	}
	if err := c.backend.Set(ctx, orgID, lookup.exactKey, raw, meta, c.ttl); err != nil {
		c.errors.Add(1)
		slog.WarnContext(ctx, "Exact cache store failed",
			slog.String("component", "cache"),
			slog.String("backend", c.Type()),
			slog.String("org_id", orgID),
			slog.String("error", err.Error()),
		)
	}
	if c.semantic != nil && lookup.semanticAllowed && lookup.scopeHash != "" && lookup.prompt != "" && !responseHasToolCalls(resp) {
		if err := c.semantic.StoreSemantic(ctx, SemanticStore{
			OrgID:          orgID,
			Model:          resp.Model,
			RequestedModel: lookup.requestedModel,
			ScopeHash:      lookup.scopeHash,
			Prompt:         lookup.prompt,
			Payload:        raw,
			Embedding:      lookup.embedding,
			TTL:            c.ttl,
		}); err != nil {
			c.errors.Add(1)
			slog.WarnContext(ctx, "Semantic cache store failed",
				slog.String("component", "cache"),
				slog.String("backend", c.Type()),
				slog.String("org_id", orgID),
				slog.String("error", err.Error()),
			)
		}
	}
}

// ComputeKey generates a collision-resistant SHA-256 cache key scoped to orgID and req.
func (c *ResponseCache) ComputeKey(orgID string, req *domain.CanonicalChatRequest) string {
	return c.ComputeKeyWithScope(orgID, "", "", req)
}

// ComputeKeyWithScope generates a collision-resistant SHA-256 cache key scoped to orgID and teamID,
// and when allowedModelScope is provided (or for virtual router aliases), also scoped to
// allowedModelScope so distinct keys and teams never share cache entries across isolation boundaries.
func (c *ResponseCache) ComputeKeyWithScope(orgID, teamID, allowedModelScope string, req *domain.CanonicalChatRequest) string {
	return c.ComputeKeyWithPrincipal(PrincipalScope{OrgID: orgID, TeamID: teamID}, allowedModelScope, req)
}

// ComputeKeyWithPrincipal generates a collision-resistant SHA-256 cache key scoped to the
// full principal identity, the effective model scope, and the exact request.
func (c *ResponseCache) ComputeKeyWithPrincipal(principal PrincipalScope, allowedModelScope string, req *domain.CanonicalChatRequest) string {
	type keyPayload struct {
		OrgID          string                       `json:"org_id"`
		TeamID         string                       `json:"team_id,omitempty"`
		ProjectID      string                       `json:"project_id,omitempty"`
		UserID         string                       `json:"user_id,omitempty"`
		VirtualKeyID   string                       `json:"virtual_key_id,omitempty"`
		EffectiveModel string                       `json:"effective_model,omitempty"`
		Request        *domain.CanonicalChatRequest `json:"request"`
	}
	if req == nil {
		return ""
	}
	canonical := *req
	canonical.RequestID = ""
	canonical.Stream = false
	payload := keyPayload{
		OrgID:        principal.OrgID,
		TeamID:       principal.TeamID,
		ProjectID:    principal.ProjectID,
		UserID:       principal.UserID,
		VirtualKeyID: principal.VirtualKeyID,
		Request:      &canonical,
	}
	if allowedModelScope != "" {
		payload.EffectiveModel = allowedModelScope
	} else if isVirtualModelAlias(req.Model) {
		payload.EffectiveModel = req.ResolvedModel
	}
	h := sha256.New()
	if err := json.NewEncoder(h).Encode(payload); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// lookupChatSemanticMode handles exact KV fast-path followed by semantic vector search.
func (c *ResponseCache) lookupChatSemanticMode(
	ctx context.Context,
	principal PrincipalScope,
	allowedModelScope string,
	req *domain.CanonicalChatRequest,
	opts RequestCacheOptions,
	res ChatLookupResult,
	semanticAllowed bool,
) ChatLookupResult {
	orgID := principal.OrgID
	if raw, hit, err := c.backend.Get(ctx, orgID, res.exactKey); err == nil && hit {
		var resp domain.CanonicalChatResponse
		if json.Unmarshal(raw, &resp) == nil {
			c.hits.Add(1)
			res.Hit = true
			res.CacheType = CacheHitTypeExact
			res.Response = cloneResponse(&resp)
			return res
		}
	} else if err != nil {
		c.errors.Add(1)
		slog.WarnContext(ctx, "Exact cache lookup failed; failing open",
			slog.String("component", "cache"),
			slog.String("backend", c.Type()),
			slog.String("org_id", orgID),
			slog.String("error", err.Error()),
		)
	}

	if !semanticAllowed {
		c.misses.Add(1)
		return res
	}

	prompt, priorTurns, ok := extractSemanticPrompt(req, c.maxMessages)
	if !ok {
		c.misses.Add(1)
		return res
	}
	scopeHash := computeSemanticScopeHashWithPrincipal(principal, allowedModelScope, req, priorTurns)
	if scopeHash == "" {
		c.misses.Add(1)
		return res
	}
	res.scopeHash = scopeHash
	res.prompt = prompt
	res.semanticAllowed = true
	outcome, err := c.semantic.SearchSemantic(ctx, SemanticLookup{
		OrgID:             orgID,
		ScopeHash:         scopeHash,
		Prompt:            prompt,
		ThresholdOverride: opts.SimilarityOverride,
	})
	res.embedding = outcome.Embedding
	if err != nil {
		c.errors.Add(1)
		c.misses.Add(1)
		slog.WarnContext(ctx, "Semantic cache lookup failed; failing open",
			slog.String("component", "cache"),
			slog.String("backend", c.Type()),
			slog.String("org_id", orgID),
			slog.String("error", err.Error()),
		)
		return res
	}
	if outcome.Hit && len(outcome.Payload) > 0 {
		var resp domain.CanonicalChatResponse
		// Never replay a pre-existing tool-call response through semantic matching.
		if json.Unmarshal(outcome.Payload, &resp) == nil && !responseHasToolCalls(&resp) {
			c.hits.Add(1)
			c.semanticHits.Add(1)
			res.Hit = true
			res.CacheType = CacheHitTypeSemantic
			res.Similarity = outcome.Similarity
			res.Response = cloneResponse(&resp)
			return res
		}
	}
	c.misses.Add(1)
	return res
}

// CoalesceKey returns the exact tenant/principal-scoped key used to coalesce concurrent misses.
func (r ChatLookupResult) CoalesceKey() string {
	return r.exactKey
}

// Coalesce collapses concurrent identical cache misses for the same tenant/principal
// scoped key onto a single upstream execution. The second return value is true only
// for coalesced followers that reused the leader's result, ensuring the leader always
// bills upstream spend and populates the cache. The number of participating callers is
// bounded; overflow callers execute directly (fail open) rather than waiting.
func Coalesce[T any](c *ResponseCache, key string, fn func() (T, error)) (T, bool, error) {
	var zero T
	if c == nil || key == "" {
		v, err := fn()
		return v, false, err
	}
	limit := c.maxMissFlight
	if limit <= 0 {
		limit = defaultMaxCacheMissFlights
	}
	if c.missInFlight.Add(1) > limit {
		c.missInFlight.Add(-1)
		v, err := fn()
		return v, false, err
	}
	defer c.missInFlight.Add(-1)

	isLeader := false
	raw, err, shared := c.missFlights.Do(key, func() (any, error) {
		isLeader = true
		return fn()
	})
	follower := shared && !isLeader
	if err != nil {
		return zero, follower, err
	}
	v, ok := raw.(T)
	if !ok {
		return zero, follower, nil
	}
	return v, follower, nil
}

// IsVirtualModelAlias reports whether model uses a built-in virtual router alias ("auto" or "router/*").
func IsVirtualModelAlias(model string) bool {
	return isVirtualModelAlias(model)
}

func isVirtualModelAlias(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	return m == "auto" || strings.HasPrefix(m, "router/")
}

// extractSemanticPrompt extracts the final user prompt and any preceding non-system turns for
// semantic vector caching. Returns ok=false when the conversation exceeds maxMessages (when > 0;
// maxMessages < 0 is unlimited), when any message contains non-text multimodal parts (images,
// documents, audio) or tool/tool_calls content, or when the final non-system turn is not a user message.
func extractSemanticPrompt(req *domain.CanonicalChatRequest, maxMessages int) (string, []domain.CanonicalMessage, bool) {
	if req == nil || len(req.Messages) == 0 {
		return "", nil, false
	}
	var nonSystem []domain.CanonicalMessage
	for _, msg := range req.Messages {
		if messageHasNonTextMultimodalParts(msg) {
			return "", nil, false
		}
		role := strings.ToLower(strings.TrimSpace(msg.Role))
		if role == "tool" || len(msg.ToolCalls) > 0 || strings.TrimSpace(msg.ToolCallID) != "" {
			return "", nil, false
		}
		if role != "system" && role != "developer" {
			nonSystem = append(nonSystem, msg)
		}
	}
	if len(nonSystem) == 0 {
		return "", nil, false
	}
	if maxMessages > 0 && len(nonSystem) > maxMessages {
		return "", nil, false
	}
	last := nonSystem[len(nonSystem)-1]
	if strings.ToLower(strings.TrimSpace(last.Role)) != "user" {
		return "", nil, false
	}
	lastUser := extractMessageText(last)
	if strings.TrimSpace(lastUser) == "" {
		return "", nil, false
	}
	var priorTurns []domain.CanonicalMessage
	if len(nonSystem) > 1 {
		priorTurns = nonSystem[:len(nonSystem)-1]
	}
	return lastUser, priorTurns, true
}

func messageHasNonTextMultimodalParts(msg domain.CanonicalMessage) bool {
	for _, p := range msg.Parts {
		if p.ImageURL != nil || p.Document != nil {
			return true
		}
		pt := strings.ToLower(strings.TrimSpace(p.Type))
		if pt != "" && pt != "text" && pt != "input_text" {
			return true
		}
	}
	return false
}

func extractMessageText(msg domain.CanonicalMessage) string {
	if t := strings.TrimSpace(msg.Content); t != "" {
		return t
	}
	var sb strings.Builder
	for _, p := range msg.Parts {
		if p.Type == "text" && strings.TrimSpace(p.Text) != "" {
			if sb.Len() > 0 {
				sb.WriteByte('\n')
			}
			sb.WriteString(strings.TrimSpace(p.Text))
		}
	}
	return sb.String()
}

// computeSemanticScopeHash binds tenant identity, model, system instructions, prior multi-turn
// conversation context, tools, extra provider params, and generation parameters into a hex TAG
// so vector similarity never leaks across scopes or conversation contexts.
func computeSemanticScopeHash(orgID, teamID, allowedModelScope string, req *domain.CanonicalChatRequest, priorTurns []domain.CanonicalMessage) string {
	return computeSemanticScopeHashWithPrincipal(PrincipalScope{OrgID: orgID, TeamID: teamID}, allowedModelScope, req, priorTurns)
}

// computeSemanticScopeHashWithPrincipal additionally binds project, user, and virtual-key
// identity so two principals on the same team can never share a semantic entry.
func computeSemanticScopeHashWithPrincipal(principal PrincipalScope, allowedModelScope string, req *domain.CanonicalChatRequest, priorTurns []domain.CanonicalMessage) string {
	type scopePayload struct {
		OrgID             string                    `json:"org_id"`
		TeamID            string                    `json:"team_id,omitempty"`
		ProjectID         string                    `json:"project_id,omitempty"`
		UserID            string                    `json:"user_id,omitempty"`
		VirtualKeyID      string                    `json:"virtual_key_id,omitempty"`
		AllowedModelScope string                    `json:"allowed_model_scope,omitempty"`
		Model             string                    `json:"model"`
		SystemMessages    []string                  `json:"system_messages,omitempty"`
		PriorTurns        []domain.CanonicalMessage `json:"prior_turns,omitempty"`
		Tools             []domain.CanonicalTool    `json:"tools,omitempty"`
		ToolChoice        any                       `json:"tool_choice,omitempty"`
		ResponseFormat    *domain.ResponseFormat    `json:"response_format,omitempty"`
		ReasoningEffort   string                    `json:"reasoning_effort,omitempty"`
		Temperature       *float64                  `json:"temperature,omitempty"`
		TopP              *float64                  `json:"top_p,omitempty"`
		MaxTokens         *int                      `json:"max_tokens,omitempty"`
		Stop              []string                  `json:"stop,omitempty"`
		User              string                    `json:"user,omitempty"`
		ExtraParams       map[string]any            `json:"extra_params,omitempty"`
	}
	if req == nil {
		return ""
	}
	var sysMsgs []string
	for _, msg := range req.Messages {
		role := strings.ToLower(strings.TrimSpace(msg.Role))
		if role == "system" || role == "developer" {
			sysMsgs = append(sysMsgs, role+":"+extractMessageText(msg))
		}
	}
	sp := scopePayload{
		OrgID:             principal.OrgID,
		TeamID:            principal.TeamID,
		ProjectID:         principal.ProjectID,
		UserID:            principal.UserID,
		VirtualKeyID:      principal.VirtualKeyID,
		AllowedModelScope: allowedModelScope,
		Model:             req.Model,
		SystemMessages:    sysMsgs,
		PriorTurns:        priorTurns,
		Tools:             req.Tools,
		ToolChoice:        req.ToolChoice,
		ResponseFormat:    req.ResponseFormat,
		ReasoningEffort:   req.ReasoningEffort,
		Temperature:       req.Temperature,
		TopP:              req.TopP,
		MaxTokens:         req.MaxTokens,
		Stop:              req.Stop,
		User:              req.User,
		ExtraParams:       req.ExtraParams,
	}
	h := sha256.New()
	if err := json.NewEncoder(h).Encode(sp); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// requestHasTools reports whether the request carries tool/function definitions or a tool choice.
func requestHasTools(req *domain.CanonicalChatRequest) bool {
	if req == nil {
		return false
	}
	return len(req.Tools) > 0 || req.ToolChoice != nil
}

// responseHasToolCalls reports whether any choice contains tool calls or a tool-call finish reason.
func responseHasToolCalls(resp *domain.CanonicalChatResponse) bool {
	if resp == nil {
		return false
	}
	for _, ch := range resp.Choices {
		if len(ch.Message.ToolCalls) > 0 {
			return true
		}
		switch strings.ToLower(strings.TrimSpace(ch.FinishReason)) {
		case "tool_calls", "function_call":
			return true
		}
	}
	return false
}

// IsCompletionCacheable reports whether a synchronous legacy completion request is cacheable.
func (c *ResponseCache) IsCompletionCacheable(req *domain.CanonicalCompletionRequest, opts RequestCacheOptions) bool {
	if c == nil || !c.enabled || req == nil || req.Stream || c.isCallTypeExcluded("completion") {
		return false
	}
	if opts.Bypass {
		return false
	}
	if opts.Enabled || opts.Force {
		return true
	}
	return req.Temperature != nil && *req.Temperature == 0
}

// ComputeCompletionKeyWithScope generates a SHA-256 key for `/v1/completions`.
func (c *ResponseCache) ComputeCompletionKeyWithScope(orgID, teamID, effectiveModel string, req *domain.CanonicalCompletionRequest) string {
	type completionKeyPayload struct {
		Modality       string                             `json:"modality"`
		OrgID          string                             `json:"org_id"`
		TeamID         string                             `json:"team_id,omitempty"`
		EffectiveModel string                             `json:"effective_model,omitempty"`
		Request        *domain.CanonicalCompletionRequest `json:"request"`
	}
	if req == nil {
		return ""
	}
	canonical := *req
	canonical.RequestID = ""
	canonical.Stream = false
	effModel := effectiveModel
	if effModel == "" {
		effModel = req.ResolvedModel
	}
	h := sha256.New()
	if err := json.NewEncoder(h).Encode(completionKeyPayload{
		Modality:       "completion",
		OrgID:          orgID,
		TeamID:         teamID,
		EffectiveModel: effModel,
		Request:        &canonical,
	}); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// GetCompletion retrieves a cached `/v1/completions` response.
func (c *ResponseCache) GetCompletion(ctx context.Context, orgID, key string) (*domain.CanonicalCompletionResponse, bool) {
	if c == nil || !c.enabled || key == "" {
		return nil, false
	}
	raw, hit, err := c.backend.Get(ctx, orgID, "cmpl:"+key)
	if err != nil {
		c.errors.Add(1)
		c.misses.Add(1)
		slog.WarnContext(ctx, "Completion cache lookup failed; failing open",
			slog.String("component", "cache"),
			slog.String("backend", c.Type()),
			slog.String("org_id", orgID),
			slog.String("error", err.Error()),
		)
		return nil, false
	}
	if !hit || len(raw) == 0 {
		c.misses.Add(1)
		return nil, false
	}
	var resp domain.CanonicalCompletionResponse
	if json.Unmarshal(raw, &resp) != nil {
		c.misses.Add(1)
		return nil, false
	}
	c.hits.Add(1)
	return cloneCompletionResponse(&resp), true
}

// SetCompletionWithMeta stores a `/v1/completions` response, optionally recording the caller's
// requested ModelGroup alias so scoped invalidation matches both alias and resolved upstream model.
func (c *ResponseCache) SetCompletionWithMeta(ctx context.Context, key, orgID string, resp *domain.CanonicalCompletionResponse, requestedModel ...string) {
	if c == nil || !c.enabled || key == "" || resp == nil {
		return
	}
	raw, err := json.Marshal(cloneCompletionResponse(resp))
	if err != nil {
		return
	}
	reqModel := ""
	if len(requestedModel) > 0 {
		reqModel = requestedModel[0]
	}
	if err := c.backend.Set(ctx, orgID, "cmpl:"+key, raw, EntryMeta{
		OrgID:          orgID,
		Model:          resp.Model,
		RequestedModel: reqModel,
		Modality:       "completion",
	}, c.ttl); err != nil {
		c.errors.Add(1)
		slog.WarnContext(ctx, "Completion cache store failed",
			slog.String("component", "cache"),
			slog.String("backend", c.Type()),
			slog.String("org_id", orgID),
			slog.String("error", err.Error()),
		)
	}
}

// IsEmbeddingCacheable reports whether a `/v1/embeddings` request is cacheable.
// Embeddings are excluded by default via cache.excluded_call_types=["embedding"] unless opted in.
func (c *ResponseCache) IsEmbeddingCacheable(req *domain.CanonicalEmbeddingRequest, opts RequestCacheOptions) bool {
	if c == nil || !c.enabled || req == nil || len(req.Input) == 0 || c.isCallTypeExcluded("embedding") {
		return false
	}
	if opts.Bypass {
		return false
	}
	return true
}

// ComputeEmbeddingKeyWithScope generates a SHA-256 key for `/v1/embeddings`.
func (c *ResponseCache) ComputeEmbeddingKeyWithScope(orgID, teamID, effectiveModel string, req *domain.CanonicalEmbeddingRequest) string {
	type embeddingKeyPayload struct {
		Modality       string                            `json:"modality"`
		OrgID          string                            `json:"org_id"`
		TeamID         string                            `json:"team_id,omitempty"`
		EffectiveModel string                            `json:"effective_model,omitempty"`
		Request        *domain.CanonicalEmbeddingRequest `json:"request"`
	}
	if req == nil {
		return ""
	}
	canonical := *req
	canonical.RequestID = ""
	effModel := effectiveModel
	if effModel == "" {
		effModel = req.ResolvedModel
	}
	h := sha256.New()
	if err := json.NewEncoder(h).Encode(embeddingKeyPayload{
		Modality:       "embedding",
		OrgID:          orgID,
		TeamID:         teamID,
		EffectiveModel: effModel,
		Request:        &canonical,
	}); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// GetEmbedding retrieves a cached `/v1/embeddings` response.
func (c *ResponseCache) GetEmbedding(ctx context.Context, orgID, key string) (*domain.CanonicalEmbeddingResponse, bool) {
	if c == nil || !c.enabled || key == "" {
		return nil, false
	}
	raw, hit, err := c.backend.Get(ctx, orgID, "emb:"+key)
	if err != nil {
		c.errors.Add(1)
		c.misses.Add(1)
		slog.WarnContext(ctx, "Embedding cache lookup failed; failing open",
			slog.String("component", "cache"),
			slog.String("backend", c.Type()),
			slog.String("org_id", orgID),
			slog.String("error", err.Error()),
		)
		return nil, false
	}
	if !hit || len(raw) == 0 {
		c.misses.Add(1)
		return nil, false
	}
	var resp domain.CanonicalEmbeddingResponse
	if json.Unmarshal(raw, &resp) != nil {
		c.misses.Add(1)
		return nil, false
	}
	c.hits.Add(1)
	return cloneEmbeddingResponse(&resp), true
}

// SetEmbeddingWithMeta stores a `/v1/embeddings` response, optionally recording the caller's
// requested ModelGroup alias so scoped invalidation matches both alias and resolved upstream model.
func (c *ResponseCache) SetEmbeddingWithMeta(ctx context.Context, key, orgID string, resp *domain.CanonicalEmbeddingResponse, requestedModel ...string) {
	if c == nil || !c.enabled || key == "" || resp == nil {
		return
	}
	raw, err := json.Marshal(cloneEmbeddingResponse(resp))
	if err != nil {
		return
	}
	reqModel := ""
	if len(requestedModel) > 0 {
		reqModel = requestedModel[0]
	}
	if err := c.backend.Set(ctx, orgID, "emb:"+key, raw, EntryMeta{
		OrgID:          orgID,
		Model:          resp.Model,
		RequestedModel: reqModel,
		Modality:       "embedding",
	}, c.ttl); err != nil {
		c.errors.Add(1)
		slog.WarnContext(ctx, "Embedding cache store failed",
			slog.String("component", "cache"),
			slog.String("backend", c.Type()),
			slog.String("org_id", orgID),
			slog.String("error", err.Error()),
		)
	}
}

// Invalidate purges cached entries matching orgID and/or model from the active backend.
func (c *ResponseCache) Invalidate(ctx context.Context, orgID, model string) (int, int64, error) {
	if c == nil || c.backend == nil {
		return 0, 0, nil
	}
	purged, err := c.backend.Invalidate(ctx, orgID, model)
	if err != nil {
		c.errors.Add(1)
		return 0, 0, err
	}
	rev := c.revision.Add(1)
	return purged, rev, nil
}

// Metrics returns backend-agnostic hit, miss, semantic hit, error, and local occupancy stats.
func (c *ResponseCache) Metrics() MetricsSnapshot {
	if c == nil {
		return MetricsSnapshot{}
	}
	var stats BackendStats
	backendType := config.CacheTypeLocal
	if c.backend != nil {
		stats = c.backend.Stats()
		backendType = c.backend.Type()
	}
	return MetricsSnapshot{
		BackendType:  backendType,
		Hits:         c.hits.Load(),
		Misses:       c.misses.Load(),
		SemanticHits: c.semanticHits.Load(),
		Errors:       c.errors.Load(),
		Entries:      stats.Entries,
		Capacity:     stats.Capacity,
		Evictions:    stats.Evictions,
	}
}

func cloneResponse(resp *domain.CanonicalChatResponse) *domain.CanonicalChatResponse {
	if resp == nil {
		return nil
	}
	cp := *resp
	if resp.Metadata != nil {
		cp.Metadata = maps.Clone(resp.Metadata)
	}
	if resp.Choices != nil {
		cp.Choices = make([]domain.CanonicalChoice, len(resp.Choices))
		for i, ch := range resp.Choices {
			cp.Choices[i] = ch
			cp.Choices[i].Message = cloneMessage(ch.Message)
		}
	}
	return &cp
}

func cloneCompletionResponse(resp *domain.CanonicalCompletionResponse) *domain.CanonicalCompletionResponse {
	if resp == nil {
		return nil
	}
	cp := *resp
	if resp.Choices != nil {
		cp.Choices = slices.Clone(resp.Choices)
	}
	return &cp
}

func cloneEmbeddingResponse(resp *domain.CanonicalEmbeddingResponse) *domain.CanonicalEmbeddingResponse {
	if resp == nil {
		return nil
	}
	cp := *resp
	if resp.Data != nil {
		cp.Data = make([]domain.EmbeddingData, len(resp.Data))
		for i, d := range resp.Data {
			cp.Data[i] = d
			if d.Embedding != nil {
				cp.Data[i].Embedding = slices.Clone(d.Embedding)
			}
		}
	}
	return &cp
}

func cloneMessage(msg domain.CanonicalMessage) domain.CanonicalMessage {
	if msg.ToolCalls != nil {
		msg.ToolCalls = slices.Clone(msg.ToolCalls)
	}
	if msg.CacheControl != nil {
		cc := *msg.CacheControl
		msg.CacheControl = &cc
	}
	if msg.Parts != nil {
		parts := make([]domain.ContentPart, len(msg.Parts))
		for i, p := range msg.Parts {
			parts[i] = p
			if p.ImageURL != nil {
				img := *p.ImageURL
				parts[i].ImageURL = &img
			}
			if p.Document != nil {
				doc := *p.Document
				parts[i].Document = &doc
			}
			if p.CacheControl != nil {
				cc := *p.CacheControl
				parts[i].CacheControl = &cc
			}
		}
		msg.Parts = parts
	}
	if msg.Annotations != nil {
		anns := make([]domain.Annotation, len(msg.Annotations))
		for i, a := range msg.Annotations {
			anns[i] = a
			if a.URLCitation != nil {
				cit := *a.URLCitation
				anns[i].URLCitation = &cit
			}
		}
		msg.Annotations = anns
	}
	return msg
}
