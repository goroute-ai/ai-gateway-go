package router

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/redaction"
)

const (
	defaultHedgeConcurrency = 2
	maxHedgeConcurrency     = 3
)

var (
	errHedgedNoCandidates    = errors.New("hedged race: no candidate deployments")
	errHedgedNilInvoke       = errors.New("hedged race: invoke callback is nil")
	errHedgedNilResponse     = errors.New("hedged race: empty response")
	errHedgedNoStreamChunks  = errors.New("hedged stream race: no valid stream chunks emitted")
	errHedgedAllFailed       = errors.New("hedged race: all candidates failed")
	errHedgedAttemptPanicked = errors.New("hedged race: routing attempt panicked")
)

type hedgedPanicError struct {
	gw *domain.GatewayError
}

func (e hedgedPanicError) Error() string {
	return e.gw.Error()
}

func (e hedgedPanicError) Unwrap() []error {
	return []error{e.gw, errHedgedAttemptPanicked}
}

func newHedgedPanicError() error {
	return hedgedPanicError{
		gw: &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "internal_error",
			Message:    "internal routing attempt error",
		},
	}
}

func recordHedgePanic(onPanic func(), phase string, dep *domain.Deployment, rec any) {
	if onPanic != nil {
		onPanic()
	}
	depID := ""
	if dep != nil {
		depID = dep.ID
	}
	logger.Error("Recovered panic in hedged routing worker",
		slog.String("component", "router"),
		slog.String("phase", phase),
		slog.String("deployment_id", depID),
		slog.String("panic", redaction.ScrubString(fmt.Sprint(rec))),
	)
}

// invokeLateLoserSafely isolates panics per drained loser item so one failing
// callback is scrubbed and counted without aborting the remaining drain loop.
func invokeLateLoserSafely[T any](phase string, dep *domain.Deployment, fn func(T), attempt T, onPanic func()) {
	defer func() {
		if rec := recover(); rec != nil {
			recordHedgePanic(onPanic, phase, dep, rec)
		}
	}()
	fn(attempt)
}

// hedgeDrainGroup serializes WaitGroup Add calls against shutdown Wait so an
// in-flight hedged request can never panic with "WaitGroup is reused before
// previous Wait has returned".
type hedgeDrainGroup struct {
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

func (g *hedgeDrainGroup) tryAdd() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.wg.Add(1)
	return true
}

func (g *hedgeDrainGroup) done() {
	if g != nil {
		g.wg.Done()
	}
}

func (g *hedgeDrainGroup) closeAndWait(ctx context.Context) error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()

	done := make(chan struct{})
	go func() {
		g.wg.Wait()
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

// HedgeConfig configures hedged fastest-response racing across candidate deployments.
type HedgeConfig struct {
	// MaxConcurrency caps the number of concurrent racers (default 2, clamped to [2, 3]).
	MaxConcurrency int
	// StaggerDelay, when > 0, launches candidate 0 first and only fires candidates 1..K-1
	// if no valid response arrives within StaggerDelay (or if candidate 0 fails sooner).
	StaggerDelay time.Duration
}

// ChatAttemptResult is the immutable outcome of a single hedged non-streaming chat attempt.
type ChatAttemptResult struct {
	Deployment    *domain.Deployment
	Response      *domain.CanonicalChatResponse
	DroppedParams []string
	Usage         domain.TokenUsage
	LatencyMs     int64
	FallbackErr   string
	Err           error
	Canceled      bool
}

// StreamAttemptResult is the immutable outcome of a single hedged streaming chat attempt.
type StreamAttemptResult struct {
	Deployment    *domain.Deployment
	Usage         *domain.TokenUsage
	DroppedParams []string
	LatencyMs     int64
	TTFTMs        int64
	FallbackErr   string
	Err           error
	Canceled      bool
}

type chatRaceSummary struct {
	winner         *domain.Deployment
	resp           *domain.CanonicalChatResponse
	dropped        []string
	fallbackErrors []string
	losers         []ChatAttemptResult
	err            error
}

type streamRaceSummary struct {
	winner         *domain.Deployment
	usage          *domain.TokenUsage
	dropped        []string
	ttftMs         int64
	fallbackErrors []string
	losers         []StreamAttemptResult
	err            error
}

// ParseCommaSeparatedModels detects a comma-separated model list such as
// "fast,backup-claude" and returns trimmed non-empty aliases when at least two
// aliases are present; otherwise it returns nil.
func ParseCommaSeparatedModels(model string) []string {
	if !strings.Contains(model, ",") {
		return nil
	}
	parts := strings.Split(model, ",")
	aliases := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		aliases = append(aliases, trimmed)
	}
	if len(aliases) < 2 {
		return nil
	}
	return aliases
}

// maxCommaSeparatedModelBytes bounds the raw model string before splitting so a
// caller cannot force unbounded request parsing/allocation.
const maxCommaSeparatedModelBytes = 512

// ValidateCommaSeparatedModels bounds and deduplicates a comma-separated model
// alias list before any database resolution or credential decryption occurs.
func ValidateCommaSeparatedModels(model string, maxAliases int) ([]string, error) {
	if len(model) > maxCommaSeparatedModelBytes {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "model_too_long",
			Message:    "model name exceeds maximum length",
		}
	}
	aliases := ParseCommaSeparatedModels(model)
	if len(aliases) == 0 {
		return aliases, nil
	}
	if maxAliases <= 0 {
		maxAliases = 8
	}
	if len(aliases) > maxAliases {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "too_many_model_aliases",
			Message:    "comma-separated model list exceeds the configured alias limit",
		}
	}
	return aliases, nil
}

type chatRaceResult struct {
	idx     int
	attempt ChatAttemptResult
}

// RaceChatAttempts races up to K = min(len(candidates), clamp(cfg.MaxConcurrency, 2, 3))
// non-streaming chat completion attempts concurrently (or staggered when cfg.StaggerDelay > 0).
// The first valid response wins and immediately cancels all slower attempts.
func RaceChatAttempts(
	ctx context.Context,
	candidates []*domain.Deployment,
	cfg HedgeConfig,
	invoke func(ctx context.Context, dep *domain.Deployment) (*domain.CanonicalChatResponse, error),
) (winner *domain.Deployment, resp *domain.CanonicalChatResponse, err error) {
	if invoke == nil {
		return nil, nil, errHedgedNilInvoke
	}
	summary := raceChatAttemptsDetailed(ctx, candidates, cfg, func(raceCtx context.Context, dep *domain.Deployment) ChatAttemptResult {
		r, callErr := invoke(raceCtx, dep)
		var u domain.TokenUsage
		if r != nil {
			u = r.Usage
		}
		return ChatAttemptResult{
			Deployment: dep,
			Response:   r,
			Usage:      u,
			Err:        callErr,
			Canceled:   errors.Is(callErr, context.Canceled) || raceCtx.Err() != nil,
		}
	}, nil, nil, nil)
	return summary.winner, summary.resp, summary.err
}

type chatRaceState struct {
	ctx            context.Context
	raceCtx        context.Context
	cancel         context.CancelFunc
	racers         []*domain.Deployment
	invoke         func(ctx context.Context, dep *domain.Deployment) ChatAttemptResult
	onLateLoser    func(ChatAttemptResult)
	drainWG        *hedgeDrainGroup
	onPanic        func()
	results        chan chatRaceResult
	errs           []error
	fallbackErrors []string
	losers         []ChatAttemptResult
	launched       int
	completed      int
}

// launch starts a single hedged chat racer. The deferred send guarantees every
// launched worker delivers exactly one result to s.results even when invoke
// panics, preventing stepRace and background late-drain goroutines from deadlocking.
func (s *chatRaceState) launch(idx int) {
	dep := s.racers[idx]
	s.launched++
	go func() {
		var res chatRaceResult
		defer func() {
			if rec := recover(); rec != nil {
				recordHedgePanic(s.onPanic, "chat", dep, rec)
				res = chatRaceResult{
					idx: idx,
					attempt: ChatAttemptResult{
						Deployment: dep,
						Err:        newHedgedPanicError(),
					},
				}
			}
			s.results <- res
		}()
		att := normalizeChatAttempt(dep, s.invoke(s.raceCtx, dep))
		res = chatRaceResult{idx: idx, attempt: att}
	}()
}

func (s *chatRaceState) recordLoss(res chatRaceResult) {
	s.errs[res.idx] = res.attempt.Err
	if res.attempt.FallbackErr != "" {
		s.fallbackErrors = append(s.fallbackErrors, res.attempt.FallbackErr)
	}
	s.losers = append(s.losers, res.attempt)
}

func (s *chatRaceState) finishWithWinner(win chatRaceResult) chatRaceSummary {
	s.cancel()
	for {
		select {
		case extra := <-s.results:
			s.completed++
			s.recordLoss(extra)
		default:
			spawnLateChatDrain(s.results, s.launched-s.completed, s.onLateLoser, s.drainWG, s.onPanic)
			return chatRaceSummary{
				winner:         win.attempt.Deployment,
				resp:           win.attempt.Response,
				dropped:        slices.Clone(win.attempt.DroppedParams),
				fallbackErrors: s.fallbackErrors,
				losers:         s.losers,
			}
		}
	}
}

func (s *chatRaceState) finishCanceled() chatRaceSummary {
	s.cancel()
	if win, ok := drainWinningChatResult(s.results, &s.completed, s.recordLoss); ok {
		return s.finishWithWinner(win)
	}
	spawnLateChatDrain(s.results, s.launched-s.completed, s.onLateLoser, s.drainWG, s.onPanic)
	err := selectMostInformativeError(s.errs)
	if err == nil {
		err = s.ctx.Err()
	}
	return chatRaceSummary{fallbackErrors: s.fallbackErrors, losers: s.losers, err: err}
}

func (s *chatRaceState) run(staggerDelay time.Duration) chatRaceSummary {
	s.launch(0)
	if staggerDelay > 0 {
		win, won, canceled := waitChatStagger(s.ctx, staggerDelay, s.results, &s.completed, s.recordLoss)
		if won {
			return s.finishWithWinner(win)
		}
		if canceled {
			return s.finishCanceled()
		}
		if win, ok := drainWinningChatResult(s.results, &s.completed, s.recordLoss); ok {
			return s.finishWithWinner(win)
		}
		if s.ctx.Err() != nil {
			return s.finishCanceled()
		}
	}

	for i := 1; i < len(s.racers); i++ {
		s.launch(i)
	}

	for s.completed < s.launched {
		if summary, done := s.stepRace(); done {
			return summary
		}
	}

	s.cancel()
	err := selectMostInformativeError(s.errs)
	if err == nil {
		err = errHedgedAllFailed
	}
	return chatRaceSummary{fallbackErrors: s.fallbackErrors, losers: s.losers, err: err}
}

func (s *chatRaceState) stepRace() (chatRaceSummary, bool) {
	select {
	case res := <-s.results:
		return s.handleResult(res)
	default:
		select {
		case res := <-s.results:
			return s.handleResult(res)
		case <-s.ctx.Done():
			return s.finishCanceled(), true
		}
	}
}

func (s *chatRaceState) handleResult(res chatRaceResult) (chatRaceSummary, bool) {
	s.completed++
	if res.attempt.Err == nil && res.attempt.Response != nil {
		return s.finishWithWinner(res), true
	}
	s.recordLoss(res)
	return chatRaceSummary{}, false
}

func runSingleChatAttempt(ctx context.Context, dep *domain.Deployment, invoke func(ctx context.Context, dep *domain.Deployment) ChatAttemptResult) chatRaceSummary {
	att := normalizeChatAttempt(dep, invoke(ctx, dep))
	if att.Err != nil {
		var fb []string
		if att.FallbackErr != "" {
			fb = append(fb, att.FallbackErr)
		}
		var losers []ChatAttemptResult
		if att.Usage.PromptTokens > 0 || att.Usage.CompletionTokens > 0 || att.Usage.TotalTokens > 0 {
			losers = append(losers, att)
		}
		return chatRaceSummary{fallbackErrors: fb, losers: losers, err: att.Err}
	}
	return chatRaceSummary{
		winner:  att.Deployment,
		resp:    att.Response,
		dropped: slices.Clone(att.DroppedParams),
	}
}

func raceChatAttemptsDetailed(
	ctx context.Context,
	candidates []*domain.Deployment,
	cfg HedgeConfig,
	invoke func(ctx context.Context, dep *domain.Deployment) ChatAttemptResult,
	onLateLoser func(ChatAttemptResult),
	drainWG *hedgeDrainGroup,
	onPanic func(),
) chatRaceSummary {
	if ctx == nil {
		ctx = context.Background()
	}
	if invoke == nil {
		return chatRaceSummary{err: errHedgedNilInvoke}
	}
	racers := filterNonNilDeployments(candidates)
	if len(racers) == 0 {
		return chatRaceSummary{err: errHedgedNoCandidates}
	}
	if len(racers) == 1 {
		return runSingleChatAttempt(ctx, racers[0], invoke)
	}

	k := minInt(len(racers), clampHedgeConcurrency(cfg.MaxConcurrency))
	racers = racers[:k]
	raceCtx, cancel := context.WithCancel(ctx)
	state := &chatRaceState{
		ctx:         ctx,
		raceCtx:     raceCtx,
		cancel:      cancel,
		racers:      racers,
		invoke:      invoke,
		onLateLoser: onLateLoser,
		drainWG:     drainWG,
		onPanic:     onPanic,
		results:     make(chan chatRaceResult, k),
		errs:        make([]error, k),
	}
	return state.run(cfg.StaggerDelay)
}

func waitChatStagger(
	ctx context.Context,
	delay time.Duration,
	results <-chan chatRaceResult,
	completed *int,
	recordLoss func(chatRaceResult),
) (chatRaceResult, bool, bool) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case res := <-results:
		*completed++
		if res.attempt.Err == nil && res.attempt.Response != nil {
			return res, true, false
		}
		recordLoss(res)
		return chatRaceResult{}, false, false
	case <-timer.C:
		return chatRaceResult{}, false, false
	case <-ctx.Done():
		return chatRaceResult{}, false, true
	}
}

func normalizeChatAttempt(dep *domain.Deployment, att ChatAttemptResult) ChatAttemptResult {
	if att.Deployment == nil {
		att.Deployment = dep
	}
	if att.Err == nil && att.Response == nil {
		att.Err = errHedgedNilResponse
	}
	if att.Response != nil && att.Usage.PromptTokens == 0 && att.Usage.CompletionTokens == 0 && att.Usage.TotalTokens == 0 {
		att.Usage = att.Response.Usage
	}
	return att
}

func spawnLateChatDrain(
	results <-chan chatRaceResult,
	remaining int,
	onLateLoser func(ChatAttemptResult),
	drainWG *hedgeDrainGroup,
	onPanic func(),
) {
	if remaining <= 0 || onLateLoser == nil {
		return
	}
	tracked := drainWG != nil
	if tracked && !drainWG.tryAdd() {
		return
	}
	go func() {
		if tracked {
			defer drainWG.done()
		}
		for range remaining {
			res := <-results
			invokeLateLoserSafely("chat_late_drain", res.attempt.Deployment, onLateLoser, res.attempt, onPanic)
		}
	}()
}

type streamRaceResult struct {
	idx     int
	attempt StreamAttemptResult
}

// RaceStreamAttempts races up to K = min(len(candidates), clamp(cfg.MaxConcurrency, 2, 3))
// streaming completion attempts concurrently (or staggered when cfg.StaggerDelay > 0).
// Each racer buffers until it emits a valid non-empty chunk; the first racer to do so
// acquires the stream lock, invokes onSelected, cancels all other racers, drains its
// buffered first chunk and all subsequent chunks to onChunk, and returns its TokenUsage.
func RaceStreamAttempts(
	ctx context.Context,
	candidates []*domain.Deployment,
	cfg HedgeConfig,
	invoke func(ctx context.Context, dep *domain.Deployment, emit adapter.StreamChunkHandler) (*domain.TokenUsage, error),
	onChunk adapter.StreamChunkHandler,
	onSelected func(*domain.Deployment),
) (winner *domain.Deployment, usage *domain.TokenUsage, err error) {
	if invoke == nil {
		return nil, nil, errHedgedNilInvoke
	}
	var wrappedOnSelected func(*domain.Deployment, []string)
	if onSelected != nil {
		wrappedOnSelected = func(dep *domain.Deployment, _ []string) {
			onSelected(dep)
		}
	}
	summary := raceStreamAttemptsDetailed(
		ctx,
		candidates,
		cfg,
		func(racerCtx context.Context, dep *domain.Deployment, emit adapter.StreamChunkHandler, _ func([]string)) StreamAttemptResult {
			u, callErr := invoke(racerCtx, dep, emit)
			return StreamAttemptResult{
				Deployment: dep,
				Usage:      u,
				Err:        callErr,
				Canceled:   errors.Is(callErr, context.Canceled) || racerCtx.Err() != nil,
			}
		},
		onChunk,
		wrappedOnSelected,
		nil,
		nil,
		nil,
	)
	return summary.winner, summary.usage, summary.err
}

type streamRaceCoordinator struct {
	ctx             context.Context
	racers          []*domain.Deployment
	racerCtxs       []context.Context
	racerCancels    []context.CancelFunc
	onChunk         adapter.StreamChunkHandler
	onSelected      func(*domain.Deployment, []string)
	winnerOnce      sync.Once
	winnerIdx       atomic.Int64
	winnerClaimedCh chan struct{}
	emitMu          sync.Mutex
	raceEnded       bool
	winnerDropped   []string
	winnerTTFTMs    int64
	raceStart       time.Time
}

func newStreamRaceCoordinator(
	ctx context.Context,
	racers []*domain.Deployment,
	onChunk adapter.StreamChunkHandler,
	onSelected func(*domain.Deployment, []string),
) *streamRaceCoordinator {
	k := len(racers)
	c := &streamRaceCoordinator{
		ctx:             ctx,
		racers:          racers,
		racerCtxs:       make([]context.Context, k),
		racerCancels:    make([]context.CancelFunc, k),
		onChunk:         onChunk,
		onSelected:      onSelected,
		winnerClaimedCh: make(chan struct{}),
		raceStart:       time.Now(),
	}
	c.winnerIdx.Store(-1)
	for i := range k {
		c.racerCtxs[i], c.racerCancels[i] = context.WithCancel(ctx)
	}
	return c
}

func (c *streamRaceCoordinator) cancelAll() {
	for _, fn := range c.racerCancels {
		fn()
	}
}

func (c *streamRaceCoordinator) closeEmissions() ([]string, int64) {
	c.emitMu.Lock()
	c.raceEnded = true
	dropped := slices.Clone(c.winnerDropped)
	ttft := c.winnerTTFTMs
	c.emitMu.Unlock()
	return dropped, ttft
}

func (c *streamRaceCoordinator) makeRacerHooks(idx int, dep *domain.Deployment) (adapter.StreamChunkHandler, func([]string)) {
	var (
		mu       sync.Mutex
		isWinner bool
		preBuf   []*domain.CanonicalStreamChunk
		dropped  []string
	)
	setDropped := func(d []string) {
		mu.Lock()
		dropped = slices.Clone(d)
		mu.Unlock()
	}
	emit := func(chunk *domain.CanonicalStreamChunk) error {
		mu.Lock()
		defer mu.Unlock()

		if isWinner {
			if chunk == nil {
				return nil
			}
			return c.emitChunkLockedSafe(chunk)
		}
		if w := c.winnerIdx.Load(); w >= 0 && int(w) != idx {
			return contextOrCanceledErr(c.racerCtxs[idx])
		}
		if !isNonEmptyStreamChunk(chunk) {
			return nil
		}

		preBuf = append(preBuf, chunk)
		won := false
		c.winnerOnce.Do(func() {
			won = true
			c.winnerIdx.Store(int64(idx))
			for j, cancelFn := range c.racerCancels {
				if j != idx {
					cancelFn()
				}
			}
			close(c.winnerClaimedCh)
		})
		if !won {
			preBuf = nil
			return contextOrCanceledErr(c.racerCtxs[idx])
		}

		isWinner = true
		localDropped := slices.Clone(dropped)
		buffered := preBuf
		preBuf = nil
		return c.emitWinnerBootstrap(dep, localDropped, buffered)
	}
	return emit, setDropped
}

func (c *streamRaceCoordinator) emitWinnerBootstrap(dep *domain.Deployment, dropped []string, buffered []*domain.CanonicalStreamChunk) error {
	c.emitMu.Lock()
	defer c.emitMu.Unlock()
	if c.raceEnded {
		return contextOrCanceledErr(c.ctx)
	}
	c.winnerDropped = slices.Clone(dropped)
	c.winnerTTFTMs = time.Since(c.raceStart).Milliseconds()
	if c.onSelected != nil {
		c.onSelected(dep, dropped)
	}
	for _, ch := range buffered {
		if c.onChunk != nil {
			if err := c.onChunk(ch); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *streamRaceCoordinator) emitChunkLockedSafe(chunk *domain.CanonicalStreamChunk) error {
	c.emitMu.Lock()
	defer c.emitMu.Unlock()
	if c.raceEnded {
		return contextOrCanceledErr(c.ctx)
	}
	if c.onChunk != nil {
		return c.onChunk(chunk)
	}
	return nil
}

type streamRaceState struct {
	ctx            context.Context
	racers         []*domain.Deployment
	coord          *streamRaceCoordinator
	invoke         func(ctx context.Context, dep *domain.Deployment, emit adapter.StreamChunkHandler, setDropped func([]string)) StreamAttemptResult
	onLateLoser    func(StreamAttemptResult)
	drainWG        *hedgeDrainGroup
	onPanic        func()
	results        chan streamRaceResult
	errs           []error
	fallbackErrors []string
	losers         []StreamAttemptResult
	launched       int
	completed      int
}

// launch starts a single hedged stream racer. The deferred send guarantees every
// launched worker delivers exactly one result to s.results even when invoke
// panics, preventing stepRace and background late-drain goroutines from deadlocking.
func (s *streamRaceState) launch(idx int) {
	dep := s.racers[idx]
	emit, setDropped := s.coord.makeRacerHooks(idx, dep)
	s.launched++
	go func() {
		var res streamRaceResult
		defer func() {
			if rec := recover(); rec != nil {
				recordHedgePanic(s.onPanic, "stream", dep, rec)
				res = streamRaceResult{
					idx: idx,
					attempt: StreamAttemptResult{
						Deployment: dep,
						Err:        newHedgedPanicError(),
					},
				}
			}
			s.results <- res
		}()
		att := s.invoke(s.coord.racerCtxs[idx], dep, emit, setDropped)
		if att.Deployment == nil {
			att.Deployment = dep
		}
		res = streamRaceResult{idx: idx, attempt: att}
	}()
}

func (s *streamRaceState) recordLoss(res streamRaceResult) {
	if s.coord.winnerIdx.Load() < 0 {
		s.errs[res.idx] = normalizeStreamNoWinnerErr(res.attempt.Err)
		if res.attempt.FallbackErr != "" {
			s.fallbackErrors = append(s.fallbackErrors, res.attempt.FallbackErr)
		}
	}
	s.losers = append(s.losers, res.attempt)
}

func (s *streamRaceState) finishWithWinner(win streamRaceResult) streamRaceSummary {
	s.coord.cancelAll()
	dropped, ttft := s.coord.closeEmissions()
	if len(dropped) == 0 && len(win.attempt.DroppedParams) > 0 {
		dropped = slices.Clone(win.attempt.DroppedParams)
	}
	for {
		select {
		case extra := <-s.results:
			s.completed++
			s.recordLoss(extra)
		default:
			spawnLateStreamDrain(s.results, s.launched-s.completed, s.onLateLoser, s.drainWG, s.onPanic)
			return streamRaceSummary{
				winner:         s.racers[win.idx],
				usage:          win.attempt.Usage,
				dropped:        dropped,
				ttftMs:         ttft,
				fallbackErrors: s.fallbackErrors,
				losers:         s.losers,
				err:            win.attempt.Err,
			}
		}
	}
}

func (s *streamRaceState) finishOnCtxDone() streamRaceSummary {
	s.coord.cancelAll()
	dropped, ttft := s.coord.closeEmissions()
	for {
		select {
		case res := <-s.results:
			s.completed++
			if w := int(s.coord.winnerIdx.Load()); w >= 0 && res.idx == w {
				return s.finishWithWinner(res)
			}
			s.recordLoss(res)
		default:
			spawnLateStreamDrain(s.results, s.launched-s.completed, s.onLateLoser, s.drainWG, s.onPanic)
			if w := int(s.coord.winnerIdx.Load()); w >= 0 {
				return streamRaceSummary{
					winner:         s.racers[w],
					dropped:        dropped,
					ttftMs:         ttft,
					fallbackErrors: s.fallbackErrors,
					losers:         s.losers,
					err:            s.ctx.Err(),
				}
			}
			err := selectMostInformativeError(s.errs)
			if err == nil {
				err = s.ctx.Err()
			}
			return streamRaceSummary{fallbackErrors: s.fallbackErrors, losers: s.losers, err: err}
		}
	}
}

func (s *streamRaceState) handleResult(res streamRaceResult) (streamRaceSummary, bool) {
	s.completed++
	if w := int(s.coord.winnerIdx.Load()); w >= 0 && res.idx == w {
		return s.finishWithWinner(res), true
	}
	s.recordLoss(res)
	return streamRaceSummary{}, false
}

func (s *streamRaceState) stepRace() (streamRaceSummary, bool) {
	select {
	case res := <-s.results:
		return s.handleResult(res)
	default:
		select {
		case res := <-s.results:
			return s.handleResult(res)
		case <-s.ctx.Done():
			return s.finishOnCtxDone(), true
		}
	}
}

func (s *streamRaceState) run(staggerDelay time.Duration) streamRaceSummary {
	s.launch(0)
	if staggerDelay > 0 {
		win, won, canceled, winnerActive := waitStreamStagger(s.ctx, staggerDelay, s.coord, s.results, &s.completed, s.recordLoss)
		if won {
			return s.finishWithWinner(win)
		}
		if canceled {
			return s.finishOnCtxDone()
		}
		if !winnerActive && s.coord.winnerIdx.Load() < 0 && s.ctx.Err() == nil {
			s.launchRemaining()
		}
	} else {
		s.launchRemaining()
	}

	for s.completed < s.launched {
		if summary, done := s.stepRace(); done {
			return summary
		}
	}

	s.coord.cancelAll()
	_, _ = s.coord.closeEmissions()
	err := selectMostInformativeError(s.errs)
	if err == nil {
		err = errHedgedAllFailed
	}
	return streamRaceSummary{fallbackErrors: s.fallbackErrors, losers: s.losers, err: err}
}

func (s *streamRaceState) launchRemaining() {
	for i := 1; i < len(s.racers); i++ {
		s.launch(i)
	}
}

func raceStreamAttemptsDetailed(
	ctx context.Context,
	candidates []*domain.Deployment,
	cfg HedgeConfig,
	invoke func(ctx context.Context, dep *domain.Deployment, emit adapter.StreamChunkHandler, setDropped func([]string)) StreamAttemptResult,
	onChunk adapter.StreamChunkHandler,
	onSelected func(*domain.Deployment, []string),
	onLateLoser func(StreamAttemptResult),
	drainWG *hedgeDrainGroup,
	onPanic func(),
) streamRaceSummary {
	if ctx == nil {
		ctx = context.Background()
	}
	if invoke == nil {
		return streamRaceSummary{err: errHedgedNilInvoke}
	}
	racers := filterNonNilDeployments(candidates)
	if len(racers) == 0 {
		return streamRaceSummary{err: errHedgedNoCandidates}
	}
	if len(racers) == 1 {
		return runSingleStreamAttempt(ctx, racers[0], invoke, onChunk, onSelected)
	}

	k := minInt(len(racers), clampHedgeConcurrency(cfg.MaxConcurrency))
	racers = racers[:k]
	state := &streamRaceState{
		ctx:         ctx,
		racers:      racers,
		coord:       newStreamRaceCoordinator(ctx, racers, onChunk, onSelected),
		invoke:      invoke,
		onLateLoser: onLateLoser,
		drainWG:     drainWG,
		onPanic:     onPanic,
		results:     make(chan streamRaceResult, k),
		errs:        make([]error, k),
	}
	return state.run(cfg.StaggerDelay)
}

func runSingleStreamAttempt(
	ctx context.Context,
	dep *domain.Deployment,
	invoke func(ctx context.Context, dep *domain.Deployment, emit adapter.StreamChunkHandler, setDropped func([]string)) StreamAttemptResult,
	onChunk adapter.StreamChunkHandler,
	onSelected func(*domain.Deployment, []string),
) streamRaceSummary {
	selected := false
	var dropped []string
	var ttftMs int64
	start := time.Now()
	emit := func(chunk *domain.CanonicalStreamChunk) error {
		if !isNonEmptyStreamChunk(chunk) {
			return nil
		}
		if !selected {
			selected = true
			ttftMs = time.Since(start).Milliseconds()
			if onSelected != nil {
				onSelected(dep, slices.Clone(dropped))
			}
		}
		if onChunk != nil {
			return onChunk(chunk)
		}
		return nil
	}
	setDropped := func(d []string) {
		dropped = slices.Clone(d)
	}
	att := invoke(ctx, dep, emit, setDropped)
	if len(dropped) == 0 && len(att.DroppedParams) > 0 {
		dropped = slices.Clone(att.DroppedParams)
	}
	var fb []string
	if att.FallbackErr != "" {
		fb = append(fb, att.FallbackErr)
	}
	if att.Err != nil {
		if selected {
			return streamRaceSummary{
				winner:         dep,
				usage:          att.Usage,
				dropped:        dropped,
				ttftMs:         ttftMs,
				fallbackErrors: fb,
				err:            att.Err,
			}
		}
		var losers []StreamAttemptResult
		if att.Usage != nil && (att.Usage.PromptTokens > 0 || att.Usage.CompletionTokens > 0 || att.Usage.TotalTokens > 0) {
			losers = append(losers, att)
		}
		return streamRaceSummary{fallbackErrors: fb, losers: losers, err: att.Err}
	}
	return streamRaceSummary{
		winner:  dep,
		usage:   att.Usage,
		dropped: dropped,
		ttftMs:  ttftMs,
	}
}

func waitStreamStagger(
	ctx context.Context,
	delay time.Duration,
	coord *streamRaceCoordinator,
	results <-chan streamRaceResult,
	completed *int,
	recordLoss func(streamRaceResult),
) (streamRaceResult, bool, bool, bool) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-coord.winnerClaimedCh:
		return streamRaceResult{}, false, false, true
	case res := <-results:
		*completed++
		if w := int(coord.winnerIdx.Load()); w >= 0 && res.idx == w {
			return res, true, false, true
		}
		recordLoss(res)
		return streamRaceResult{}, false, false, false
	case <-timer.C:
		return streamRaceResult{}, false, false, false
	case <-ctx.Done():
		return streamRaceResult{}, false, true, false
	}
}

func spawnLateStreamDrain(
	results <-chan streamRaceResult,
	remaining int,
	onLateLoser func(StreamAttemptResult),
	drainWG *hedgeDrainGroup,
	onPanic func(),
) {
	if remaining <= 0 || onLateLoser == nil {
		return
	}
	tracked := drainWG != nil
	if tracked && !drainWG.tryAdd() {
		return
	}
	go func() {
		if tracked {
			defer drainWG.done()
		}
		for range remaining {
			res := <-results
			invokeLateLoserSafely("stream_late_drain", res.attempt.Deployment, onLateLoser, res.attempt, onPanic)
		}
	}()
}

func drainWinningChatResult(results <-chan chatRaceResult, completed *int, recordLoss func(chatRaceResult)) (chatRaceResult, bool) {
	for {
		select {
		case res := <-results:
			*completed++
			if res.attempt.Err == nil && res.attempt.Response != nil {
				return res, true
			}
			recordLoss(res)
		default:
			return chatRaceResult{}, false
		}
	}
}

func clampHedgeConcurrency(n int) int {
	if n < defaultHedgeConcurrency {
		return defaultHedgeConcurrency
	}
	if n > maxHedgeConcurrency {
		return maxHedgeConcurrency
	}
	return n
}

func filterNonNilDeployments(candidates []*domain.Deployment) []*domain.Deployment {
	if len(candidates) == 0 {
		return nil
	}
	out := make([]*domain.Deployment, 0, len(candidates))
	for _, dep := range candidates {
		if dep != nil {
			out = append(out, dep)
		}
	}
	return out
}

func isNonEmptyStreamChunk(chunk *domain.CanonicalStreamChunk) bool {
	if chunk == nil {
		return false
	}
	if chunk.Usage != nil {
		return true
	}
	for i := range chunk.Choices {
		c := &chunk.Choices[i]
		if c.Delta.Content != "" ||
			c.Delta.ReasoningContent != "" ||
			c.Delta.Role != "" ||
			len(c.Delta.ToolCalls) > 0 ||
			c.FinishReason != nil {
			return true
		}
	}
	return false
}

func selectMostInformativeError(errs []error) error {
	var (
		internalFallbackErr error
		deadlineErr         error
		canceledErr         error
	)
	for _, err := range errs {
		if err == nil {
			continue
		}
		if errors.Is(err, context.Canceled) {
			if canceledErr == nil {
				canceledErr = err
			}
			continue
		}
		if errors.Is(err, context.DeadlineExceeded) {
			if deadlineErr == nil {
				deadlineErr = err
			}
			continue
		}
		if errors.Is(err, errHedgedNilResponse) || errors.Is(err, errHedgedNoStreamChunks) {
			if internalFallbackErr == nil {
				internalFallbackErr = err
			}
			continue
		}
		return err
	}
	if internalFallbackErr != nil {
		return internalFallbackErr
	}
	if deadlineErr != nil {
		return deadlineErr
	}
	return canceledErr
}

func normalizeStreamNoWinnerErr(err error) error {
	if err != nil {
		return err
	}
	return errHedgedNoStreamChunks
}

func contextOrCanceledErr(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return context.Canceled
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
