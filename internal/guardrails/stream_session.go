package guardrails

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

const (
	streamPipelineEvalWindowBytes = 256
	streamPipelineOverlapBytes    = 128
	streamPipelineMaxBufBytes     = 4096
)

// StreamFieldKind identifies which logical field lane within a streamed choice is being guarded.
type StreamFieldKind string

// Supported streamed choice field kinds.
const (
	StreamFieldContent   StreamFieldKind = "content"
	StreamFieldReasoning StreamFieldKind = "reasoning_content"
	StreamFieldToolArgs  StreamFieldKind = "tool_arguments"
)

type streamFieldKey struct {
	choiceIdx   int
	field       StreamFieldKind
	toolCallIdx int
}

// StreamFlushDelta represents buffered guardrail output emitted when a lane flushes.
type StreamFlushDelta struct {
	ChoiceIdx   int
	Field       StreamFieldKind
	ToolCallIdx int
	Text        string
}

// StreamAuditHook records post-call streaming guardrail trigger audit events.
type StreamAuditHook func(ctx context.Context, prc PipelineRequestContext, action domain.GuardrailAction, redacted bool, violations []string)

type streamGuardrailLane struct {
	redactor          *StreamRedactor
	pending           string
	evaluatedAny      bool
	redacted          bool
	blocked           bool
	seenLogViolations map[string]struct{}
}

// StreamSession coordinates per-lane Layer-0 StreamRedactor and post-call Driver evaluation
// across streamed completion chunks.
type StreamSession struct {
	engine           *Engine
	policy           *domain.GuardrailPolicy
	pipeline         *Pipeline
	prc              PipelineRequestContext
	postDrivers      []ResolvedGuardrail
	enforcingDrivers bool
	auditHook        StreamAuditHook
	lanes            map[streamFieldKey]*streamGuardrailLane
	sseStarted       bool
	redacted         bool
	blocked          bool
	legacyBlocked    bool
}

// StreamBlockedError returns the canonical 502 error when streaming output is blocked by guardrails.
func StreamBlockedError() *domain.GatewayError {
	return &domain.GatewayError{
		StatusCode: http.StatusBadGateway,
		Type:       domain.ErrorTypeServer,
		Code:       "guardrail_blocked",
		Message:    "Stream output blocked by security guardrail policy",
	}
}

// NewStreamSession resolves organization policy and post-call drivers for a streaming response.
func NewStreamSession(
	ctx context.Context,
	engine *Engine,
	pipeline *Pipeline,
	prc PipelineRequestContext,
	auditHook StreamAuditHook,
) (*StreamSession, error) {
	var policy *domain.GuardrailPolicy
	if engine != nil && prc.OrgID != "" {
		var err error
		policy, err = engine.Policy(ctx, prc.OrgID)
		if err != nil {
			return nil, err
		}
	}
	var postDrivers []ResolvedGuardrail
	if pipeline != nil {
		var err error
		postDrivers, err = pipeline.ResolveForHook(ctx, prc, domain.GuardrailHookPostCall)
		if err != nil {
			return nil, err
		}
	}
	return &StreamSession{
		engine:           engine,
		policy:           policy,
		pipeline:         pipeline,
		prc:              prc,
		postDrivers:      postDrivers,
		enforcingDrivers: HasEnforcingDriver(postDrivers, domain.GuardrailHookPostCall),
		auditHook:        auditHook,
		lanes:            make(map[streamFieldKey]*streamGuardrailLane),
	}, nil
}

func (ss *StreamSession) getOrCreateLane(key streamFieldKey) *streamGuardrailLane {
	if lane, ok := ss.lanes[key]; ok {
		return lane
	}
	var redactor *StreamRedactor
	if ss.engine != nil && ss.policy != nil {
		redactor = ss.engine.NewStreamRedactor(ss.policy)
	}
	lane := &streamGuardrailLane{redactor: redactor}
	ss.lanes[key] = lane
	return lane
}

// MarkSSEStarted records that at least one SSE frame has been flushed to the client.
func (ss *StreamSession) MarkSSEStarted() {
	if ss != nil {
		ss.sseStarted = true
	}
}

// SSEStarted reports whether SSE output has already started.
func (ss *StreamSession) SSEStarted() bool {
	return ss != nil && ss.sseStarted
}

// ProcessText evaluates streamed text on choice 0 content lane.
func (ss *StreamSession) ProcessText(ctx context.Context, text string) (string, error) {
	return ss.ProcessField(ctx, 0, StreamFieldContent, -1, text)
}

// ProcessField evaluates streamed text on a specific choice/field/tool-call lane.
func (ss *StreamSession) ProcessField(
	ctx context.Context,
	choiceIdx int,
	field StreamFieldKind,
	toolCallIdx int,
	text string,
) (string, error) {
	if ss == nil || text == "" {
		return text, nil
	}
	if ss.blocked {
		return "", StreamBlockedError()
	}
	lane := ss.getOrCreateLane(streamFieldKey{choiceIdx: choiceIdx, field: field, toolCallIdx: toolCallIdx})
	var err error
	text, err = ss.processLaneLayer0(ctx, lane, text)
	if err != nil {
		return "", err
	}
	if len(ss.postDrivers) == 0 || ss.pipeline == nil || text == "" {
		return text, nil
	}
	return ss.processLanePipeline(ctx, lane, text)
}

func (ss *StreamSession) processLaneLayer0(ctx context.Context, lane *streamGuardrailLane, text string) (string, error) {
	if lane.redactor == nil {
		return text, nil
	}
	if lane.redactor.Blocked() {
		lane.blocked = true
		ss.blocked = true
		ss.legacyBlocked = true
		return "", StreamBlockedError()
	}
	processed, procErr := lane.redactor.ProcessContext(ctx, text)
	if lane.redactor.Redacted() {
		lane.redacted = true
		ss.redacted = true
	}
	if procErr != nil || lane.redactor.Blocked() {
		lane.blocked = true
		ss.blocked = true
		ss.legacyBlocked = true
		return "", StreamBlockedError()
	}
	return processed, nil
}

func (ss *StreamSession) processLanePipeline(ctx context.Context, lane *streamGuardrailLane, text string) (string, error) {
	lane.pending += text
	if !ss.enforcingDrivers {
		if len(lane.pending) >= streamPipelineEvalWindowBytes {
			window := lane.pending
			lane.pending = retainTrailingOverlap(window, streamPipelineOverlapBytes)
			_, _ = ss.evaluateLanePipelineSegment(ctx, lane, window)
		}
		return text, nil
	}
	if len(lane.pending) < streamPipelineEvalWindowBytes {
		return "", nil
	}
	evaluated, err := ss.evaluateLanePipelineSegment(ctx, lane, lane.pending)
	if err != nil {
		lane.pending = ""
		return "", err
	}
	emitEnd := computeStreamPipelineEmitEnd(evaluated, streamPipelineOverlapBytes, streamPipelineMaxBufBytes)
	if emitEnd <= 0 {
		lane.pending = evaluated
		return "", nil
	}
	emit := evaluated[:emitEnd]
	lane.pending = evaluated[emitEnd:]
	return emit, nil
}

// ProcessChunk mutates c in place through all active stream lanes and reports whether c still carries wire signal.
func (ss *StreamSession) ProcessChunk(ctx context.Context, c *domain.CanonicalStreamChunk) (bool, error) {
	if ss == nil || c == nil {
		return true, nil
	}
	if len(c.Choices) == 0 {
		return c.Usage != nil, nil
	}
	hasSignal := c.Usage != nil
	for i := range c.Choices {
		ch := &c.Choices[i]
		if ch.FinishReason != nil {
			hasSignal = true
		}
		if err := ss.processChoiceDelta(ctx, ch); err != nil {
			return false, err
		}
		if ch.Delta.Content != "" || ch.Delta.ReasoningContent != "" || len(ch.Delta.ToolCalls) > 0 || ch.Delta.Role != "" {
			hasSignal = true
		}
	}
	return hasSignal, nil
}

func (ss *StreamSession) processChoiceDelta(ctx context.Context, ch *domain.CanonicalStreamChoice) error {
	delta := &ch.Delta
	if delta.Content != "" {
		processed, err := ss.ProcessField(ctx, ch.Index, StreamFieldContent, -1, delta.Content)
		if err != nil {
			return err
		}
		delta.Content = processed
	}
	if delta.ReasoningContent != "" {
		processed, err := ss.ProcessField(ctx, ch.Index, StreamFieldReasoning, -1, delta.ReasoningContent)
		if err != nil {
			return err
		}
		delta.ReasoningContent = processed
	}
	return ss.processChoiceToolCallDeltas(ctx, ch.Index, delta)
}

func (ss *StreamSession) processChoiceToolCallDeltas(ctx context.Context, choiceIdx int, delta *domain.CanonicalStreamDelta) error {
	if len(delta.ToolCalls) == 0 {
		return nil
	}
	kept := delta.ToolCalls[:0]
	for j := range delta.ToolCalls {
		tc := delta.ToolCalls[j]
		tcIdx := j
		if tc.Index != nil {
			tcIdx = *tc.Index
		}
		hadMeta := tc.ID != "" || tc.Type != "" || tc.Function.Name != ""
		if tc.Function.Arguments != "" {
			processed, err := ss.ProcessField(ctx, choiceIdx, StreamFieldToolArgs, tcIdx, tc.Function.Arguments)
			if err != nil {
				return err
			}
			tc.Function.Arguments = processed
		}
		if hadMeta || tc.Function.Arguments != "" {
			kept = append(kept, tc)
		}
	}
	delta.ToolCalls = kept
	return nil
}

// FlushChoice flushes all lanes belonging to choiceIdx in deterministic order.
func (ss *StreamSession) FlushChoice(ctx context.Context, choiceIdx int, streamErr error) ([]StreamFlushDelta, error) {
	if ss == nil {
		return nil, streamErr
	}
	return ss.flushKeys(ctx, ss.sortedLaneKeys(&choiceIdx), streamErr)
}

// FlushAll flushes all lanes across all choices in deterministic order.
func (ss *StreamSession) FlushAll(ctx context.Context, streamErr error) ([]StreamFlushDelta, error) {
	if ss == nil {
		return nil, streamErr
	}
	return ss.flushKeys(ctx, ss.sortedLaneKeys(nil), streamErr)
}

// Flush flushes all lanes and returns the concatenated choice-0 content tail.
func (ss *StreamSession) Flush(ctx context.Context, streamErr error) (string, error) {
	deltas, err := ss.FlushAll(ctx, streamErr)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	for _, d := range deltas {
		if d.ChoiceIdx == 0 && d.Field == StreamFieldContent {
			sb.WriteString(d.Text)
		}
	}
	return sb.String(), nil
}

// Redacted reports whether any lane redacted streamed text.
func (ss *StreamSession) Redacted() bool {
	if ss == nil {
		return false
	}
	if ss.redacted {
		return true
	}
	for _, lane := range ss.lanes {
		if lane.redacted || (lane.redactor != nil && lane.redactor.Redacted()) {
			return true
		}
	}
	return false
}

// Blocked reports whether any lane blocked the stream.
func (ss *StreamSession) Blocked() bool {
	if ss == nil {
		return false
	}
	if ss.blocked {
		return true
	}
	for _, lane := range ss.lanes {
		if lane.blocked || (lane.redactor != nil && lane.redactor.Blocked()) {
			return true
		}
	}
	return false
}

// LegacyRedactorBlocked reports whether the Layer-0 StreamRedactor blocked the stream.
func (ss *StreamSession) LegacyRedactorBlocked() bool {
	if ss == nil {
		return false
	}
	if ss.legacyBlocked {
		return true
	}
	for _, lane := range ss.lanes {
		if lane.redactor != nil && lane.redactor.Blocked() {
			return true
		}
	}
	return false
}

// Close releases session resources (currently a no-op retained for lifecycle symmetry).
func (ss *StreamSession) Close() {}

// BuildFlushChoiceFromDelta constructs a CanonicalStreamChoice carrying a flushed lane delta.
func BuildFlushChoiceFromDelta(d StreamFlushDelta, role string) domain.CanonicalStreamChoice {
	choice := domain.CanonicalStreamChoice{
		Index: d.ChoiceIdx,
		Delta: domain.CanonicalStreamDelta{Role: role},
	}
	switch d.Field {
	case StreamFieldContent:
		choice.Delta.Content = d.Text
	case StreamFieldReasoning:
		choice.Delta.ReasoningContent = d.Text
	case StreamFieldToolArgs:
		idx := d.ToolCallIdx
		choice.Delta.ToolCalls = []domain.CanonicalToolCall{{
			Index: &idx,
			Function: domain.CanonicalFunctionCall{
				Arguments: d.Text,
			},
		}}
	}
	return choice
}

func (ss *StreamSession) sortedLaneKeys(filterChoice *int) []streamFieldKey {
	keys := make([]streamFieldKey, 0, len(ss.lanes))
	for k := range ss.lanes {
		if filterChoice != nil && k.choiceIdx != *filterChoice {
			continue
		}
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b streamFieldKey) int {
		if c := cmp.Compare(a.choiceIdx, b.choiceIdx); c != 0 {
			return c
		}
		if c := cmp.Compare(fieldOrderRank(a.field), fieldOrderRank(b.field)); c != 0 {
			return c
		}
		return cmp.Compare(a.toolCallIdx, b.toolCallIdx)
	})
	return keys
}

func fieldOrderRank(f StreamFieldKind) int {
	switch f {
	case StreamFieldReasoning:
		return 0
	case StreamFieldContent:
		return 1
	case StreamFieldToolArgs:
		return 2
	default:
		return 3
	}
}

func (ss *StreamSession) flushLaneLayer0(lane *streamGuardrailLane, streamErr error) (string, error) {
	if lane == nil || lane.redactor == nil {
		return "", streamErr
	}
	if streamErr != nil {
		if lane.redactor.Blocked() {
			_ = lane.redactor.Flush()
			lane.blocked = true
			ss.blocked = true
			ss.legacyBlocked = true
		}
		if lane.redactor.Redacted() {
			lane.redacted = true
			ss.redacted = true
		}
		return "", streamErr
	}
	rem, flushErr := lane.redactor.FlushContext(context.Background())
	if lane.redactor.Redacted() {
		lane.redacted = true
		ss.redacted = true
	}
	if flushErr != nil || lane.redactor.Blocked() {
		lane.blocked = true
		ss.blocked = true
		ss.legacyBlocked = true
		return "", StreamBlockedError()
	}
	return rem, nil
}

func (ss *StreamSession) flushLane(ctx context.Context, lane *streamGuardrailLane, streamErr error) (string, error) {
	if lane == nil {
		return "", streamErr
	}
	layer0Rem, l0Err := ss.flushLaneLayer0(lane, streamErr)
	if l0Err != nil {
		lane.pending = ""
		return "", l0Err
	}
	if len(ss.postDrivers) == 0 || ss.pipeline == nil {
		return layer0Rem, nil
	}
	if layer0Rem != "" {
		lane.pending += layer0Rem
	}
	if lane.pending == "" && lane.evaluatedAny {
		return layer0Rem, nil
	}
	remaining := lane.pending
	lane.pending = ""
	if remaining == "" {
		return "", nil
	}
	evaluated, err := ss.evaluateLanePipelineSegment(ctx, lane, remaining)
	if err != nil {
		return "", err
	}
	if !ss.enforcingDrivers {
		return layer0Rem, nil
	}
	return evaluated, nil
}

func (ss *StreamSession) flushKeys(ctx context.Context, keys []streamFieldKey, streamErr error) ([]StreamFlushDelta, error) {
	var out []StreamFlushDelta
	for _, k := range keys {
		lane := ss.lanes[k]
		txt, err := ss.flushLane(ctx, lane, streamErr)
		if err != nil {
			return nil, err
		}
		if txt != "" {
			out = append(out, StreamFlushDelta{
				ChoiceIdx:   k.choiceIdx,
				Field:       k.field,
				ToolCallIdx: k.toolCallIdx,
				Text:        txt,
			})
		}
	}
	return out, nil
}

func (ss *StreamSession) evaluateLanePipelineSegment(ctx context.Context, lane *streamGuardrailLane, segment string) (string, error) {
	lane.evaluatedAny = true
	texts, out, err := ss.pipeline.EvaluatePostCallDrivers(ctx, ss.prc, ss.postDrivers, []string{segment})
	if out != nil && out.Redacted {
		lane.redacted = true
		ss.redacted = true
	}
	if err != nil {
		lane.blocked = true
		ss.blocked = true
	}
	ss.recordStreamPipelineAudit(ctx, lane, out, err)
	if err != nil {
		return "", err
	}
	if len(texts) > 0 {
		return texts[0], nil
	}
	return segment, nil
}

func (ss *StreamSession) recordStreamPipelineAudit(
	ctx context.Context,
	lane *streamGuardrailLane,
	out *PipelineOutcome,
	err error,
) {
	if ss.auditHook == nil || ss.prc.OrgID == "" {
		return
	}
	if err == nil && (out == nil || len(out.Violations) == 0) {
		return
	}
	action := domain.GuardrailAction("")
	var violations []string
	if out != nil {
		action = out.AppliedAction
		violations = out.Violations
	}
	if action == "" && err != nil {
		action = domain.GuardrailActionBlock
	}
	if !ss.enforcingDrivers && err == nil && len(violations) > 0 {
		violations = filterFreshLogViolations(lane, violations)
		if len(violations) == 0 {
			return
		}
	}
	ss.auditHook(ctx, ss.prc, action, ss.redacted, violations)
}

func filterFreshLogViolations(lane *streamGuardrailLane, violations []string) []string {
	if lane.seenLogViolations == nil {
		lane.seenLogViolations = make(map[string]struct{}, len(violations))
	}
	var fresh []string
	for _, v := range violations {
		if _, seen := lane.seenLogViolations[v]; !seen {
			lane.seenLogViolations[v] = struct{}{}
			fresh = append(fresh, v)
		}
	}
	return fresh
}

func retainTrailingOverlap(buf string, overlapBytes int) string {
	if overlapBytes <= 0 || len(buf) == 0 {
		return ""
	}
	if len(buf) <= overlapBytes {
		return buf
	}
	start := len(buf) - overlapBytes
	for start < len(buf) && !utf8.RuneStart(buf[start]) {
		start++
	}
	return buf[start:]
}

func computeStreamPipelineEmitEnd(buf string, overlapBytes, maxBufBytes int) int {
	if len(buf) <= overlapBytes {
		return 0
	}
	emitEnd := len(buf) - overlapBytes
	for emitEnd > 0 && !utf8.RuneStart(buf[emitEnd]) {
		emitEnd--
	}
	if len(buf) < maxBufBytes {
		for emitEnd > 0 && isStreamTokenByte(buf[emitEnd-1]) && isStreamTokenByte(buf[emitEnd]) {
			emitEnd--
		}
	}
	return emitEnd
}

func isStreamTokenByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}
