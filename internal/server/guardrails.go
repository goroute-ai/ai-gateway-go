package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
	"weak"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter/sse"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails/drivers"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
)

var serverPipelines sync.Map

type serverPipelineEntry struct {
	server   weak.Pointer[GatewayServer]
	pipeline *guardrails.Pipeline
}

// GuardrailPipeline returns the unified guardrail pipeline for this GatewayServer,
// initializing it lazily on first use with Vault decryption, SSRF-enforced driver lookup,
// and OTEL/audit hooks.
func (s *GatewayServer) GuardrailPipeline() *guardrails.Pipeline {
	if s == nil {
		return nil
	}
	key := reflect.ValueOf(s).Pointer()
	if existing, ok := serverPipelines.Load(key); ok {
		if entry, ok := existing.(*serverPipelineEntry); ok && entry.server.Value() == s && entry.pipeline != nil {
			return entry.pipeline
		}
	}

	opts := []guardrails.PipelineOption{
		guardrails.WithAuditHook(func(ctx context.Context, hook domain.GuardrailHook, prc guardrails.PipelineRequestContext, res *domain.GuardrailEvalResult) {
			s.recordGuardrailAuditHook(ctx, hook, prc, res)
		}),
	}
	if s.vault != nil {
		opts = append(opts, guardrails.WithSecretDecryptor(func(_ context.Context, def *domain.GuardrailDefinition) (map[string]any, error) {
			if def == nil || strings.TrimSpace(def.EncryptedSecrets) == "" {
				return nil, nil
			}
			plain, err := s.vault.DecryptStringWithAAD(def.EncryptedSecrets, def.EncryptedDEK, auth.BuildVaultAAD("guardrail_definitions", "encrypted_secrets", def.OrgID, def.ID))
			if err != nil {
				return nil, err
			}
			var decoded map[string]any
			if err := json.Unmarshal([]byte(plain), &decoded); err == nil && decoded != nil {
				return decoded, nil
			}
			return map[string]any{"secret": plain}, nil
		}))
	}

	driverRegistry := s.newGuardrailDriverRegistry()
	created := guardrails.NewPipeline(s.guardrails, s.repo, opts...)
	created.SetDriverLookup(s.wrapGuardrailDriverLookup(driverRegistry.Build))
	entry := &serverPipelineEntry{
		server:   weak.Make(s),
		pipeline: created,
	}
	actual, loaded := serverPipelines.LoadOrStore(key, entry)
	if loaded {
		if existing, ok := actual.(*serverPipelineEntry); ok && existing.server.Value() == s && existing.pipeline != nil {
			return existing.pipeline
		}
		serverPipelines.Store(key, entry)
	}
	runtime.AddCleanup(s, func(k uintptr) {
		if cur, ok := serverPipelines.Load(k); ok {
			if ce, ok := cur.(*serverPipelineEntry); ok && ce == entry {
				serverPipelines.Delete(k)
			}
		}
	}, key)
	return created
}

func (s *GatewayServer) newGuardrailDriverRegistry() *drivers.Registry {
	var opts []drivers.RegistryOption
	if s != nil && s.netPolicy != nil {
		opts = append(opts, drivers.WithSSRFPolicy(s.netPolicy))
	}
	return drivers.NewRegistry(opts...)
}

func guardrailStreamBlockedError() *domain.GatewayError {
	return &domain.GatewayError{
		StatusCode: http.StatusBadGateway,
		Type:       domain.ErrorTypeServer,
		Code:       "guardrail_blocked",
		Message:    "Stream output blocked by security guardrail policy",
	}
}

func buildGuardrailRequestContext(r *http.Request, idCtx *domain.IdentityContext, req *domain.CanonicalChatRequest) guardrails.PipelineRequestContext {
	prc := guardrails.PipelineRequestContext{
		RequestHeaders: sanitizeGuardrailHeaders(r),
	}
	if idCtx != nil {
		prc.OrgID = idCtx.OrgID
		prc.TeamID = idCtx.TeamID
		prc.VirtualKeyID = idCtx.VirtualKeyID
		prc.EndUserID = idCtx.UserID
	}
	if req != nil {
		prc.RequestID = req.RequestID
		prc.Model = req.Model
		if req.User != "" && prc.EndUserID == "" {
			prc.EndUserID = req.User
		}
		if req.GoRouteExtensions != nil {
			prc.TraceID = req.GoRouteExtensions.ContextID
			prc.Tags = append([]string(nil), req.GoRouteExtensions.Tags...)
			if req.GoRouteExtensions.TaskID != "" {
				prc.Metadata = map[string]any{"task_id": req.GoRouteExtensions.TaskID}
			}
		}
	}
	if r != nil && prc.TraceID == "" {
		prc.TraceID = observability.TraceFromContext(r.Context()).TraceID
	}
	return prc
}

func sanitizeGuardrailHeaders(r *http.Request) map[string]string {
	if r == nil || len(r.Header) == 0 {
		return nil
	}
	out := make(map[string]string)
	for k, vals := range r.Header {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "x-api-key" || lk == "cookie" || lk == "proxy-authorization" {
			continue
		}
		if len(vals) > 0 {
			out[k] = vals[0]
		}
	}
	return out
}

// setGuardrailActionHeader writes X-Gateway-Guardrail-Action while preserving higher-severity
// actions (block > redact > audit) across input and output guardrail stages.
func setGuardrailActionHeader(w http.ResponseWriter, action domain.GuardrailAction) {
	if w == nil || action == "" {
		return
	}
	existing := domain.GuardrailAction(strings.TrimSpace(w.Header().Get("X-Gateway-Guardrail-Action")))
	promoted := domain.PromoteGuardrailAction(existing, action)
	if promoted != "" {
		w.Header().Set("X-Gateway-Guardrail-Action", string(promoted))
	}
}

func (s *GatewayServer) evaluateChatInputGuardrails(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	idCtx *domain.IdentityContext,
	req *domain.CanonicalChatRequest,
	resource string,
) (guardrails.PipelineRequestContext, bool, error) {
	prc := buildGuardrailRequestContext(r, idCtx, req)
	pipeline := s.GuardrailPipeline()
	out, err := pipeline.EvaluatePreCall(ctx, prc, req)
	redacted := false
	if out != nil {
		redacted = out.Redacted
	}
	if out != nil && (len(out.Violations) > 0 || out.Redacted || err != nil) {
		action := out.AppliedAction
		if action == "" && err != nil {
			action = domain.GuardrailActionBlock
		}
		if w != nil && action != "" {
			setGuardrailActionHeader(w, action)
		}
		if s.repo != nil && prc.OrgID != "" {
			logAuditPersistenceError(ctx, s.repo.RecordAuditLog(ctx, &domain.AuditLog{
				OrgID:      prc.OrgID,
				ActorID:    prc.VirtualKeyID,
				Action:     "guardrail.triggered",
				Resource:   resource,
				ResourceID: prc.RequestID,
				Details: buildGuardrailAuditDetails(
					domain.GuardrailHookPreCall,
					action,
					"",
					out.Redacted,
					prc.TraceID,
					prc.Model,
					"",
					out.Violations,
				),
			}))
		}
	}
	if err != nil {
		status := http.StatusBadRequest
		var ge *domain.GatewayError
		if errors.As(err, &ge) && ge.StatusCode != 0 {
			status = ge.StatusCode
		}
		if s.collector != nil {
			s.collector.Record(observability.RequestObservation{
				StatusCode:       status,
				GuardrailBlocked: true,
			})
		}
		return prc, redacted, err
	}
	return prc, redacted, nil
}

func (s *GatewayServer) evaluateOrchestratorToolTurnGuardrails(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	req *domain.CanonicalChatRequest,
	newMessages []domain.CanonicalMessage,
) error {
	if s == nil || idCtx == nil || len(newMessages) == 0 {
		return nil
	}
	var turnReq domain.CanonicalChatRequest
	if req != nil {
		turnReq = *req
	}
	turnReq.Messages = newMessages
	prc := buildGuardrailRequestContext(nil, idCtx, &turnReq)
	if prc.TraceID == "" {
		prc.TraceID = observability.TraceFromContext(ctx).TraceID
	}
	pipeline := s.GuardrailPipeline()
	out, err := pipeline.EvaluatePreCall(ctx, prc, &turnReq)
	if out != nil && (len(out.Violations) > 0 || out.Redacted || err != nil) {
		action := out.AppliedAction
		if action == "" && err != nil {
			action = domain.GuardrailActionBlock
		}
		if s.repo != nil && prc.OrgID != "" {
			logAuditPersistenceError(ctx, s.repo.RecordAuditLog(ctx, &domain.AuditLog{
				OrgID:      prc.OrgID,
				ActorID:    prc.VirtualKeyID,
				Action:     "guardrail.triggered",
				Resource:   "orchestrator_tool_turn",
				ResourceID: prc.RequestID,
				Details: buildGuardrailAuditDetails(
					domain.GuardrailHookPreCall,
					action,
					"",
					out.Redacted,
					prc.TraceID,
					prc.Model,
					"",
					out.Violations,
				),
			}))
		}
	}
	if err != nil {
		status := http.StatusBadRequest
		var ge *domain.GatewayError
		if errors.As(err, &ge) && ge.StatusCode != 0 {
			status = ge.StatusCode
		}
		if s.collector != nil {
			s.collector.Record(observability.RequestObservation{
				StatusCode:       status,
				GuardrailBlocked: true,
			})
		}
		return err
	}
	return nil
}

func (s *GatewayServer) evaluateChatOutputGuardrails(
	ctx context.Context,
	w http.ResponseWriter,
	prc guardrails.PipelineRequestContext,
	resp *domain.CanonicalChatResponse,
	resource string,
) (bool, error) {
	pipeline := s.GuardrailPipeline()
	out, err := pipeline.EvaluatePostCall(ctx, prc, resp)
	redacted := false
	if out != nil {
		redacted = out.Redacted
		if w != nil && redacted {
			w.Header().Set("X-Gateway-Output-Redacted", "true")
		}
		if err != nil || len(out.Violations) > 0 || redacted {
			action := out.AppliedAction
			if action == "" && err != nil {
				action = domain.GuardrailActionBlock
			}
			if w != nil && action != "" {
				setGuardrailActionHeader(w, action)
			}
			if s.repo != nil && prc.OrgID != "" && (err != nil || len(out.Violations) > 0) {
				logAuditPersistenceError(ctx, s.repo.RecordAuditLog(ctx, &domain.AuditLog{
					OrgID:      prc.OrgID,
					ActorID:    prc.VirtualKeyID,
					Action:     "guardrail.triggered",
					Resource:   resource,
					ResourceID: prc.RequestID,
					Details: buildGuardrailAuditDetails(
						domain.GuardrailHookPostCall,
						action,
						"",
						redacted,
						prc.TraceID,
						prc.Model,
						"",
						out.Violations,
					),
				}))
			}
		}
	}
	if err != nil {
		status := http.StatusBadGateway
		if ge, ok := err.(*domain.GatewayError); ok && ge.StatusCode != 0 {
			status = ge.StatusCode
		}
		if s.collector != nil {
			s.collector.Record(observability.RequestObservation{
				StatusCode:       status,
				GuardrailBlocked: true,
			})
		}
		return redacted, err
	}
	return redacted, nil
}

const (
	streamPipelineEvalWindowBytes = 256
	streamPipelineOverlapBytes    = 128
	streamPipelineMaxBufBytes     = 4096
)

type streamFieldKind string

const (
	streamFieldContent   streamFieldKind = "content"
	streamFieldReasoning streamFieldKind = "reasoning_content"
	streamFieldToolArgs  streamFieldKind = "tool_arguments"
)

type streamFieldKey struct {
	choiceIdx   int
	field       streamFieldKind
	toolCallIdx int
}

type streamFlushDelta struct {
	ChoiceIdx   int
	Field       streamFieldKind
	ToolCallIdx int
	Text        string
}

type streamGuardrailLane struct {
	redactor          *guardrails.StreamRedactor
	pending           string
	evaluatedAny      bool
	redacted          bool
	blocked           bool
	seenLogViolations map[string]struct{}
}

type streamGuardrailSession struct {
	server           *GatewayServer
	policy           *domain.GuardrailPolicy
	pipeline         *guardrails.Pipeline
	prc              guardrails.PipelineRequestContext
	postDrivers      []guardrails.ResolvedGuardrail
	enforcingDrivers bool
	lanes            map[streamFieldKey]*streamGuardrailLane
	sseStarted       bool
	redacted         bool
	blocked          bool
	legacyBlocked    bool
}

func (s *GatewayServer) newStreamGuardrailSession(
	ctx context.Context,
	prc guardrails.PipelineRequestContext,
) (*streamGuardrailSession, error) {
	var policy *domain.GuardrailPolicy
	if s.guardrails != nil && prc.OrgID != "" {
		var err error
		policy, err = s.guardrails.Policy(ctx, prc.OrgID)
		if err != nil {
			return nil, err
		}
	}
	pipeline := s.GuardrailPipeline()
	var postDrivers []guardrails.ResolvedGuardrail
	if pipeline != nil {
		var err error
		postDrivers, err = pipeline.ResolveForHook(ctx, prc, domain.GuardrailHookPostCall)
		if err != nil {
			return nil, err
		}
	}
	return &streamGuardrailSession{
		server:           s,
		policy:           policy,
		pipeline:         pipeline,
		prc:              prc,
		postDrivers:      postDrivers,
		enforcingDrivers: guardrails.HasEnforcingDriver(postDrivers, domain.GuardrailHookPostCall),
		lanes:            make(map[streamFieldKey]*streamGuardrailLane),
	}, nil
}

func (ss *streamGuardrailSession) getOrCreateLane(key streamFieldKey) *streamGuardrailLane {
	if lane, ok := ss.lanes[key]; ok {
		return lane
	}
	var redactor *guardrails.StreamRedactor
	if ss.server != nil && ss.server.guardrails != nil && ss.policy != nil {
		redactor = ss.server.guardrails.NewStreamRedactor(ss.policy)
	}
	lane := &streamGuardrailLane{
		redactor: redactor,
	}
	ss.lanes[key] = lane
	return lane
}

func (ss *streamGuardrailSession) MarkSSEStarted() {
	if ss != nil {
		ss.sseStarted = true
	}
}

func (ss *streamGuardrailSession) SSEStarted() bool {
	return ss != nil && ss.sseStarted
}

func (ss *streamGuardrailSession) ProcessText(ctx context.Context, text string) (string, error) {
	return ss.ProcessField(ctx, 0, streamFieldContent, -1, text)
}

func (ss *streamGuardrailSession) ProcessField(
	ctx context.Context,
	choiceIdx int,
	field streamFieldKind,
	toolCallIdx int,
	text string,
) (string, error) {
	if ss == nil || text == "" {
		return text, nil
	}
	if ss.blocked {
		return "", guardrailStreamBlockedError()
	}
	lane := ss.getOrCreateLane(streamFieldKey{choiceIdx: choiceIdx, field: field, toolCallIdx: toolCallIdx})
	if lane.redactor != nil {
		if lane.redactor.Blocked() {
			lane.blocked = true
			ss.blocked = true
			ss.legacyBlocked = true
			return "", guardrailStreamBlockedError()
		}
		var procErr error
		text, procErr = lane.redactor.ProcessContext(ctx, text)
		if lane.redactor.Redacted() {
			lane.redacted = true
			ss.redacted = true
		}
		if procErr != nil || lane.redactor.Blocked() {
			lane.blocked = true
			ss.blocked = true
			ss.legacyBlocked = true
			return "", guardrailStreamBlockedError()
		}
	}
	if len(ss.postDrivers) == 0 || ss.pipeline == nil || text == "" {
		return text, nil
	}
	return ss.processLanePipeline(ctx, lane, text)
}

func (ss *streamGuardrailSession) processLanePipeline(ctx context.Context, lane *streamGuardrailLane, text string) (string, error) {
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

func (ss *streamGuardrailSession) ProcessChunk(ctx context.Context, c *domain.CanonicalStreamChunk) (bool, error) {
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

func (ss *streamGuardrailSession) processChoiceDelta(ctx context.Context, ch *domain.CanonicalStreamChoice) error {
	delta := &ch.Delta
	if delta.Content != "" {
		processed, err := ss.ProcessField(ctx, ch.Index, streamFieldContent, -1, delta.Content)
		if err != nil {
			return err
		}
		delta.Content = processed
	}
	if delta.ReasoningContent != "" {
		processed, err := ss.ProcessField(ctx, ch.Index, streamFieldReasoning, -1, delta.ReasoningContent)
		if err != nil {
			return err
		}
		delta.ReasoningContent = processed
	}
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
			processed, err := ss.ProcessField(ctx, ch.Index, streamFieldToolArgs, tcIdx, tc.Function.Arguments)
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

func (ss *streamGuardrailSession) sortedLaneKeys(filterChoice *int) []streamFieldKey {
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

func fieldOrderRank(f streamFieldKind) int {
	switch f {
	case streamFieldReasoning:
		return 0
	case streamFieldContent:
		return 1
	case streamFieldToolArgs:
		return 2
	default:
		return 3
	}
}

func (ss *streamGuardrailSession) flushLaneLayer0(lane *streamGuardrailLane, streamErr error) (string, error) {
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
		return "", guardrailStreamBlockedError()
	}
	return rem, nil
}

func (ss *streamGuardrailSession) flushLane(ctx context.Context, lane *streamGuardrailLane, streamErr error) (string, error) {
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

func (ss *streamGuardrailSession) FlushChoice(ctx context.Context, choiceIdx int, streamErr error) ([]streamFlushDelta, error) {
	if ss == nil {
		return nil, streamErr
	}
	return ss.flushKeys(ctx, ss.sortedLaneKeys(&choiceIdx), streamErr)
}

func (ss *streamGuardrailSession) FlushAll(ctx context.Context, streamErr error) ([]streamFlushDelta, error) {
	if ss == nil {
		return nil, streamErr
	}
	return ss.flushKeys(ctx, ss.sortedLaneKeys(nil), streamErr)
}

func (ss *streamGuardrailSession) flushKeys(ctx context.Context, keys []streamFieldKey, streamErr error) ([]streamFlushDelta, error) {
	var out []streamFlushDelta
	for _, k := range keys {
		lane := ss.lanes[k]
		txt, err := ss.flushLane(ctx, lane, streamErr)
		if err != nil {
			return nil, err
		}
		if txt != "" {
			out = append(out, streamFlushDelta{
				ChoiceIdx:   k.choiceIdx,
				Field:       k.field,
				ToolCallIdx: k.toolCallIdx,
				Text:        txt,
			})
		}
	}
	return out, nil
}

func (ss *streamGuardrailSession) Flush(ctx context.Context, streamErr error) (string, error) {
	deltas, err := ss.FlushAll(ctx, streamErr)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	for _, d := range deltas {
		if d.ChoiceIdx == 0 && d.Field == streamFieldContent {
			sb.WriteString(d.Text)
		}
	}
	return sb.String(), nil
}

func (ss *streamGuardrailSession) evaluateLanePipelineSegment(ctx context.Context, lane *streamGuardrailLane, segment string) (string, error) {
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

func (ss *streamGuardrailSession) recordStreamPipelineAudit(
	ctx context.Context,
	lane *streamGuardrailLane,
	out *guardrails.PipelineOutcome,
	err error,
) {
	if ss.server == nil || ss.server.repo == nil || ss.prc.OrgID == "" {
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
		if len(fresh) == 0 {
			return
		}
		violations = fresh
	}
	logAuditPersistenceError(ctx, ss.server.repo.RecordAuditLog(ctx, &domain.AuditLog{
		OrgID:      ss.prc.OrgID,
		ActorID:    ss.prc.VirtualKeyID,
		Action:     "guardrail.triggered",
		Resource:   "stream_completion",
		ResourceID: ss.prc.RequestID,
		Details: buildGuardrailAuditDetails(
			domain.GuardrailHookPostCall,
			action,
			"",
			ss.redacted,
			ss.prc.TraceID,
			ss.prc.Model,
			"",
			violations,
		),
	}))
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

func buildFlushChoiceFromDelta(d streamFlushDelta, role string) domain.CanonicalStreamChoice {
	choice := domain.CanonicalStreamChoice{
		Index: d.ChoiceIdx,
		Delta: domain.CanonicalStreamDelta{Role: role},
	}
	switch d.Field {
	case streamFieldContent:
		choice.Delta.Content = d.Text
	case streamFieldReasoning:
		choice.Delta.ReasoningContent = d.Text
	case streamFieldToolArgs:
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

func writeStreamFlushDeltas(
	sseWriter *sse.Writer,
	streamSession *streamGuardrailSession,
	id, object string,
	created int64,
	model, defaultRole string,
	deltas []streamFlushDelta,
) error {
	for _, d := range deltas {
		if d.Text == "" {
			continue
		}
		chunk := domain.CanonicalStreamChunk{
			ID:      id,
			Object:  object,
			Created: created,
			Model:   model,
			Choices: []domain.CanonicalStreamChoice{buildFlushChoiceFromDelta(d, defaultRole)},
		}
		if err := sseWriter.WriteChunk(&chunk); err != nil {
			return err
		}
		streamSession.MarkSSEStarted()
	}
	return nil
}

// flushStreamGuardrailBeforeFinish evaluates and flushes any buffered stream
// guardrail tails before a chunk containing a non-nil FinishReason is written on
// the wire. This ensures flushed content, reasoning, and tool-call arguments
// always precede finish_reason and that a block detected on flush suppresses finish_reason.
func flushStreamGuardrailBeforeFinish(
	ctx context.Context,
	streamSession *streamGuardrailSession,
	sseWriter *sse.Writer,
	c *domain.CanonicalStreamChunk,
	defaultRole string,
) error {
	if c == nil || len(c.Choices) == 0 || streamSession == nil {
		return nil
	}
	for i := range c.Choices {
		ch := &c.Choices[i]
		if ch.FinishReason == nil {
			continue
		}
		deltas, flushErr := streamSession.FlushChoice(ctx, ch.Index, nil)
		if flushErr != nil {
			return flushErr
		}
		if len(deltas) == 0 {
			continue
		}
		role := ch.Delta.Role
		if role == "" {
			role = defaultRole
		}
		for _, d := range deltas {
			preChoice := buildFlushChoiceFromDelta(d, role)
			if d.Field == streamFieldContent && ch.Delta.Content != "" {
				preChoice.Delta.Content = ch.Delta.Content + d.Text
				ch.Delta.Content = ""
			} else if d.Field == streamFieldReasoning && ch.Delta.ReasoningContent != "" {
				preChoice.Delta.ReasoningContent = ch.Delta.ReasoningContent + d.Text
				ch.Delta.ReasoningContent = ""
			}
			preFinish := domain.CanonicalStreamChunk{
				ID:      c.ID,
				Object:  c.Object,
				Created: c.Created,
				Model:   c.Model,
				Choices: []domain.CanonicalStreamChoice{preChoice},
			}
			if err := sseWriter.WriteChunk(&preFinish); err != nil {
				return err
			}
			streamSession.MarkSSEStarted()
			ch.Delta.Role = ""
		}
	}
	return nil
}

func (ss *streamGuardrailSession) Redacted() bool {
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

func (ss *streamGuardrailSession) Blocked() bool {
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

func (ss *streamGuardrailSession) LegacyRedactorBlocked() bool {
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

func (ss *streamGuardrailSession) Close() {}

func (s *GatewayServer) evaluateGuardrailText(ctx context.Context, orgID string, texts ...string) error {
	_, err := s.guardrailTextValues(ctx, orgID, texts...)
	return err
}

func (s *GatewayServer) guardrailTextValues(ctx context.Context, orgID string, values ...string) ([]string, error) {
	return s.guardrailTextValuesWithExtensions(ctx, orgID, "", nil, values...)
}

func (s *GatewayServer) guardrailTextValuesWithExtensions(
	ctx context.Context,
	orgID, model string,
	ext *domain.GoRouteExtensions,
	values ...string,
) ([]string, error) {
	m := model
	idCtx := auth.IdentityFromContext(ctx)
	if idCtx == nil {
		idCtx = &domain.IdentityContext{OrgID: orgID}
	} else if idCtx.OrgID == "" && orgID != "" {
		cp := *idCtx
		cp.OrgID = orgID
		idCtx = &cp
	}
	return s.evaluateNonChatTextGuardrails(ctx, nil, nil, idCtx, &m, ext, "non_chat", values...)
}

func (s *GatewayServer) evaluateNonChatTextGuardrails(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	idCtx *domain.IdentityContext,
	model *string,
	ext *domain.GoRouteExtensions,
	resource string,
	values ...string,
) ([]string, error) {
	out := append([]string(nil), values...)
	var msgs []domain.CanonicalMessage
	var indices []int
	for i, val := range values {
		if val != "" {
			msgs = append(msgs, domain.CanonicalMessage{Role: "user", Content: val})
			indices = append(indices, i)
		}
	}
	if len(msgs) == 0 {
		return out, nil
	}
	targetModel := ""
	if model != nil {
		targetModel = *model
	}
	reqID := ""
	if r != nil {
		reqID = gatewayRequestID(r)
	}
	probe := &domain.CanonicalChatRequest{
		RequestID:         reqID,
		Model:             targetModel,
		Messages:          msgs,
		GoRouteExtensions: ext,
	}
	if _, _, err := s.evaluateChatInputGuardrails(ctx, w, r, idCtx, probe, resource); err != nil {
		return nil, err
	}
	for msgIdx, origIdx := range indices {
		if msgIdx < len(probe.Messages) {
			out[origIdx] = probe.Messages[msgIdx].Content
		}
	}
	return out, nil
}

func (s *GatewayServer) sanitizeGuardrailValue(ctx context.Context, orgID string, raw any) (any, bool, error) {
	if s == nil {
		return raw, false, nil
	}
	switch v := raw.(type) {
	case nil:
		return nil, false, nil
	case string:
		return s.sanitizeGuardrailTextOutcome(ctx, orgID, v)
	case []string:
		out := make([]string, len(v))
		anyRedacted := false
		for i, item := range v {
			next, redacted, err := s.sanitizeGuardrailTextOutcome(ctx, orgID, item)
			if err != nil {
				return nil, anyRedacted, err
			}
			out[i] = next
			if redacted {
				anyRedacted = true
			}
		}
		return out, anyRedacted, nil
	case []any:
		out := make([]any, len(v))
		anyRedacted := false
		for i, item := range v {
			next, redacted, err := s.sanitizeGuardrailValue(ctx, orgID, item)
			if err != nil {
				return nil, anyRedacted, err
			}
			out[i] = next
			if redacted {
				anyRedacted = true
			}
		}
		return out, anyRedacted, nil
	case map[string]any:
		out := make(map[string]any, len(v))
		anyRedacted := false
		for k, item := range v {
			next, redacted, err := s.sanitizeGuardrailValue(ctx, orgID, item)
			if err != nil {
				return nil, anyRedacted, err
			}
			out[k] = next
			if redacted {
				anyRedacted = true
			}
		}
		return out, anyRedacted, nil
	default:
		return raw, false, nil
	}
}

func (s *GatewayServer) sanitizeGuardrailTextOutcome(ctx context.Context, orgID, text string) (string, bool, error) {
	if s == nil {
		return text, false, nil
	}
	pipeline := s.GuardrailPipeline()
	if pipeline == nil {
		if s.guardrails == nil {
			return text, false, nil
		}
		return s.guardrails.SanitizeTextOutput(ctx, orgID, text)
	}
	idCtx := auth.IdentityFromContext(ctx)
	if idCtx == nil {
		idCtx = &domain.IdentityContext{OrgID: orgID}
	} else if idCtx.OrgID == "" && orgID != "" {
		cp := *idCtx
		cp.OrgID = orgID
		idCtx = &cp
	}
	prc := buildGuardrailRequestContext(nil, idCtx, nil)
	probe := &domain.CanonicalChatResponse{
		Choices: []domain.CanonicalChoice{
			{Message: domain.CanonicalMessage{Role: "assistant", Content: text}},
		},
	}
	out, err := pipeline.EvaluatePostCall(ctx, prc, probe)
	if err != nil {
		redacted := out != nil && out.Redacted
		return "", redacted, err
	}
	redacted := out != nil && out.Redacted
	if len(probe.Choices) > 0 {
		return probe.Choices[0].Message.Content, redacted, nil
	}
	return text, redacted, nil
}

func (s *GatewayServer) sanitizeGuardrailText(ctx context.Context, orgID, text string) (string, error) {
	updated, _, err := s.sanitizeGuardrailTextOutcome(ctx, orgID, text)
	return updated, err
}
