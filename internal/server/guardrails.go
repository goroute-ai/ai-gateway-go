package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter/sse"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails/drivers"
	"github.com/goroute-ai/ai-gateway-go/internal/observability"
)

type streamFlushDelta = guardrails.StreamFlushDelta
type streamGuardrailSession = guardrails.StreamSession

const (
	streamFieldContent   = guardrails.StreamFieldContent
	streamFieldReasoning = guardrails.StreamFieldReasoning
	streamFieldToolArgs  = guardrails.StreamFieldToolArgs
)

func guardrailStreamBlockedError() *domain.GatewayError {
	return guardrails.StreamBlockedError()
}

// GuardrailPipeline returns the unified guardrail pipeline for this GatewayServer,
// initializing it lazily on first use with Vault decryption, SSRF-enforced driver lookup,
// and OTEL/audit hooks.
func (s *GatewayServer) GuardrailPipeline() *guardrails.Pipeline {
	if s == nil {
		return nil
	}
	s.guardrailPipelineOnce.Do(func() {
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
		s.guardrailPipeline = created
	})
	return s.guardrailPipeline
}

func (s *GatewayServer) newGuardrailDriverRegistry() *drivers.Registry {
	var opts []drivers.RegistryOption
	if s != nil && s.netPolicy != nil {
		opts = append(opts, drivers.WithSSRFPolicy(s.netPolicy))
	}
	return drivers.NewRegistry(opts...)
}

func (s *GatewayServer) recordGuardrailAuditHook(
	ctx context.Context,
	hook domain.GuardrailHook,
	prc guardrails.PipelineRequestContext,
	res *domain.GuardrailEvalResult,
) {
	if s == nil || res == nil || s.repo == nil || prc.OrgID == "" {
		return
	}
	logAuditPersistenceError(ctx, s.repo.RecordAuditLog(ctx, &domain.AuditLog{
		OrgID:      prc.OrgID,
		ActorID:    prc.VirtualKeyID,
		Action:     "guardrail.evaluated",
		Resource:   string(hook),
		ResourceID: prc.RequestID,
		Details:    buildGuardrailEvalAuditDetails(hook, prc.TraceID, prc.Model, res),
	}))
}

func (s *GatewayServer) recordGuardrailTriggeredAudit(
	ctx context.Context,
	hook domain.GuardrailHook,
	prc guardrails.PipelineRequestContext,
	resource string,
	action domain.GuardrailAction,
	redacted bool,
	violations []string,
) {
	if s == nil || s.repo == nil || prc.OrgID == "" {
		return
	}
	logAuditPersistenceError(ctx, s.repo.RecordAuditLog(ctx, &domain.AuditLog{
		OrgID:      prc.OrgID,
		ActorID:    prc.VirtualKeyID,
		Action:     "guardrail.triggered",
		Resource:   resource,
		ResourceID: prc.RequestID,
		Details:    buildGuardrailAuditDetails(hook, action, "", redacted, prc.TraceID, prc.Model, "", violations),
	}))
}

func (s *GatewayServer) recordGuardrailBlockedMetric(defaultStatus int, err error) {
	if s == nil || s.collector == nil {
		return
	}
	status := defaultStatus
	if ge, ok := errors.AsType[*domain.GatewayError](err); ok && ge.StatusCode != 0 {
		status = ge.StatusCode
	}
	s.collector.Record(observability.RequestObservation{
		StatusCode:       status,
		GuardrailBlocked: true,
	})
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
	out, err := s.GuardrailPipeline().EvaluatePreCall(ctx, prc, req)
	redacted := out != nil && out.Redacted
	if out != nil && (len(out.Violations) > 0 || out.Redacted || err != nil) {
		action := out.AppliedAction
		if action == "" && err != nil {
			action = domain.GuardrailActionBlock
		}
		if w != nil && action != "" {
			setGuardrailActionHeader(w, action)
		}
		s.recordGuardrailTriggeredAudit(ctx, domain.GuardrailHookPreCall, prc, resource, action, out.Redacted, out.Violations)
	}
	if err != nil {
		s.recordGuardrailBlockedMetric(http.StatusBadRequest, err)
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
	out, err := s.GuardrailPipeline().EvaluatePreCall(ctx, prc, &turnReq)
	if out != nil && (len(out.Violations) > 0 || out.Redacted || err != nil) {
		action := out.AppliedAction
		if action == "" && err != nil {
			action = domain.GuardrailActionBlock
		}
		s.recordGuardrailTriggeredAudit(ctx, domain.GuardrailHookPreCall, prc, "orchestrator_tool_turn", action, out.Redacted, out.Violations)
	}
	if err != nil {
		s.recordGuardrailBlockedMetric(http.StatusBadRequest, err)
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
	out, err := s.GuardrailPipeline().EvaluatePostCall(ctx, prc, resp)
	redacted := out != nil && out.Redacted
	if out != nil {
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
			if err != nil || len(out.Violations) > 0 {
				s.recordGuardrailTriggeredAudit(ctx, domain.GuardrailHookPostCall, prc, resource, action, redacted, out.Violations)
			}
		}
	}
	if err != nil {
		s.recordGuardrailBlockedMetric(http.StatusBadGateway, err)
		return redacted, err
	}
	return redacted, nil
}

func (s *GatewayServer) newStreamGuardrailSession(
	ctx context.Context,
	prc guardrails.PipelineRequestContext,
) (*streamGuardrailSession, error) {
	return guardrails.NewStreamSession(ctx, s.guardrails, s.GuardrailPipeline(), prc, func(
		auditCtx context.Context,
		auditPRC guardrails.PipelineRequestContext,
		action domain.GuardrailAction,
		redacted bool,
		violations []string,
	) {
		s.recordGuardrailTriggeredAudit(auditCtx, domain.GuardrailHookPostCall, auditPRC, "stream_completion", action, redacted, violations)
	})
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
			Choices: []domain.CanonicalStreamChoice{guardrails.BuildFlushChoiceFromDelta(d, defaultRole)},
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
			preChoice := guardrails.BuildFlushChoiceFromDelta(d, role)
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
	idCtx := resolveGuardrailIdentity(ctx, orgID)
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
	prc := buildGuardrailRequestContext(nil, resolveGuardrailIdentity(ctx, orgID), nil)
	return guardrails.SanitizeValue(ctx, s.GuardrailPipeline(), s.guardrails, orgID, prc, raw)
}

func (s *GatewayServer) sanitizeGuardrailTextOutcome(ctx context.Context, orgID, text string) (string, bool, error) {
	if s == nil {
		return text, false, nil
	}
	prc := buildGuardrailRequestContext(nil, resolveGuardrailIdentity(ctx, orgID), nil)
	return guardrails.SanitizeTextOutcome(ctx, s.GuardrailPipeline(), s.guardrails, orgID, prc, text)
}

func (s *GatewayServer) sanitizeGuardrailText(ctx context.Context, orgID, text string) (string, error) {
	updated, _, err := s.sanitizeGuardrailTextOutcome(ctx, orgID, text)
	return updated, err
}

func resolveGuardrailIdentity(ctx context.Context, orgID string) *domain.IdentityContext {
	idCtx := auth.IdentityFromContext(ctx)
	if idCtx == nil {
		return &domain.IdentityContext{OrgID: orgID}
	}
	if idCtx.OrgID == "" && orgID != "" {
		cp := *idCtx
		cp.OrgID = orgID
		return &cp
	}
	return idCtx
}
