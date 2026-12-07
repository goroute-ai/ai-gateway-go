package server

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
)

const (
	authzResourceTypeModel   = "model"
	maxAuditViolationChars   = 160
	maxAuditErrorMsgChars    = 256
	maxAuditViolationsList   = 32
	auditRedactedPlaceholder = "[REDACTED]"
	auditKeySecret           = "secret"
)

var sensitiveAuditKeys = map[string]struct{}{
	"raw_key":             {},
	"key_hash":            {},
	"key":                 {},
	"master_key":          {},
	"new_master_key":      {},
	"password":            {},
	"password_hash":       {},
	"password_sha1":       {},
	"auth_secret":         {},
	"auth_token":          {},
	"token":               {},
	auditKeySecret:        {},
	"csrf_token":          {},
	"id_token":            {},
	"access_token":        {},
	"refresh_token":       {},
	"authorization":       {},
	"proxy-authorization": {},
	"x-api-key":           {},
	"x-goog-api-key":      {},
	"api_key":             {},
	"dek_nonce":           {},
	"data_nonce":          {},
}

func redactAuditSnapshot(v any) map[string]any {
	if v == nil {
		return nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return redactAuditMap(m)
}

func isSensitiveAuditKey(lower string) bool {
	if _, ok := sensitiveAuditKeys[lower]; ok {
		return true
	}
	return strings.HasPrefix(lower, "encrypted_") || strings.HasPrefix(lower, "decrypted_")
}

func redactAuditMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		lower := strings.ToLower(strings.TrimSpace(k))
		if isSensitiveAuditKey(lower) {
			out[k] = auditRedactedPlaceholder
			continue
		}
		if lower == "headers" || lower == "static_headers" {
			if redacted, handled := redactAuditHeaderValue(v); handled {
				out[k] = redacted
				continue
			}
		}
		out[k] = sanitizeAuditValue(v)
	}
	return out
}

func redactAuditHeaderValue(v any) (any, bool) {
	switch sub := v.(type) {
	case map[string]any:
		redacted := make(map[string]any, len(sub))
		for hk := range sub {
			redacted[hk] = auditRedactedPlaceholder
		}
		return redacted, true
	case map[string]string:
		redacted := make(map[string]string, len(sub))
		for hk := range sub {
			redacted[hk] = auditRedactedPlaceholder
		}
		return redacted, true
	default:
		return nil, false
	}
}

func sanitizeAuditValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		return redactAuditMap(val)
	case map[string]string:
		out := make(map[string]string, len(val))
		for k, s := range val {
			if isSensitiveAuditKey(strings.ToLower(strings.TrimSpace(k))) {
				out[k] = auditRedactedPlaceholder
			} else {
				out[k] = logger.ScrubSecrets(s)
			}
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = sanitizeAuditValue(elem)
		}
		return out
	case []string:
		out := make([]string, len(val))
		for i, s := range val {
			out[i] = logger.ScrubSecrets(s)
		}
		return out
	case string:
		return logger.ScrubSecrets(val)
	case error:
		return logger.SanitizeError(val)
	default:
		return v
	}
}

func truncateAuditString(s string, maxChars int) string {
	s = strings.TrimSpace(s)
	if maxChars <= 0 || len(s) <= maxChars {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxChars {
		return s
	}
	return string(runes[:maxChars]) + "..."
}

func sanitizeGuardrailAuditViolations(violations []string) []string {
	if len(violations) == 0 {
		return nil
	}
	limit := min(len(violations), maxAuditViolationsList)
	out := make([]string, 0, limit)
	for _, raw := range violations[:limit] {
		cleaned := truncateAuditString(logger.ScrubSecrets(raw), maxAuditViolationChars)
		if cleaned != "" {
			out = append(out, cleaned)
		}
	}
	return out
}

func sanitizeGuardrailStructuredViolations(violations []domain.GuardrailViolation) []map[string]any {
	if len(violations) == 0 {
		return nil
	}
	limit := min(len(violations), maxAuditViolationsList)
	out := make([]map[string]any, 0, limit)
	for _, v := range violations[:limit] {
		if entry := buildStructuredViolationEntry(v); len(entry) > 0 {
			out = append(out, entry)
		}
	}
	return out
}

func buildStructuredViolationEntry(v domain.GuardrailViolation) map[string]any {
	entry := make(map[string]any, 8)
	if v.GuardrailName != "" {
		entry["guardrail_name"] = truncateAuditString(logger.ScrubSecrets(v.GuardrailName), maxAuditViolationChars)
	}
	if v.GuardrailID != "" {
		entry["guardrail_id"] = v.GuardrailID
	}
	if v.Provider != "" {
		entry[adminFieldProvider] = v.Provider
	}
	if v.Category != "" {
		entry["category"] = truncateAuditString(logger.ScrubSecrets(v.Category), maxAuditViolationChars)
	}
	if v.Rule != "" {
		entry["rule"] = truncateAuditString(logger.ScrubSecrets(v.Rule), maxAuditViolationChars)
	}
	if v.Severity != "" {
		entry["severity"] = v.Severity
	}
	if v.Action != "" {
		entry["action"] = string(v.Action)
	}
	if v.Decision != "" {
		entry["decision"] = string(v.Decision)
	}
	if v.Score != nil {
		entry["score"] = *v.Score
	}
	return entry
}

func buildGuardrailEvalAuditDetails(
	hook domain.GuardrailHook,
	prcTraceID, prcModel string,
	res *domain.GuardrailEvalResult,
) map[string]any {
	details := make(map[string]any, 8)
	if hook != "" {
		details["hook"] = string(hook)
	}
	if res != nil {
		if res.Decision != "" {
			details["decision"] = string(res.Decision)
		}
		if safeErr := truncateAuditString(logger.ScrubSecrets(res.ErrorMessage), maxAuditErrorMsgChars); safeErr != "" {
			details["error_message"] = safeErr
		}
		if safeViolations := sanitizeGuardrailStructuredViolations(res.Violations); len(safeViolations) > 0 {
			details["violation_count"] = len(res.Violations)
			details["violations"] = safeViolations
		}
	}
	if traceID := strings.TrimSpace(prcTraceID); traceID != "" {
		details["trace_id"] = logger.ScrubSecrets(traceID)
	}
	if model := strings.TrimSpace(prcModel); model != "" {
		details[authzResourceTypeModel] = logger.ScrubSecrets(model)
	}
	return redactAuditMap(details)
}

func buildGuardrailAuditDetails(
	hook domain.GuardrailHook,
	action domain.GuardrailAction,
	decision domain.GuardrailDecision,
	redacted bool,
	traceID, model, errMsg string,
	violations []string,
) map[string]any {
	details := make(map[string]any, 8)
	if hook != "" {
		details["hook"] = string(hook)
	}
	if action != "" {
		details["action"] = string(action)
	}
	if decision != "" {
		details["decision"] = string(decision)
	}
	details["redacted"] = redacted
	if traceID = strings.TrimSpace(traceID); traceID != "" {
		details["trace_id"] = logger.ScrubSecrets(traceID)
	}
	if model = strings.TrimSpace(model); model != "" {
		details[authzResourceTypeModel] = logger.ScrubSecrets(model)
	}
	if safeViolations := sanitizeGuardrailAuditViolations(violations); len(safeViolations) > 0 {
		details["violation_count"] = len(violations)
		details["violations"] = safeViolations
	}
	if safeErr := truncateAuditString(logger.ScrubSecrets(errMsg), maxAuditErrorMsgChars); safeErr != "" {
		details["error_message"] = safeErr
	}
	return redactAuditMap(details)
}

func (s *GatewayServer) auditWithDiff(
	ctx context.Context,
	orgID, action, resource, resourceID string,
	details map[string]any,
	before, after any,
) {
	if s == nil || s.repo == nil {
		return
	}
	actorID := "master_admin"
	var impersonatedBy string
	if op := auth.OperatorFromContext(ctx); op != nil {
		if op.ActorID != "" {
			actorID = op.ActorID
		}
		impersonatedBy = op.ImpersonatedByActorID
	}
	sanitizedDetails := redactAuditMap(details)
	if impersonatedBy != "" {
		if sanitizedDetails == nil {
			sanitizedDetails = make(map[string]any, 2)
		}
		sanitizedDetails["actor_id"] = actorID
		sanitizedDetails["impersonated_by"] = impersonatedBy
	}
	rec := &domain.AuditLog{
		OrgID:       orgID,
		ActorID:     actorID,
		Action:      action,
		Resource:    resource,
		ResourceID:  resourceID,
		Details:     sanitizedDetails,
		BeforeValue: redactAuditSnapshot(before),
		AfterValue:  redactAuditSnapshot(after),
	}
	logAuditPersistenceError(ctx, s.repo.RecordAuditLog(ctx, rec))
	if s.auditSIEMSink != nil && s.capabilities().AuditLogObserver == nil {
		logAuditPersistenceError(ctx, s.auditSIEMSink.Enqueue(rec))
	}
}
