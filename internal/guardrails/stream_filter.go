package guardrails

import (
	"context"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
)

const (
	defaultStreamOverlapBytes = 128
	maxStreamBufferBytes      = 4096
)

var streamRedactPatterns = []*regexp.Regexp{
	reEmail,
	reSSN,
	reCard,
	rePhone,
	reIPv4,
	reSecret,
}

// StreamRedactor applies bounded rolling-overlap output guardrails (PII, secrets,
// blocked keywords, blocked regex patterns, and toxicity) across streamed SSE
// text chunks, ensuring split tokens/patterns are buffered until complete and
// flushed with end-of-stream boundary handling.
type StreamRedactor struct {
	pol                     *domain.GuardrailPolicy
	compiledBlockedPatterns []*regexp.Regexp
	buf                     string
	overlapBytes            int
	maxBufBytes             int
	loggingOnly             bool
	redacted                bool
	blocked                 bool
	outcome                 CheckOutcome
	err                     error
}

// NewStreamRedactor returns a StreamRedactor when any output guardrail policy is
// active, or nil when streaming inspection is not needed.
func NewStreamRedactor(pol *domain.GuardrailPolicy) *StreamRedactor {
	pol = normalizeGuardrailPolicy(pol)
	if !hasActiveOutputPolicy(pol) {
		return nil
	}
	overlap := computeStreamHoldback(pol)
	maxBuf := maxStreamBufferBytes
	if overlap*2 > maxBuf {
		maxBuf = overlap * 2
	}
	return &StreamRedactor{
		pol:                     pol,
		compiledBlockedPatterns: compileStreamBlockedPatterns(pol),
		overlapBytes:            overlap,
		maxBufBytes:             maxBuf,
		loggingOnly:             pol.EffectiveMode() == domain.GuardrailModeLoggingOnly,
	}
}

func compileStreamBlockedPatterns(pol *domain.GuardrailPolicy) []*regexp.Regexp {
	if pol == nil || len(pol.BlockedPatterns) == 0 {
		return nil
	}
	compiled := make([]*regexp.Regexp, 0, len(pol.BlockedPatterns))
	for _, raw := range pol.BlockedPatterns {
		pat := strings.TrimSpace(raw)
		if pat == "" {
			continue
		}
		if re, err := regexp.Compile(pat); err == nil {
			compiled = append(compiled, re)
		}
	}
	return compiled
}

// NewStreamRedactorWithOverlap constructs a StreamRedactor with an explicit
// bounded overlap window (primarily for testing split-chunk boundaries).
func NewStreamRedactorWithOverlap(overlapBytes int) *StreamRedactor {
	if overlapBytes <= 0 {
		overlapBytes = defaultStreamOverlapBytes
	}
	maxBuf := maxStreamBufferBytes
	if overlapBytes*2 > maxBuf {
		maxBuf = overlapBytes * 2
	}
	return &StreamRedactor{
		pol: &domain.GuardrailPolicy{
			Mode:                  domain.GuardrailModeEnforce,
			RedactOutputPII:       true,
			EnablePIIDetection:    true,
			PIIAction:             domain.GuardrailActionRedact,
			EnableSecretDetection: true,
			SecretAction:          domain.GuardrailActionRedact,
		},
		overlapBytes: overlapBytes,
		maxBufBytes:  maxBuf,
	}
}

func hasActiveOutputPolicy(pol *domain.GuardrailPolicy) bool {
	if pol == nil {
		return false
	}
	return pol.RedactOutputPII ||
		pol.EnablePIIDetection ||
		pol.EnableSecretDetection ||
		len(pol.BlockedKeywords) > 0 ||
		len(pol.BlockedPatterns) > 0 ||
		pol.EnableToxicityFilter
}

func computeStreamHoldback(pol *domain.GuardrailPolicy) int {
	longest := defaultStreamOverlapBytes
	if pol == nil {
		return longest
	}
	for _, kw := range pol.BlockedKeywords {
		if n := len(strings.TrimSpace(kw)); n > longest {
			longest = n
		}
	}
	for _, pat := range pol.BlockedPatterns {
		trimmed := strings.TrimSpace(pat)
		if trimmed == "" {
			continue
		}
		candidate := min(max(len(trimmed)*2, 256), maxStreamBufferBytes/2)
		if candidate > longest {
			longest = candidate
		}
	}
	if n := longestToxicityPatternLen(pol); n > longest {
		longest = n
	}
	if longest > maxStreamBufferBytes/2 {
		longest = maxStreamBufferBytes / 2
	}
	return longest
}

// Process ingests a streamed text chunk and returns the safe, processed prefix
// ready to emit downstream, holding back at most a bounded trailing overlap.
func (r *StreamRedactor) Process(chunk string) string {
	out, _ := r.ProcessContext(context.Background(), chunk)
	return out
}

// ProcessContext ingests a streamed text chunk under ctx, evaluating local output policies
// and returning the safe prefix or a blocking error.
func (r *StreamRedactor) ProcessContext(_ context.Context, chunk string) (string, error) {
	if r == nil || chunk == "" {
		return chunk, nil
	}
	if r.blocked && !r.loggingOnly {
		return "", r.err
	}

	r.buf += chunk
	if len(r.buf) <= r.overlapBytes {
		if r.loggingOnly {
			return chunk, nil
		}
		return "", nil
	}

	emitEnd, failClosedReason := r.computeEmitEnd()
	if failClosedReason != "" {
		r.recordFailClosedCap(failClosedReason)
		if r.loggingOnly {
			if len(r.buf) > r.overlapBytes {
				keepStart := len(r.buf) - r.overlapBytes
				for keepStart < len(r.buf) && !utf8.RuneStart(r.buf[keepStart]) {
					keepStart++
				}
				r.buf = r.buf[keepStart:]
			}
			return chunk, nil
		}
		return "", r.err
	}
	if emitEnd <= 0 {
		if r.loggingOnly {
			return chunk, nil
		}
		return "", nil
	}

	prefix := r.buf[:emitEnd]
	r.buf = r.buf[emitEnd:]
	processed := r.evaluateSegment(prefix)
	if r.loggingOnly {
		return chunk, nil
	}
	if r.blocked {
		return "", r.err
	}
	return processed, nil
}

// Flush evaluates and returns any remaining buffered text at stream end.
func (r *StreamRedactor) Flush() string {
	out, _ := r.FlushContext(context.Background())
	return out
}

// FlushContext evaluates and returns any remaining buffered text at stream end.
func (r *StreamRedactor) FlushContext(_ context.Context) (string, error) {
	if r == nil {
		return "", nil
	}

	var tailOut string
	if r.loggingOnly {
		if r.buf != "" {
			r.evaluateSegment(r.buf)
			r.buf = ""
		}
	} else if r.blocked {
		r.buf = ""
		r.logAuditOutcome()
		return "", r.err
	} else if r.buf != "" {
		tail := r.buf
		r.buf = ""
		tailOut = r.evaluateSegment(tail)
		if r.blocked {
			r.logAuditOutcome()
			return "", r.err
		}
	}

	r.logAuditOutcome()
	if r.loggingOnly || r.blocked {
		return "", r.err
	}
	return tailOut, nil
}

// Err returns any blocking error recorded during streaming.
func (r *StreamRedactor) Err() error {
	if r == nil {
		return nil
	}
	return r.err
}

// Redacted reports whether any streamed content was modified by the redactor.
func (r *StreamRedactor) Redacted() bool {
	return r != nil && r.redacted
}

// Blocked reports whether the stream was blocked by an output guardrail policy.
func (r *StreamRedactor) Blocked() bool {
	return r != nil && r.blocked
}

// Violations returns a copy of all guardrail violations recorded during streaming.
func (r *StreamRedactor) Violations() []string {
	if r == nil || len(r.outcome.Violations) == 0 {
		return nil
	}
	out := make([]string, len(r.outcome.Violations))
	copy(out, r.outcome.Violations)
	return out
}

// Outcome returns a snapshot of the CheckOutcome accumulated across the stream.
func (r *StreamRedactor) Outcome() CheckOutcome {
	if r == nil {
		return CheckOutcome{}
	}
	out := r.outcome
	if len(r.outcome.Violations) > 0 {
		out.Violations = append([]string(nil), r.outcome.Violations...)
	}
	return out
}

func (r *StreamRedactor) recordFailClosedCap(reason string) {
	r.outcome.Violations = append(r.outcome.Violations, reason)
	if r.loggingOnly {
		r.outcome.AppliedAction = domain.PromoteGuardrailAction(r.outcome.AppliedAction, domain.GuardrailActionAudit)
		return
	}
	r.outcome.AppliedAction = domain.PromoteGuardrailAction(r.outcome.AppliedAction, domain.GuardrailActionBlock)
	r.blocked = true
	r.buf = ""
	r.err = &domain.GatewayError{
		StatusCode: http.StatusBadGateway,
		Type:       domain.ErrorTypeServer,
		Code:       "guardrail_blocked",
		Message:    "Output stream blocked: content exceeded guardrail holdback buffer without closing sensitive pattern (" + reason + ")",
	}
}

func (r *StreamRedactor) hasUnclosedPEM() (int, bool) {
	if beginIdx := strings.LastIndex(r.buf, "-----BEGIN "); beginIdx >= 0 && !strings.Contains(r.buf[beginIdx:], "-----END ") {
		return beginIdx, true
	}
	return -1, false
}

func (r *StreamRedactor) hasUnbrokenTokenSpan() bool {
	if len(r.buf) == 0 {
		return false
	}
	for i := range len(r.buf) {
		if !isTokenByte(r.buf[i]) {
			return false
		}
	}
	return true
}

func (r *StreamRedactor) adjustForPEMAndTokens(emitEnd int) (int, string) {
	atCap := len(r.buf) >= r.maxBufBytes
	secretActive := r.pol != nil && (r.pol.EnableSecretDetection || r.pol.RedactOutputPII)
	if beginIdx, unclosedPEM := r.hasUnclosedPEM(); unclosedPEM {
		if atCap && secretActive {
			return 0, "unclosed_pem_exceeded_buffer"
		}
		if beginIdx < emitEnd {
			emitEnd = beginIdx
		}
	}
	// Never split inside an active token. If the entire buffer is a single
	// unbroken token at or above maxBufBytes under an active secret/regex
	// policy, fail closed instead of emitting an uninspected prefix.
	for emitEnd > 0 && isTokenByte(r.buf[emitEnd-1]) && isTokenByte(r.buf[emitEnd]) {
		emitEnd--
	}
	if atCap && emitEnd == 0 && (secretActive || len(r.compiledBlockedPatterns) > 0) && r.hasUnbrokenTokenSpan() {
		return 0, "unbounded_token_exceeded_buffer"
	}
	return emitEnd, ""
}

func (r *StreamRedactor) computeEmitEnd() (int, string) {
	emitEnd := len(r.buf) - r.overlapBytes
	for emitEnd > 0 && !utf8.RuneStart(r.buf[emitEnd]) {
		emitEnd--
	}

	var failReason string
	emitEnd, failReason = r.adjustForPEMAndTokens(emitEnd)
	if failReason != "" {
		return 0, failReason
	}

	emitEnd = adjustEmitEndForPatterns(r.buf, emitEnd, r.maxBufBytes, streamRedactPatterns)
	var straddleCap bool
	emitEnd, straddleCap = adjustEmitEndForBlockedPatterns(r.buf, emitEnd, r.maxBufBytes, r.compiledBlockedPatterns)
	if straddleCap {
		return 0, "blocked_pattern_exceeded_buffer"
	}
	emitEnd = r.adjustEmitEndForKeywords(emitEnd)

	for emitEnd < len(r.buf) && !utf8.RuneStart(r.buf[emitEnd]) {
		emitEnd++
	}

	return emitEnd, ""
}

func adjustEmitEndForPatterns(buf string, emitEnd, maxBufBytes int, patterns []*regexp.Regexp) int {
	for _, re := range patterns {
		for _, m := range re.FindAllStringIndex(buf, -1) {
			start, end := m[0], m[1]
			if start >= emitEnd || end <= emitEnd {
				continue
			}
			if end == len(buf) && len(buf) < maxBufBytes {
				emitEnd = min(emitEnd, start)
			} else if end > emitEnd {
				emitEnd = end
			}
		}
	}
	return emitEnd
}

func adjustEmitEndForBlockedPatterns(buf string, emitEnd, maxBufBytes int, patterns []*regexp.Regexp) (int, bool) {
	atCap := len(buf) >= maxBufBytes
	for _, re := range patterns {
		for _, m := range re.FindAllStringIndex(buf, -1) {
			start, end := m[0], m[1]
			if start >= emitEnd || end <= emitEnd {
				continue
			}
			if end == len(buf) {
				if atCap {
					return 0, true
				}
				emitEnd = min(emitEnd, start)
			} else if end > emitEnd {
				emitEnd = end
			}
		}
	}
	return emitEnd, false
}

func (r *StreamRedactor) adjustEmitEndForKeywords(emitEnd int) int {
	if r.pol == nil || len(r.pol.BlockedKeywords) == 0 {
		return emitEnd
	}
	lowerBuf := strings.ToLower(r.buf)
	if len(lowerBuf) != len(r.buf) {
		return emitEnd
	}
	for _, kw := range r.pol.BlockedKeywords {
		kwLower := strings.ToLower(strings.TrimSpace(kw))
		if kwLower == "" {
			continue
		}
		searchFrom := 0
		for searchFrom < len(lowerBuf) {
			idx := strings.Index(lowerBuf[searchFrom:], kwLower)
			if idx < 0 {
				break
			}
			start := searchFrom + idx
			end := start + len(kwLower)
			if start < emitEnd && end > emitEnd {
				if end == len(r.buf) && len(r.buf) < r.maxBufBytes {
					emitEnd = start
				} else if end > emitEnd {
					emitEnd = end
				}
			}
			searchFrom = end
		}
	}
	return emitEnd
}

func (r *StreamRedactor) evaluateSegment(segment string) string {
	if segment == "" {
		return segment
	}
	pol := r.pol
	if pol == nil {
		pol = &domain.GuardrailPolicy{RedactOutputPII: true}
	}

	segOutcome := &CheckOutcome{}
	text := segment

	if err := evaluateLocalOutputField(pol, r.loggingOnly, true, &text, segOutcome); err != nil {
		r.mergeOutcome(segOutcome)
		if !r.loggingOnly {
			r.blocked = true
			r.err = err
			return ""
		}
	}
	r.mergeOutcome(segOutcome)

	if r.loggingOnly {
		return segment
	}
	if text != segment {
		r.redacted = true
	}
	return text
}

func (r *StreamRedactor) mergeOutcome(sub *CheckOutcome) {
	if sub == nil {
		return
	}
	r.outcome.Violations = append(r.outcome.Violations, sub.Violations...)
	if sub.AppliedAction != "" {
		r.outcome.AppliedAction = domain.PromoteGuardrailAction(r.outcome.AppliedAction, sub.AppliedAction)
	}
	if sub.Redacted && !r.loggingOnly {
		r.outcome.Redacted = true
	}
	if sub.RiskScore > r.outcome.RiskScore {
		r.outcome.RiskScore = sub.RiskScore
	}
}

func (r *StreamRedactor) logAuditOutcome() {
	if len(r.outcome.Violations) == 0 {
		return
	}
	orgID := ""
	mode := domain.GuardrailModeEnforce
	if r.pol != nil {
		orgID = r.pol.OrgID
		mode = r.pol.EffectiveMode()
	}
	logger.WarnContext(context.Background(), "Stream guardrail violations detected",
		slog.String("component", "guardrails"),
		slog.String("org_id", orgID),
		slog.String("mode", string(mode)),
		slog.String("applied_action", string(r.outcome.AppliedAction)),
		slog.Bool("redacted", r.redacted),
		slog.Bool("blocked", r.blocked),
		slog.Any("violations", r.outcome.Violations),
	)
}

func isTokenByte(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z',
		b >= 'A' && b <= 'Z',
		b >= '0' && b <= '9':
		return true
	case b == '.', b == '_', b == '%', b == '+', b == '-', b == '@':
		return true
	default:
		return false
	}
}
