package logger

import (
	"fmt"
	"log/slog"

	"github.com/goroute-ai/ai-gateway-go/internal/redaction"
)

// ScrubSecrets masks recognized credential, secret, and PII patterns in s
// via the canonical internal/redaction scrubber.
func ScrubSecrets(s string) string {
	return redaction.ScrubSecrets(s)
}

// SanitizeURLForLog strips userinfo, query parameters, and fragments from a URL
// so only scheme://host/path is emitted in structured logs or error summaries.
func SanitizeURLForLog(raw string) string {
	return redaction.URL(raw)
}

// SanitizeError formats err for logs/telemetry after stripping URL userinfo and
// query parameters from any embedded *url.Error and scrubbing known secret/PII patterns.
func SanitizeError(err error) string {
	return redaction.ErrorDetail(err)
}

// scrubAttr is an slog.HandlerOptions.ReplaceAttr function that masks credentials and PII
// in string, error, and arbitrary slog.KindAny attributes while preserving safe non-secret metadata like key_prefix.
func scrubAttr(groups []string, a slog.Attr) slog.Attr {
	if len(groups) == 0 && a.Key == "key_prefix" {
		return a
	}
	switch a.Value.Kind() {
	case slog.KindString:
		if scrubbed := ScrubSecrets(a.Value.String()); scrubbed != a.Value.String() {
			return slog.String(a.Key, scrubbed)
		}
	case slog.KindAny:
		val := a.Value.Any()
		if val == nil {
			return a
		}
		var orig string
		switch v := val.(type) {
		case error:
			orig = SanitizeError(v)
			if orig != v.Error() {
				return slog.String(a.Key, orig)
			}
			return a
		case fmt.Stringer:
			orig = v.String()
		default:
			orig = fmt.Sprintf("%+v", v)
		}
		if scrubbed := ScrubSecrets(orig); scrubbed != orig {
			return slog.String(a.Key, scrubbed)
		}
	case slog.KindGroup:
		attrs := a.Value.Group()
		changed := false
		out := make([]slog.Attr, len(attrs))
		subGroups := make([]string, len(groups)+1)
		copy(subGroups, groups)
		subGroups[len(groups)] = a.Key
		for i, sub := range attrs {
			out[i] = scrubAttr(subGroups, sub)
			if !out[i].Equal(sub) {
				changed = true
			}
		}
		if changed {
			return slog.Attr{Key: a.Key, Value: slog.GroupValue(out...)}
		}
	}
	return a
}
