package redaction

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	redactedPlaceholder = "[REDACTED]"
	redactedURLSentinel = "[REDACTED_URL]"
)

var secretPattern = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+|\bBasic\s+[A-Za-z0-9+/=]{8,}|(?:[?&](?:key|api[_-]?key|token|access[_-]?token|secret|password|sig|signature|auth)=|(?:x-goog-api-key|x-api-key)\s*[:=]\s*)[^\s&"'<>]+|\bsk-gw-[A-Za-z0-9_-]+|\bsk-[A-Za-z0-9_-]{4,}|\bgsk_[A-Za-z0-9_-]{20,}|\bAQ\.[A-Za-z0-9._-]+|\bAIza[0-9A-Za-z_-]{20,}|\bAKIA[0-9A-Za-z]{8,}|\bgh[pousr]_[A-Za-z0-9_]{16,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bxox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b|\b(?:https?|postgres(?:ql)?|mysql|redis|rediss|mongodb(?:\+srv)?|amqp|amqps)://[^/\s@]+@`)

var (
	emailPattern = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	ssnPattern   = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
)

type prefixReplacement struct {
	prefix      string
	replacement string
	caseInsens  bool
}

var secretPrefixReplacements = []prefixReplacement{
	{prefix: "bearer", replacement: "Bearer " + redactedPlaceholder, caseInsens: true},
	{prefix: "basic", replacement: "Basic " + redactedPlaceholder, caseInsens: true},
	{prefix: "sk-gw-", replacement: "sk-gw-" + redactedPlaceholder, caseInsens: true},
	{prefix: "sk-", replacement: "sk-" + redactedPlaceholder, caseInsens: true},
	{prefix: "gsk_", replacement: "gsk_" + redactedPlaceholder, caseInsens: true},
	{prefix: "aq.", replacement: "AQ." + redactedPlaceholder, caseInsens: true},
	{prefix: "AIza", replacement: "AIza" + redactedPlaceholder},
	{prefix: "akia", replacement: "AKIA" + redactedPlaceholder, caseInsens: true},
	{prefix: "gh", replacement: "[REDACTED_GITHUB_TOKEN]"},
	{prefix: "github_pat_", replacement: "[REDACTED_GITHUB_TOKEN]"},
	{prefix: "xox", replacement: "[REDACTED_SLACK_TOKEN]"},
	{prefix: "-----BEGIN", replacement: "[REDACTED_PRIVATE_KEY]"},
	{prefix: "eyJ", replacement: "[REDACTED_JWT]"},
}

var sensitiveAuditKeys = map[string]struct{}{
	"raw_key": {}, "key_hash": {}, "key": {}, "master_key": {}, "new_master_key": {},
	"password": {}, "password_hash": {}, "password_sha1": {}, "auth_secret": {}, "auth_token": {},
	"token": {}, "secret": {}, "csrf_token": {}, "authorization": {}, "proxy-authorization": {},
	"x-api-key": {}, "x-goog-api-key": {}, "api_key": {}, "message": {}, "error": {},
	"error_message": {}, "reason": {}, "blocked_reason": {}, "prompt": {}, "content": {}, "text": {},
	"dek_nonce": {}, "data_nonce": {},
}

// ScrubSecrets masks recognized credential and PII patterns without changing safe metadata.
func ScrubSecrets(s string) string {
	if s == "" {
		return s
	}
	s = secretPattern.ReplaceAllStringFunc(s, scrubSecretMatch)
	s = emailPattern.ReplaceAllString(s, "[REDACTED_EMAIL]")
	return ssnPattern.ReplaceAllString(s, "[REDACTED_SSN]")
}

// ScrubString masks recognized credential and PII patterns in a free-form diagnostic string.
func ScrubString(s string) string {
	return ScrubSecrets(s)
}

func scrubSecretMatch(match string) string {
	lower := strings.ToLower(match)
	if strings.HasPrefix(lower, "?") || strings.HasPrefix(lower, "&") {
		if eq := strings.Index(match, "="); eq >= 0 {
			return match[:eq+1] + redactedPlaceholder
		}
		return redactedPlaceholder
	}
	if redacted, ok := scrubAPIKeyHeaderMatch(match, lower); ok {
		return redacted
	}
	for _, rule := range secretPrefixReplacements {
		target := match
		if rule.caseInsens {
			target = lower
		}
		if strings.HasPrefix(target, rule.prefix) {
			return rule.replacement
		}
	}
	if strings.Contains(match, "://") && strings.HasSuffix(match, "@") {
		return scrubURLUserinfoMatch(match)
	}
	return redactedPlaceholder
}

func scrubAPIKeyHeaderMatch(match, lower string) (string, bool) {
	for _, header := range []string{"x-goog-api-key", "x-api-key"} {
		if strings.HasPrefix(lower, header) {
			if strings.Contains(match, ":") {
				return header + ": " + redactedPlaceholder, true
			}
			return header + "=" + redactedPlaceholder, true
		}
	}
	return "", false
}

func scrubURLUserinfoMatch(match string) string {
	scheme, rest, ok := strings.Cut(match, "://")
	if !ok {
		return "[REDACTED_DSN]"
	}
	userinfo := strings.TrimSuffix(rest, "@")
	if user, _, hasColon := strings.Cut(userinfo, ":"); hasColon {
		return scheme + "://" + user + ":" + redactedPlaceholder + "@"
	}
	return scheme + "://" + redactedPlaceholder + "@"
}

// Map recursively removes or masks sensitive free-text fields and credentials in audit data.
func Map(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for key, value := range in {
		lower := strings.ToLower(strings.TrimSpace(key))
		if sensitiveAuditKey(lower) {
			out[key] = redactedPlaceholder
			continue
		}
		out[key] = auditValue(lower, value)
	}
	return out
}

func sensitiveAuditKey(key string) bool {
	if _, ok := sensitiveAuditKeys[key]; ok {
		return true
	}
	return strings.HasPrefix(key, "encrypted_") || strings.HasPrefix(key, "decrypted_")
}

func redactHeaderMap(value any) (any, bool) {
	switch headers := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(headers))
		for name := range headers {
			out[name] = redactedPlaceholder
		}
		return out, true
	case map[string]string:
		out := make(map[string]string, len(headers))
		for name := range headers {
			out[name] = redactedPlaceholder
		}
		return out, true
	default:
		return nil, false
	}
}

func auditValue(key string, value any) any {
	if key == "headers" || key == "static_headers" {
		if redacted, ok := redactHeaderMap(value); ok {
			return redacted
		}
	}
	switch v := value.(type) {
	case map[string]any:
		return Map(v)
	case map[string]string:
		return redactStringMap(key, v)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = auditValue(key, item)
		}
		return out
	case []string:
		out := make([]string, len(v))
		for i, item := range v {
			out[i] = ScrubSecrets(item)
		}
		return out
	case string:
		return ScrubSecrets(v)
	case error:
		return Error(v)
	default:
		return value
	}
}

func redactStringMap(parentKey string, in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, item := range in {
		if sensitiveAuditKey(strings.ToLower(strings.TrimSpace(k))) || parentKey == "headers" || parentKey == "static_headers" {
			out[k] = redactedPlaceholder
		} else {
			out[k] = ScrubSecrets(item)
		}
	}
	return out
}

// URL removes userinfo, query, and fragment data from a configured endpoint for diagnostics.
// Inputs without a valid scheme and host are replaced with "[REDACTED_URL]" so raw secrets
// cannot pass through unredacted.
func URL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return redactedURLSentinel
	}
	clean := url.URL{
		Scheme: parsed.Scheme,
		Host:   parsed.Host,
		Path:   parsed.Path,
	}
	return clean.String()
}

// ErrorDetail formats err after stripping URL userinfo/query parameters from any embedded
// *url.Error and scrubbing known secret and PII patterns while preserving the scrubbed inner cause.
func ErrorDetail(err error) string {
	if err == nil {
		return ""
	}
	if urlErr, ok := errors.AsType[*url.Error](err); ok && urlErr != nil {
		safeURL := URL(urlErr.URL)
		inner := ""
		if urlErr.Err != nil {
			inner = ScrubSecrets(urlErr.Err.Error())
		}
		return ScrubSecrets(fmt.Sprintf("%s %q: %s", urlErr.Op, safeURL, inner))
	}
	return ScrubSecrets(err.Error())
}

// Error returns a bounded (512-rune) sanitized diagnostic, preserving scrubbed inner causes
// while stripping URL credentials and query parameters from any embedded *url.Error.
func Error(err error) string {
	if err == nil {
		return ""
	}
	return truncate(ErrorDetail(err), 512)
}

func truncate(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxRunes]) + fmt.Sprintf("…[%d runes truncated]", len(runes)-maxRunes)
}
