package redaction

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

var secretPattern = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+|\bBasic\s+[A-Za-z0-9+/=]{8,}|(?:[?&]key=|x-goog-api-key\s*[:=]\s*)[^\s&"']+|\bsk-gw-[A-Za-z0-9_-]+|\bsk-[A-Za-z0-9_-]{4,}|\bAQ\.[A-Za-z0-9._-]+|\bAIza[0-9A-Za-z_-]{20,}|\bAKIA[0-9A-Za-z]{8,}|\bgh[pousr]_[A-Za-z0-9_]{16,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bxox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b|\b(?:postgres(?:ql)?|mysql|redis|rediss|mongodb(?:\+srv)?|amqp|amqps)://[^:\s/@]+:[^@\s]+@`)

var (
	emailPattern = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	ssnPattern   = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
)

// ScrubSecrets masks recognized credential and PII patterns without changing safe metadata.
func ScrubSecrets(s string) string {
	if s == "" {
		return s
	}
	s = secretPattern.ReplaceAllStringFunc(s, func(match string) string {
		lower := strings.ToLower(match)
		switch {
		case strings.HasPrefix(lower, "bearer"):
			return "Bearer [REDACTED]"
		case strings.HasPrefix(lower, "basic"):
			return "Basic [REDACTED]"
		case strings.HasPrefix(lower, "?key="):
			return "?key=[REDACTED]"
		case strings.HasPrefix(lower, "&key="):
			return "&key=[REDACTED]"
		case strings.HasPrefix(lower, "x-goog-api-key"):
			if strings.Contains(match, ":") {
				return "x-goog-api-key: [REDACTED]"
			}
			return "x-goog-api-key=[REDACTED]"
		case strings.HasPrefix(lower, "sk-gw-"):
			return "sk-gw-[REDACTED]"
		case strings.HasPrefix(lower, "sk-"):
			return "sk-[REDACTED]"
		case strings.HasPrefix(lower, "aq."):
			return "AQ.[REDACTED]"
		case strings.HasPrefix(match, "AIza"):
			return "AIza[REDACTED]"
		case strings.HasPrefix(strings.ToUpper(match), "AKIA"):
			return "AKIA[REDACTED]"
		case strings.HasPrefix(match, "gh") || strings.HasPrefix(match, "github_pat_"):
			return "[REDACTED_GITHUB_TOKEN]"
		case strings.HasPrefix(match, "xox"):
			return "[REDACTED_SLACK_TOKEN]"
		case strings.HasPrefix(match, "-----BEGIN"):
			return "[REDACTED_PRIVATE_KEY]"
		case strings.HasPrefix(match, "eyJ"):
			return "[REDACTED_JWT]"
		case strings.Contains(match, "://") && strings.HasSuffix(match, "@"):
			if idx := strings.Index(match, "://"); idx >= 0 {
				rest := match[idx+3:]
				if colon := strings.Index(rest, ":"); colon >= 0 {
					return match[:idx+3] + rest[:colon] + ":[REDACTED]@"
				}
			}
			return "[REDACTED_DSN]"
		default:
			return "[REDACTED]"
		}
	})
	s = emailPattern.ReplaceAllString(s, "[REDACTED_EMAIL]")
	return ssnPattern.ReplaceAllString(s, "[REDACTED_SSN]")
}

// Map recursively removes or masks sensitive free-text fields and credentials in audit data.
func Map(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for key, value := range in {
		lower := strings.ToLower(strings.TrimSpace(key))
		switch {
		case sensitiveAuditKey(lower):
			out[key] = "[REDACTED]"
		default:
			out[key] = auditValue(lower, value)
		}
	}
	return out
}

func sensitiveAuditKey(key string) bool {
	return key == "raw_key" || key == "key_hash" || key == "key" || key == "master_key" || key == "new_master_key" ||
		key == "password" || key == "password_hash" || key == "password_sha1" || key == "auth_secret" || key == "auth_token" ||
		key == "token" || key == "secret" || key == "csrf_token" || key == "authorization" || key == "proxy-authorization" ||
		key == "x-api-key" || key == "x-goog-api-key" || key == "api_key" || key == "message" || key == "error" ||
		key == "error_message" || key == "reason" || key == "blocked_reason" || key == "prompt" || key == "content" || key == "text" ||
		strings.HasPrefix(key, "encrypted_") || key == "dek_nonce" || key == "data_nonce" || strings.HasPrefix(key, "decrypted_")
}

func auditValue(key string, value any) any {
	if key == "headers" || key == "static_headers" {
		switch headers := value.(type) {
		case map[string]any:
			out := make(map[string]any, len(headers))
			for name := range headers {
				out[name] = "[REDACTED]"
			}
			return out
		case map[string]string:
			out := make(map[string]string, len(headers))
			for name := range headers {
				out[name] = "[REDACTED]"
			}
			return out
		}
	}
	switch v := value.(type) {
	case map[string]any:
		return Map(v)
	case map[string]string:
		out := make(map[string]string, len(v))
		for k, item := range v {
			if sensitiveAuditKey(strings.ToLower(strings.TrimSpace(k))) || key == "headers" || key == "static_headers" {
				out[k] = "[REDACTED]"
			} else {
				out[k] = ScrubSecrets(item)
			}
		}
		return out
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

// URL removes userinfo, query, and fragment data from a configured endpoint for diagnostics.
func URL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "[INVALID_URL]"
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	return parsed.String()
}

// Error returns a bounded sanitized diagnostic, with special handling for wrapped URL errors.
func Error(err error) string {
	if err == nil {
		return ""
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		message := strings.TrimSpace(strings.Join([]string{urlErr.Op, URL(urlErr.URL)}, " "))
		return truncate(message+": request failed", 512)
	}
	return truncate(ScrubSecrets(err.Error()), 512)
}

func truncate(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	return string(runes[:max]) + fmt.Sprintf("…[%d runes truncated]", len(runes)-max)
}
