package mcp

import (
	"fmt"
	"net/http"
	"net/textproto"
	"strings"
)

func containsHeaderControlChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

// SanitizeUpstreamResponseHeaders returns a strict allowlisted copy of upstream MCP
// HTTP response headers containing only safe MCP protocol headers (Mcp-Session-Id and
// Mcp-Protocol-Version). All other upstream headers (including Set-Cookie, Access-Control-*,
// Location, Clear-Site-Data, and spoofed X-Gateway-*) are dropped.
func SanitizeUpstreamResponseHeaders(src http.Header) http.Header {
	if len(src) == 0 {
		return nil
	}
	var out http.Header
	for _, key := range []string{"Mcp-Session-Id", "Mcp-Protocol-Version"} {
		val := strings.TrimSpace(src.Get(key))
		if val == "" || containsHeaderControlChars(val) {
			continue
		}
		if out == nil {
			out = make(http.Header)
		}
		out.Set(key, val)
	}
	return out
}

// IsForbiddenClientMCPHeader reports whether header name is prohibited from caller-supplied
// x-mcp-{slug}-{header} forwarding (authentication, hop-by-hop framing, identity, and gateway/MCP protocol headers).
func IsForbiddenClientMCPHeader(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || containsHeaderControlChars(trimmed) {
		return true
	}
	for _, r := range trimmed {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return true
	}
	lower := strings.ToLower(trimmed)
	switch lower {
	case "authorization",
		"proxy-authorization",
		"cookie",
		"host",
		"transfer-encoding",
		"connection",
		"keep-alive",
		"te",
		"trailer",
		"upgrade",
		"x-api-key",
		"api-key",
		"x-auth-token",
		"x-access-token",
		"x-real-ip",
		"true-client-ip",
		"x-end-user-token",
		"traceparent",
		"tracestate",
		"mcp-session-id",
		"mcp-protocol-version":
		return true
	}
	for _, prefix := range []string{
		"content-",
		"x-forwarded-",
		"x-original-",
		"x-goroute-",
		"x-gateway-",
		"x-mcp-debug-",
		"mcp-",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// ValidateAndNormalizeAllowedClientHeaders validates, canonicalizes, and deduplicates
// per-server allowed_client_headers entries, rejecting forbidden or malformed header names.
func ValidateAndNormalizeAllowedClientHeaders(headers []string) ([]string, error) {
	if len(headers) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]struct{}, len(headers))
	out := make([]string, 0, len(headers))
	for _, raw := range headers {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if IsForbiddenClientMCPHeader(trimmed) {
			return nil, fmt.Errorf("allowed_client_headers entry %q is forbidden or invalid", raw)
		}
		canon := textproto.CanonicalMIMEHeaderKey(trimmed)
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
	}
	return out, nil
}
