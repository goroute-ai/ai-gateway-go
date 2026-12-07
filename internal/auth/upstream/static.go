package upstream

import (
	"context"
	"errors"
	"net/http"
	"strings"
)

// HasStaticAuthHeader reports whether headers contains at least one recognized
// authentication header with a non-empty value.
func HasStaticAuthHeader(headers map[string]string) bool {
	for k, v := range headers {
		if strings.TrimSpace(v) == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "authorization", "proxy-authorization", "x-api-key", "api-key", "x-auth-token", "x-access-token", "x-apikey", "x-token", "x-secret-key":
			return true
		}
	}
	return false
}

// NoAuthStrategy applies only optional non-authentication extra headers without
// claiming static credential enforcement (used for auth_type="none").
type NoAuthStrategy struct {
	Extra map[string]string `json:"-"` // Redacted from logs
}

// NewNoAuthStrategy creates an unauthenticated upstream strategy that forwards extra headers.
func NewNoAuthStrategy(extra map[string]string) *NoAuthStrategy {
	return &NoAuthStrategy{Extra: extra}
}

// Type returns "none".
func (s *NoAuthStrategy) Type() string {
	return "none"
}

// Apply attaches request-scoped extra headers first and configured static headers last
// so caller-supplied headers can never override server-configured static headers.
func (s *NoAuthStrategy) Apply(_ context.Context, req *http.Request, authCtx *AuthContext) error {
	if req == nil {
		return errors.New("upstream none auth: nil request")
	}
	if authCtx != nil {
		for k, v := range authCtx.ExtraHeaders {
			if hasHeaderKeyFold(s.Extra, k) {
				continue
			}
			req.Header.Set(k, v)
		}
	}
	for k, v := range s.Extra {
		req.Header.Set(k, v)
	}
	return nil
}

func hasHeaderKeyFold(headers map[string]string, target string) bool {
	for k := range headers {
		if strings.EqualFold(strings.TrimSpace(k), strings.TrimSpace(target)) {
			return true
		}
	}
	return false
}

// StaticStrategy applies pre-configured static tokens or headers (e.g. API keys or Bearer tokens).
type StaticStrategy struct {
	HeaderName  string            `json:"header_name"`
	HeaderValue string            `json:"-"` // Redacted from logs
	Extra       map[string]string `json:"-"` // Redacted from logs
}

// NewStaticStrategy creates a new StaticStrategy.
func NewStaticStrategy(headerName, headerValue string, extra map[string]string) *StaticStrategy {
	if headerName == "" {
		headerName = "Authorization"
	}
	return &StaticStrategy{
		HeaderName:  headerName,
		HeaderValue: headerValue,
		Extra:       extra,
	}
}

// Type returns the strategy identifier for static header authentication.
func (s *StaticStrategy) Type() string {
	return "static"
}

// Apply attaches the configured static credential and extra headers to req.
func (s *StaticStrategy) Apply(_ context.Context, req *http.Request, authCtx *AuthContext) error {
	if req == nil {
		return errors.New("upstream static auth: nil request")
	}

	val := strings.TrimSpace(s.HeaderValue)
	if val == "" && !HasStaticAuthHeader(s.Extra) {
		return errors.New("upstream static auth: empty credential and no static auth header configured")
	}

	// Apply allowlisted request-scoped extra headers FIRST, skipping any collision with
	// configured primary auth header or server-configured static headers.
	if authCtx != nil {
		for k, v := range authCtx.ExtraHeaders {
			if strings.EqualFold(strings.TrimSpace(k), strings.TrimSpace(s.HeaderName)) || hasHeaderKeyFold(s.Extra, k) {
				continue
			}
			req.Header.Set(k, v)
		}
	}

	// Apply server-configured static headers SECOND (skipping primary auth header when val != "").
	for k, v := range s.Extra {
		if val != "" && strings.EqualFold(strings.TrimSpace(k), strings.TrimSpace(s.HeaderName)) {
			continue
		}
		req.Header.Set(k, v)
	}

	// Apply primary server-configured credential LAST so it always wins.
	if val != "" {
		if strings.EqualFold(s.HeaderName, "Authorization") && !strings.HasPrefix(strings.ToLower(val), "bearer ") {
			val = "Bearer " + val
		}
		req.Header.Set(s.HeaderName, val)
	}

	return nil
}
