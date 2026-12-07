package server

import (
	"crypto/subtle"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
)

const ssoStateCookieName = "goroute_sso_state"

type cliStartRequest struct {
	Provider   string `json:"provider,omitempty"`
	ClientName string `json:"client_name,omitempty"`
}

type cliRevokeRequest struct {
	KeyID string `json:"key_id,omitempty"`
}

type cliApprovalSessionResponse struct {
	Status       string       `json:"status"`
	Provider     string       `json:"provider"`
	CLILoginID   string       `json:"cli_login_id"`
	CLIStatus    string       `json:"cli_status"`
	Token        string       `json:"token"`
	SessionToken string       `json:"session_token"`
	CSRFToken    string       `json:"csrf_token"`
	ExpiresAt    string       `json:"expires_at"`
	ApprovalURL  string       `json:"approval_url"`
	User         *domain.User `json:"user"`
}

func extractRawSessionToken(r *http.Request) string {
	if r == nil {
		return ""
	}
	if c, err := r.Cookie(auth.SessionCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		return strings.TrimSpace(c.Value)
	}
	if h := strings.TrimSpace(r.Header.Get("X-Session-Token")); h != "" {
		return h
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		tok := strings.TrimSpace(authz[7:])
		if auth.IsSessionTokenAudience(tok) {
			return tok
		}
	}
	return ""
}

func (s *GatewayServer) requestBaseURL(r *http.Request) string {
	if s != nil && s.cfg != nil && strings.TrimSpace(s.cfg.Server.PublicBaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(s.cfg.Server.PublicBaseURL), "/")
	}
	if r == nil {
		return ""
	}
	parsedHost, err := parseStrictHostHeader(r.Host)
	if err != nil {
		return ""
	}
	scheme := schemeHTTP
	if r.TLS != nil {
		scheme = schemeHTTPS
	} else if isFromTrustedProxy(r.Context()) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), schemeHTTPS) {
		scheme = schemeHTTPS
	}
	if s != nil && s.cfg != nil && len(s.cfg.Server.AllowedHosts) > 0 {
		if !hostMatchesAllowlist(parsedHost, scheme, s.cfg.Server.AllowedHosts) {
			return ""
		}
	} else if s != nil && s.cfg != nil && s.cfg.IsNonDevEnvironment() {
		return ""
	}
	return scheme + "://" + strings.ToLower(strings.TrimSpace(r.Host))
}

func acceptsJSONResponse(r *http.Request) bool {
	if r == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "json") {
		return true
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json")
}

func prefersHTMLRedirect(r *http.Request) bool {
	if r == nil || acceptsJSONResponse(r) {
		return false
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
}

func writeSSOError(w http.ResponseWriter, err error) {
	if ssoErr, ok := errors.AsType[*auth.SSOError](err); ok && ssoErr != nil {
		if ssoErr.RetryAfter > 0 {
			secs := max(int(math.Ceil(ssoErr.RetryAfter.Seconds())), 1)
			w.Header().Set("Retry-After", strconv.Itoa(secs))
		}
		httpx.WriteHTTPError(w, ssoErr.GatewayError())
		return
	}
	httpx.WriteHTTPError(w, err)
}

func writeSSOCallbackError(w http.ResponseWriter, r *http.Request, redirectAfter, errCode string, err error) {
	if prefersHTMLRedirect(r) {
		//nolint:gosec // BuildUICallbackErrorRedirect strictly enforces a relative /ui path with no scheme or host
		http.Redirect(w, r, auth.BuildUICallbackErrorRedirect(redirectAfter, errCode), http.StatusFound)
		return
	}
	writeSSOError(w, err)
}

func setSSOStateCookie(w http.ResponseWriter, state string) {
	http.SetCookie(w, &http.Cookie{
		Name:     ssoStateCookieName,
		Value:    auth.SSOStateBindingDigest(state),
		Path:     "/auth/sso",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

func clearSSOStateCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     ssoStateCookieName,
		Value:    "",
		Path:     "/auth/sso",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *GatewayServer) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	op := auth.OperatorFromContext(r.Context())
	endSessionURL, err := s.ssoService().Logout(
		r.Context(),
		extractRawSessionToken(r),
		r.URL.Query().Get(adminFieldProvider),
		s.requestBaseURL(r),
		op,
	)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	auth.ClearSessionCookie(w)

	resp := map[string]any{adminFieldStatus: "logged_out"}
	if endSessionURL != "" {
		resp["end_session_url"] = endSessionURL
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *GatewayServer) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	op := auth.OperatorFromContext(r.Context())
	if op == nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       errCodeUnauthenticated,
			Message:    "Authentication is required",
		})
		return
	}
	resp := map[string]any{"operator": op}
	if op.CSRFToken != "" {
		resp["csrf_token"] = op.CSRFToken
	}
	if user := s.ssoService().CurrentUser(r.Context(), op); user != nil {
		resp[adminFieldUser] = user
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *GatewayServer) handleAuthSSOProviders(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"providers": s.ssoService().ListProviders(),
	})
}

func (s *GatewayServer) handleAuthSSOLogin(w http.ResponseWriter, r *http.Request) {
	authURL, state, err := s.ssoService().StartSSOLogin(
		r.Context(),
		chi.URLParam(r, adminFieldProvider),
		r.URL.Query().Get("redirect_after"),
		r.URL.Query().Get("cli_login_id"),
		s.requestBaseURL(r),
	)
	if err != nil {
		writeSSOError(w, err)
		return
	}

	setSSOStateCookie(w, state)
	if acceptsJSONResponse(r) {
		writeJSON(w, http.StatusOK, map[string]any{
			"authorization_url": authURL,
			"state":             state,
		})
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *GatewayServer) handleAuthSSOCallback(w http.ResponseWriter, r *http.Request) {
	if s.ssoMgr == nil || s.ssoStateStore == nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       "sso_unavailable",
			Message:    "SSO authentication is not initialized",
		})
		return
	}

	providerID := strings.TrimSpace(chi.URLParam(r, adminFieldProvider))
	if idpErr := strings.TrimSpace(r.URL.Query().Get("error")); idpErr != "" {
		mappedCode := auth.MapIDPErrorCode(idpErr)
		logger.WarnContext(
			r.Context(),
			"OIDC callback returned provider error",
			slog.String("component", "sso"),
			slog.String(adminFieldProvider, auth.SanitizeLogString(providerID, 64)),
			slog.String("idp_error", auth.SanitizeLogString(idpErr, 64)),
			slog.String("idp_error_description", auth.SanitizeLogString(r.URL.Query().Get("error_description"), 256)),
		)
		writeSSOCallbackError(w, r, "", mappedCode, &domain.GatewayError{
			StatusCode:  http.StatusUnauthorized,
			Type:        domain.ErrorTypeAuthentication,
			Code:        "sso_provider_error",
			Message:     "SSO provider rejected the authentication request (" + mappedCode + ")",
			AuthFailure: true,
		})
		return
	}

	code := strings.TrimSpace(r.URL.Query().Get("code"))
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	if code == "" || state == "" {
		writeSSOCallbackError(w, r, "", "missing_sso_params", &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_sso_params",
			Message:    "code and state query parameters are required",
		})
		return
	}

	stateCookie, cookieErr := r.Cookie(ssoStateCookieName)
	expectedBinding := auth.SSOStateBindingDigest(state)
	if cookieErr != nil || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(stateCookie.Value)), []byte(expectedBinding)) != 1 {
		writeSSOCallbackError(w, r, "", "invalid_sso_state_binding", &domain.GatewayError{
			StatusCode:  http.StatusUnauthorized,
			Type:        domain.ErrorTypeAuthentication,
			Code:        "invalid_sso_state_binding",
			Message:     "SSO callback is not bound to the browser session that initiated login",
			AuthFailure: true,
		})
		return
	}
	clearSSOStateCookie(w)

	outcome, err := s.ssoService().CompleteSSOCallback(r.Context(), auth.SSOCallbackInput{
		ProviderID: providerID,
		Code:       code,
		State:      state,
	})
	if err != nil {
		if cbErr, ok := errors.AsType[*auth.SSOCallbackError](err); ok && cbErr != nil {
			writeSSOCallbackError(w, r, cbErr.RedirectAfter, cbErr.ErrCode, cbErr.Err)
			return
		}
		httpx.WriteHTTPError(w, err)
		return
	}

	writeSSOCallbackSuccess(w, r, outcome)
}

func writeSSOCallbackSuccess(w http.ResponseWriter, r *http.Request, outcome *auth.SSOCallbackOutcome) {
	auth.SetSessionCookie(w, outcome.Token, outcome.ExpiresAt)
	if outcome.RedirectAfter != "" {
		http.Redirect(w, r, outcome.RedirectAfter, http.StatusFound)
		return
	}
	if outcome.IsCLIApproval {
		writeJSON(w, http.StatusOK, cliApprovalSessionResponse{
			Status:       "cli_approval_required",
			Provider:     outcome.ProviderID,
			CLILoginID:   outcome.CLILoginID,
			CLIStatus:    "pending_approval",
			Token:        outcome.Token,
			SessionToken: outcome.Token,
			CSRFToken:    outcome.CSRFToken,
			ExpiresAt:    outcome.ExpiresAt.UTC().Format(time.RFC3339),
			ApprovalURL:  "/ui/cli?login_id=" + url.QueryEscape(outcome.CLILoginID),
			User:         outcome.User,
		})
		return
	}
	resp := map[string]any{
		"token":            outcome.Token,
		"session_token":    outcome.Token,
		"csrf_token":       outcome.CSRFToken,
		"expires_at":       outcome.ExpiresAt.UTC().Format(time.RFC3339),
		adminFieldProvider: outcome.ProviderID,
		"operator":         *outcome.Operator,
		adminFieldUser:     outcome.User,
	}
	if outcome.CLILoginID != "" {
		resp["cli_login_id"] = outcome.CLILoginID
		resp["cli_status"] = "pending_approval"
		resp["approval_url"] = "/ui/cli?login_id=" + url.QueryEscape(outcome.CLILoginID)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *GatewayServer) handleAuthCLIStart(w http.ResponseWriter, r *http.Request) {
	var req cliStartRequest
	if r.Body != nil {
		if err := decodeOptionalSingleJSONValue(io.LimitReader(r.Body, 64<<10), &req); err != nil {
			httpx.WriteHTTPError(w, &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_request",
				Message:    err.Error(),
			})
			return
		}
	}
	res, err := s.ssoService().StartCLILogin(r.Context(), req.Provider, s.requestBaseURL(r))
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"login_id":         res.LoginID,
		"user_code":        res.UserCode,
		"verification_url": res.VerificationURL,
		"expires_in":       res.ExpiresIn,
		"interval":         res.Interval,
	})
}

func (s *GatewayServer) handleAuthCLIComplete(w http.ResponseWriter, r *http.Request) {
	var req auth.CLICompleteInput
	if r.Body != nil {
		if err := decodeOptionalSingleJSONValue(io.LimitReader(r.Body, 64<<10), &req); err != nil {
			httpx.WriteHTTPError(w, &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_request",
				Message:    err.Error(),
			})
			return
		}
	}
	completed, err := s.ssoService().CompleteCLILogin(
		r.Context(),
		auth.OperatorFromContext(r.Context()),
		strings.TrimSpace(chi.URLParam(r, "login_id")),
		req,
	)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		adminFieldStatus: adminStatusCompleted,
		"login_id":       completed.LoginID,
		"org_id":         completed.OrgID,
		adminFieldTeamID: completed.TeamID,
		"key_id":         completed.KeyID,
		"key_prefix":     completed.KeyPrefix,
	})
}

// handleAuthCLIRevoke allows any active virtual API key (including developer/llm_api keys minted via
// CLI login) to revoke strictly itself without requiring Control Plane /admin/v1/* privileges.
func (s *GatewayServer) handleAuthCLIRevoke(w http.ResponseWriter, r *http.Request) {
	if s.authSvc == nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusServiceUnavailable,
			Type:       domain.ErrorTypeServer,
			Code:       "auth_service_unavailable",
			Message:    "Authentication service is not initialized",
		})
		return
	}
	cred, err := auth.ExtractCredentials(r, s.authSvc.ExtractorOptions())
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	var req cliRevokeRequest
	if r.Body != nil {
		if dErr := decodeOptionalSingleJSONValue(io.LimitReader(r.Body, 16<<10), &req); dErr != nil {
			httpx.WriteHTTPError(w, &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_request",
				Message:    dErr.Error(),
			})
			return
		}
	}
	res, err := s.ssoService().RevokeCLIKey(r.Context(), cred.Token, req.KeyID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		adminFieldStatus: "revoked",
		"key_id":         res.KeyID,
		"key_prefix":     res.KeyPrefix,
	})
}

func (s *GatewayServer) handleAuthCLIPoll(w http.ResponseWriter, r *http.Request) {
	res, err := s.ssoService().PollCLILogin(r.Context(), chi.URLParam(r, "login_id"))
	if err != nil {
		writeSSOError(w, err)
		return
	}
	if res.Status == auth.CLILoginStatusPending {
		writeJSON(w, http.StatusAccepted, map[string]any{
			adminFieldStatus: string(res.Status),
			"login_id":       res.LoginID,
			"expires_in":     res.ExpiresIn,
			"interval":       res.Interval,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		adminFieldStatus: string(res.Status),
		"login_id":       res.LoginID,
		"api_key":        res.APIKey,
		"virtual_key":    res.APIKey,
		"key_id":         res.KeyID,
		"key_prefix":     res.KeyPrefix,
		"org_id":         res.OrgID,
		adminFieldTeamID: res.TeamID,
	})
}
