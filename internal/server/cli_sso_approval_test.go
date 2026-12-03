package server_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCLISSOApproval_DeveloperScopedSessionUserCodeAndSelfRevoke(t *testing.T) {
	idp := newMockOIDCIdP(t)
	srv, _ := newOIDCSSOTestServer(t, idp, func(c *config.Config) {
		c.Auth.SSOProviders[0].AllowedEmailDomains = []string{"example.com"}
		c.Auth.SSOProviders[0].DefaultRole = "developer"
	})
	idp.mu.Lock()
	idp.nextSub = "sub-dev-cli"
	idp.nextEmail = "dev-cli@example.com"
	idp.nextName = "Dev CLI"
	idp.mu.Unlock()

	startRec := doJSONReq(t, srv.Handler(), http.MethodPost, "/auth/cli/start", map[string]any{"provider": "oidc"}, nil)
	require.Equal(t, http.StatusOK, startRec.Code, startRec.Body.String())
	var startResp struct {
		LoginID  string `json:"login_id"`
		UserCode string `json:"user_code"`
	}
	require.NoError(t, json.Unmarshal(startRec.Body.Bytes(), &startResp))

	// Developer SSO login linked to cli_login_id returns a scoped cli_approval session, NOT a minted key.
	loginRec := doJSONReq(t, srv.Handler(), http.MethodGet, "/auth/sso/oidc/login?format=json&cli_login_id="+url.QueryEscape(startResp.LoginID), nil, nil)
	require.Equal(t, http.StatusOK, loginRec.Code, loginRec.Body.String())
	var loginResp struct {
		AuthorizationURL string `json:"authorization_url"`
	}
	require.NoError(t, json.Unmarshal(loginRec.Body.Bytes(), &loginResp))

	code, state := runMockIdPAuthorize(t, loginResp.AuthorizationURL)
	cbRec := doJSONReq(t, srv.Handler(), http.MethodGet, "/auth/sso/oidc/callback?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(state), nil, nil, findCookie(loginRec, "goroute_sso_state"))
	require.Equal(t, http.StatusOK, cbRec.Code, cbRec.Body.String())
	assert.Contains(t, cbRec.Body.String(), `"cli_status":"pending_approval"`)

	var cbBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	require.NoError(t, json.Unmarshal(cbRec.Body.Bytes(), &cbBody))
	sessCookie := findCookie(cbRec, auth.SessionCookieName)
	require.NotNil(t, sessCookie)
	require.NotEmpty(t, cbBody.CSRFToken)

	// Scoped developer session must be blocked on /admin/v1/* endpoints.
	adminRec := doJSONReq(t, srv.Handler(), http.MethodGet, "/admin/v1/keys", nil, nil, sessCookie)
	assert.Equal(t, http.StatusForbidden, adminRec.Code, adminRec.Body.String())

	// Missing or mismatched user_code must fail.
	noCodeRec := doJSONReq(t, srv.Handler(), http.MethodPost, "/auth/cli/complete/"+startResp.LoginID, map[string]any{}, map[string]string{auth.CSRFHeaderName: cbBody.CSRFToken}, sessCookie)
	assert.Equal(t, http.StatusBadRequest, noCodeRec.Code, noCodeRec.Body.String())

	badCodeRec := doJSONReq(t, srv.Handler(), http.MethodPost, "/auth/cli/complete/"+startResp.LoginID, map[string]any{"user_code": "WRONG-9999"}, map[string]string{auth.CSRFHeaderName: cbBody.CSRFToken}, sessCookie)
	assert.Equal(t, http.StatusForbidden, badCodeRec.Code, badCodeRec.Body.String())

	// Deliberate approval with matching user_code + CSRF succeeds.
	okRec := doJSONReq(t, srv.Handler(), http.MethodPost, "/auth/cli/complete/"+startResp.LoginID, map[string]any{"user_code": startResp.UserCode}, map[string]string{auth.CSRFHeaderName: cbBody.CSRFToken}, sessCookie)
	require.Equal(t, http.StatusOK, okRec.Code, okRec.Body.String())

	srv.CLILoginStore().SetPollInterval(time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	pollRec := doJSONReq(t, srv.Handler(), http.MethodGet, "/auth/cli/poll/"+startResp.LoginID, nil, nil)
	require.Equal(t, http.StatusOK, pollRec.Code, pollRec.Body.String())
	var pollResp struct {
		APIKey string `json:"api_key"`
		KeyID  string `json:"key_id"`
	}
	require.NoError(t, json.Unmarshal(pollRec.Body.Bytes(), &pollResp))
	require.True(t, strings.HasPrefix(pollResp.APIKey, "sk-gw-"))

	// Attempting to revoke a different key_id via /auth/cli/revoke must fail with 403.
	wrongIDRec := doJSONReq(t, srv.Handler(), http.MethodPost, "/auth/cli/revoke", map[string]any{"key_id": "vk_other"}, map[string]string{"Authorization": "Bearer " + pollResp.APIKey})
	assert.Equal(t, http.StatusForbidden, wrongIDRec.Code, wrongIDRec.Body.String())

	// Self-revoking the minted developer/llm_api CLI key succeeds and immediately invalidates it.
	revokeRec := doJSONReq(t, srv.Handler(), http.MethodPost, "/auth/cli/revoke", map[string]any{"key_id": pollResp.KeyID}, map[string]string{"Authorization": "Bearer " + pollResp.APIKey})
	require.Equal(t, http.StatusOK, revokeRec.Code, revokeRec.Body.String())

	replayRec := doJSONReq(t, srv.Handler(), http.MethodPost, "/auth/cli/revoke", map[string]any{"key_id": pollResp.KeyID}, map[string]string{"Authorization": "Bearer " + pollResp.APIKey})
	assert.Equal(t, http.StatusUnauthorized, replayRec.Code, replayRec.Body.String())
}
