package network_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPolicyAllowedLoopbackTargetsScopedToExactOriginAndPort(t *testing.T) {
	t.Parallel()

	allowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer allowedSrv.Close()

	blockedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer blockedSrv.Close()

	pol, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowedLoopbackTargets: []string{allowedSrv.URL},
	})
	require.NoError(t, err)

	client := network.NewHTTPClient(pol)

	// Explicitly allowlisted loopback origin succeeds.
	reqOK, err := http.NewRequestWithContext(t.Context(), http.MethodGet, allowedSrv.URL+"/v1/models", nil)
	require.NoError(t, err)
	resp, err := client.Do(reqOK)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Different loopback port must be rejected even though another loopback target is allowlisted.
	reqBlockedPort, err := http.NewRequestWithContext(t.Context(), http.MethodGet, blockedSrv.URL+"/mcp", nil)
	require.NoError(t, err)
	blockedResp, err := client.Do(reqBlockedPort)
	if blockedResp != nil {
		_ = blockedResp.Body.Close()
	}
	require.Error(t, err)

	// Private RFC 1918 and external plaintext HTTP URLs must remain blocked.
	for _, raw := range []string{
		"http://10.0.0.1:8080/internal",
		"https://192.168.1.10/admin",
		"http://169.254.169.254/latest/meta-data",
		"http://example.com/v1/chat/completions",
	} {
		u, parseErr := url.Parse(raw)
		require.NoError(t, parseErr)
		assert.Error(t, pol.ValidateURL(u), "expected URL %s to be blocked", raw)
	}
}

func TestPolicyRejectsNonLoopbackAllowedLoopbackTargets(t *testing.T) {
	t.Parallel()

	_, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowedLoopbackTargets: []string{"http://10.0.0.5:8080"},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a loopback")
}
