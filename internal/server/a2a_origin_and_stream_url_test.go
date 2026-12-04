package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/server"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func seedPublicA2AAgent(t *testing.T, repo storage.Repository) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, repo.CreateOrganization(ctx, &domain.Organization{
		ID:       "org_default",
		Name:     "Default Org",
		IsActive: true,
	}))
	require.NoError(t, repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:          "agent_pub_1",
		OrgID:       "org_default",
		Name:        "Public Discovery Agent",
		Slug:        "public-agent",
		EndpointURL: "https://agent.example.com/a2a",
		IsActive:    true,
		IsPublic:    true,
	}))
}

func TestWellKnownAgentCard_GatedByA2AEnabled(t *testing.T) {
	repo := storage.NewMemoryRepository()
	seedPublicA2AAgent(t, repo)

	cfg := config.Default()
	cfg.Server.PublicBaseURL = "https://gw.canonical.example"
	cfg.A2A.Enabled = false

	srv, err := server.New(cfg, repo, nil, nil)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json?agent=public-agent", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestWellKnownAgentCard_PublicBaseURLIgnoresSpoofedHostAndXFP(t *testing.T) {
	repo := storage.NewMemoryRepository()
	seedPublicA2AAgent(t, repo)

	cfg := config.Default()
	cfg.Server.Environment = "production"
	cfg.Server.PublicBaseURL = "https://gw.canonical.example"
	cfg.Security.Network.InboundCaller.ExposeOnPublicInternet = true
	cfg.Security.Network.InboundCaller.TrustedProxyCIDRs = []string{"10.0.0.0/8"}

	srv, err := server.New(cfg, repo, nil, nil)
	require.NoError(t, err)

	for _, tc := range []struct {
		name       string
		remoteAddr string
		xfp        string
	}{
		{name: "untrusted peer with spoofed host and scheme", remoteAddr: "203.0.113.10:54321", xfp: "http"},
		{name: "trusted proxy with spoofed host and http scheme", remoteAddr: "10.1.2.3:54321", xfp: "http"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json?agent=public-agent", nil)
			req.Host = "evil.example"
			req.RemoteAddr = tc.remoteAddr
			req.Header.Set("X-Forwarded-Proto", tc.xfp)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			body := rec.Body.String()
			assert.Contains(t, body, "https://gw.canonical.example/a2a/v1/agents/public-agent")
			assert.NotContains(t, body, "evil.example")
		})
	}
}

func TestWellKnownAgentCard_AllowedHostsAndTrustedProxyXFP(t *testing.T) {
	repo := storage.NewMemoryRepository()
	seedPublicA2AAgent(t, repo)

	cfg := config.Default()
	cfg.Server.Environment = "production"
	cfg.Server.PublicBaseURL = ""
	cfg.Server.AllowedHosts = []string{"gw.canonical.example", "alt.canonical.example:8443"}
	cfg.Security.Network.InboundCaller.ExposeOnPublicInternet = true
	cfg.Security.Network.InboundCaller.TrustedProxyCIDRs = []string{"10.0.0.0/8"}

	srv, err := server.New(cfg, repo, nil, nil)
	require.NoError(t, err)

	t.Run("rejects unknown host", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json?agent=public-agent", nil)
		req.Host = "evil.example"
		req.RemoteAddr = "10.1.2.3:54321"
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Contains(t, rec.Body.String(), "untrusted_host")
	})

	t.Run("rejects non-standard port on bare allowlisted host", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json?agent=public-agent", nil)
		req.Host = "gw.canonical.example:9999"
		req.RemoteAddr = "10.1.2.3:54321"
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusForbidden, rec.Code)
	})

	t.Run("ignores X-Forwarded-Proto from untrusted peer", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json?agent=public-agent", nil)
		req.Host = "gw.canonical.example"
		req.RemoteAddr = "203.0.113.55:12345"
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "http://gw.canonical.example/a2a/v1/agents/public-agent")
	})

	t.Run("honors X-Forwarded-Proto from trusted proxy", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json?agent=public-agent", nil)
		req.Host = "gw.canonical.example"
		req.RemoteAddr = "10.1.2.3:12345"
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "https://gw.canonical.example/a2a/v1/agents/public-agent")
	})

	t.Run("matches explicit host:port entry", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json?agent=public-agent", nil)
		req.Host = "ALT.CANONICAL.EXAMPLE:8443"
		req.RemoteAddr = "10.1.2.3:12345"
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "https://alt.canonical.example:8443/a2a/v1/agents/public-agent")
	})
}

func TestWellKnownAgentCard_FailsClosedInNonDevWithoutOriginConfig(t *testing.T) {
	repo := storage.NewMemoryRepository()
	seedPublicA2AAgent(t, repo)

	cfg := config.Default()
	cfg.Server.Environment = "production"
	cfg.Server.PublicBaseURL = ""
	cfg.Server.AllowedHosts = nil
	cfg.Security.Network.InboundCaller.ExposeOnPublicInternet = true

	srv, err := server.New(cfg, repo, nil, nil)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json?agent=public-agent", nil)
	req.Host = "evil.example"
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Contains(t, rec.Body.String(), "agent_card_origin_unconfigured")
	assert.NotContains(t, rec.Body.String(), "evil.example")
}

func TestWellKnownAgentCard_RejectsMalformedHostInDev(t *testing.T) {
	repo := storage.NewMemoryRepository()
	seedPublicA2AAgent(t, repo)

	cfg := config.Default()
	cfg.Server.Environment = "development"

	srv, err := server.New(cfg, repo, nil, nil)
	require.NoError(t, err)

	for _, badHost := range []string{
		"",
		"evil.example/path",
		"user@evil.example",
		"evil.example?x=1",
		"evil.example#frag",
		"evil.example:99999",
		"evil.example:",
		"bad host",
	} {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json?agent=public-agent", nil)
		req.Host = badHost
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code, "host=%q body=%s", badHost, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "invalid_host")
	}
}

func TestAdminCreateA2AAgent_ValidatesNestedStreamURL(t *testing.T) {
	masterKey := "test-master-" + "admin-secret-0123456789abcdef"
	orgAdminRawKey := "sk-gw-orgadmin-" + "test-secret-0123456789abcdef"

	newTestServer := func(t *testing.T, allowPrivate bool) (*server.GatewayServer, storage.Repository) {
		t.Helper()
		repo := storage.NewMemoryRepository()
		require.NoError(t, repo.CreateOrganization(context.Background(), &domain.Organization{
			ID:       "org_default",
			Name:     "Default Org",
			IsActive: true,
		}))
		require.NoError(t, repo.CreateVirtualKey(context.Background(), &domain.VirtualKey{
			ID:               "vk_org_admin",
			KeyHash:          auth.HashKey(orgAdminRawKey),
			OrgID:            "org_default",
			Name:             "Org Admin Key",
			IsActive:         true,
			Role:             domain.RoleOrgAdmin,
			KeyType:          domain.KeyTypeManagement,
			AllowedEndpoints: []string{"/admin/v1/*"},
		}))
		cfg := config.Default()
		cfg.Auth.MasterAdminKey = masterKey
		cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = allowPrivate
		cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = false
		srv, err := server.New(cfg, repo, nil, nil)
		require.NoError(t, err)
		return srv, repo
	}

	postAgent := func(t *testing.T, srv *server.GatewayServer, bearer, slug, endpointURL, cardJSON string) *httptest.ResponseRecorder {
		t.Helper()
		payload := map[string]any{
			"org_id":          "org_default",
			"name":            "Agent " + slug,
			"slug":            slug,
			"endpoint_url":    endpointURL,
			"agent_card_json": cardJSON,
		}
		raw, err := json.Marshal(payload)
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/admin/v1/a2a/agents", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	t.Run("strict network policy rejects internal, metadata, cross-origin, userinfo, non-https, and dual-key stream URLs", func(t *testing.T) {
		srv, _ := newTestServer(t, false)
		publicEndpoint := "https://93.184.216.34/a2a/message:send"

		rejectCases := []struct {
			name     string
			cardJSON string
		}{
			{name: "loopback streamUrl", cardJSON: `{"streamUrl":"http://127.0.0.1:8080/stream"}`},
			{name: "cloud metadata stream_url", cardJSON: `{"stream_url":"http://169.254.169.254/latest/meta-data/"}`},
			{name: "private RFC1918 streamUrl", cardJSON: `{"streamUrl":"https://10.0.0.5/stream"}`},
			{name: "cross-origin public streamUrl", cardJSON: `{"streamUrl":"https://1.1.1.1/stream"}`},
			{name: "different port on same host", cardJSON: `{"streamUrl":"https://93.184.216.34:8443/stream"}`},
			{name: "same-origin with embedded userinfo", cardJSON: `{"streamUrl":"https://user:pass@93.184.216.34/stream"}`},
			{name: "non-http scheme", cardJSON: `{"streamUrl":"file:///etc/passwd"}`},
			{name: "insecure http scheme", cardJSON: `{"streamUrl":"http://93.184.216.34/stream"}`},
			{name: "dual key with good streamUrl and evil stream_url", cardJSON: `{"streamUrl":"https://93.184.216.34/message:stream","stream_url":"http://169.254.169.254/latest"}`},
			{name: "malformed JSON", cardJSON: `{invalid`},
			{name: "non-string streamUrl", cardJSON: `{"streamUrl":42}`},
		}

		for i, tc := range rejectCases {
			t.Run(tc.name, func(t *testing.T) {
				rec := postAgent(t, srv, masterKey, fmt.Sprintf("bad-agent-%d", i), publicEndpoint, tc.cardJSON)
				assert.Equal(t, http.StatusBadRequest, rec.Code, "body=%s", rec.Body.String())
			})
		}

		// Valid same-origin streamUrl succeeds.
		rec := postAgent(t, srv, masterKey, "good-agent-camel", publicEndpoint, `{"capabilities":{"streaming":true},"streamUrl":"https://93.184.216.34/a2a/message:stream"}`)
		assert.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

		// Valid same-origin stream_url succeeds.
		recSnake := postAgent(t, srv, masterKey, "good-agent-snake", publicEndpoint, `{"capabilities":{"streaming":true},"stream_url":"https://93.184.216.34/a2a/message:stream"}`)
		assert.Equal(t, http.StatusCreated, recSnake.Code, recSnake.Body.String())
	})

	t.Run("private network enabled still enforces platform-admin gate and same-origin on nested streamUrl", func(t *testing.T) {
		srv, _ := newTestServer(t, true)
		publicEndpoint := "https://93.184.216.34/a2a/message:send"

		// Org admin cannot target private network via streamUrl even when AllowPrivateNetworks=true.
		recOrgPrivate := postAgent(t, srv, orgAdminRawKey, "org-private-stream", publicEndpoint, `{"streamUrl":"https://10.1.2.3/stream"}`)
		assert.True(t, recOrgPrivate.Code == http.StatusForbidden || recOrgPrivate.Code == http.StatusBadRequest,
			"expected 403 or 400 for org_admin private streamUrl, got %d (%s)", recOrgPrivate.Code, recOrgPrivate.Body.String())

		// Platform admin cannot register cross-origin private streamUrl for a public endpoint.
		recCrossOrigin := postAgent(t, srv, masterKey, "plat-cross-origin-private", publicEndpoint, `{"streamUrl":"https://10.1.2.3/stream"}`)
		assert.Equal(t, http.StatusBadRequest, recCrossOrigin.Code, recCrossOrigin.Body.String())
		assert.True(t, strings.Contains(recCrossOrigin.Body.String(), "cross_origin_stream_url"), recCrossOrigin.Body.String())
	})
}
