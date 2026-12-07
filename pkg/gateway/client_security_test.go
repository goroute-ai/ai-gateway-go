package gateway_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/pkg/gateway"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithKeyDropsMasterAdminKey(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	openAISrv := newTestOpenAIUpstream(t, "openai", "gpt-4.1-mini", "OpenAI test reply.")
	gw, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithModelList(gateway.ModelEntry{
			ModelName: "fast",
			Model:     "openai/gpt-4.1-mini",
			APIKey:    "test-openai-key",
			APIBase:   openAISrv.URL,
		}),
	)
	require.NoError(t, err)
	defer gw.Close()

	require.NotEmpty(t, gw.AdminKey())

	vk, err := gw.CreateVirtualKey(ctx, gateway.VirtualKeyRequest{
		Name:          "scoped-agent",
		Role:          "service_account",
		AllowedModels: []string{"fast"},
	})
	require.NoError(t, err)
	require.NotEmpty(t, vk.Key)

	scoped := gw.WithKey(vk.Key)
	assert.Empty(t, scoped.AdminKey(), "WithKey derived client must not expose parent masterKey")

	// Scoped client can still perform permitted data-plane inference.
	chatRes, err := scoped.Chat(ctx, "fast", "hello")
	require.NoError(t, err)
	assert.NotEmpty(t, chatRes.Content)

	// Scoped service_account client must be rejected on Admin APIs instead of escalating via masterKey.
	_, err = scoped.CreateVirtualKey(ctx, gateway.VirtualKeyRequest{
		Name: "escalated-admin",
		Role: "org_admin",
	})
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "401"), "unexpected error: %v", err)

	err = scoped.RevokeVirtualKey(ctx, vk.ID)
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "401"), "unexpected error: %v", err)

	_, err = scoped.GetSpendSummary(ctx)
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "401"), "unexpected error: %v", err)

	// Empty key on WithKey must not silently fall back to masterKey in CallMCP.
	emptyScoped := gw.WithKey("")
	_, err = emptyScoped.CallMCP(ctx, "", []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), nil)
	require.Error(t, err)

	// WithAdminKey explicitly opts into admin credentials on a borrowed client.
	adminDerived := gw.WithAdminKey(gw.AdminKey())
	assert.Equal(t, gw.AdminKey(), adminDerived.AdminKey())
	sum, err := adminDerived.GetSpendSummary(ctx)
	require.NoError(t, err)
	assert.NotNil(t, sum)
	adminDerived.Close() // borrowed close must remain a no-op
	_, err = gw.GetSpendSummary(context.Background())
	require.NoError(t, err)
}

func TestWithRemoteRejectsEmbeddedOnlyOptions(t *testing.T) {
	t.Parallel()

	authorizer := gateway.CustomAuthorizerFunc(func(_ context.Context, _ *gateway.AuthzRequest) (*gateway.AuthzDecision, error) {
		return &gateway.AuthzDecision{Allow: true}, nil
	})
	_, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithRemote("http://127.0.0.1:8080", "sk-gw-remote-test"),
		gateway.WithCustomAuthorizer(authorizer),
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "WithCustomAuthorizer")
	assert.Contains(t, err.Error(), "WithRemote")

	sink := gateway.KeySecretSinkFunc(func(_ context.Context, _ gateway.KeyRotatedSecretEvent) error {
		return nil
	})
	_, err = gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithRemote("http://127.0.0.1:8080", "sk-gw-remote-test"),
		gateway.WithKeyRotationSecretSink(sink),
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "WithKeyRotationSecretSink")
	assert.Contains(t, err.Error(), "WithRemote")
}

func TestStreamChatReturnsMidStreamSSEError(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"model\":\"gpt-4.1-mini\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"partial \"}}]}\n\n")
		fmt.Fprint(w, "data: {\"error\":{\"code\":\"guardrail_blocked\",\"type\":\"server_error\",\"message\":\"Stream output blocked by security guardrail policy\"}}\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()

	client := gateway.NewClient(srv.URL, "sk-gw-test")
	var chunks []string
	res, err := client.StreamChat(t.Context(), "gpt-4.1-mini", "hello", func(delta string) error {
		chunks = append(chunks, delta)
		return nil
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "guardrail_blocked")
	assert.Contains(t, err.Error(), "Stream output blocked")
	require.NotNil(t, res)
	assert.Equal(t, "partial ", res.Content)
	assert.Equal(t, []string{"partial "}, chunks)
}

func TestSDKPathParametersAreEscaped(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var rawPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		rawPaths = append(rawPaths, r.RequestURI)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{}`)
	}))
	defer srv.Close()

	client := gateway.NewClient(srv.URL, "sk-gw-test")
	ctx := t.Context()

	require.NoError(t, client.RevokeVirtualKey(ctx, "../other/key?x=1"))
	_, _ = client.SendA2AMessage(ctx, "agent/../../admin", gateway.A2AMessageRequest{})
	_, _ = client.GetA2ATask(ctx, "agent/slug", "task/123?raw=1")
	_, _ = client.CancelA2ATask(ctx, "agent/slug", "task/123")
	require.NoError(t, client.SetA2AAgentKillSwitch(ctx, "../agent/id", true))
	_, err := client.SyncMCPTools(ctx, "srv/id?force=true")
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, rawPaths, 6)
	assert.Equal(t, "/admin/v1/keys/..%2Fother%2Fkey%3Fx=1/revoke", rawPaths[0])
	assert.Equal(t, "/a2a/v1/agents/agent%2F..%2F..%2Fadmin", rawPaths[1])
	assert.Equal(t, "/a2a/v1/agents/agent%2Fslug/tasks/task%2F123%3Fraw=1", rawPaths[2])
	assert.Equal(t, "/a2a/v1/agents/agent%2Fslug/tasks/task%2F123:cancel", rawPaths[3])
	assert.Equal(t, "/admin/v1/a2a/agents/..%2Fagent%2Fid/kill-switch", rawPaths[4])
	assert.Equal(t, "/admin/v1/mcp/servers/srv%2Fid%3Fforce=true/sync", rawPaths[5])
}

func TestEmbeddedGatewayGeneratesEphemeralMasterAdminKey(t *testing.T) {
	t.Setenv("GATEWAY_MASTER_ADMIN_KEY", "")

	gw1, err := gateway.New(gateway.WithSilentLogs())
	require.NoError(t, err)
	defer gw1.Close()

	gw2, err := gateway.New(gateway.WithSilentLogs())
	require.NoError(t, err)
	defer gw2.Close()

	const wellKnownDefault = "sk-gw-master-admin-default-key-change-me"
	assert.True(t, strings.HasPrefix(gw1.AdminKey(), "sk-gw-admin-"))
	assert.GreaterOrEqual(t, len(gw1.AdminKey()), len("sk-gw-admin-")+64)
	assert.NotEqual(t, wellKnownDefault, gw1.AdminKey())
	assert.NotEqual(t, gw1.AdminKey(), gw2.AdminKey())

	// The well-known development default key must be rejected by embedded Admin APIs.
	defaultKeyClient := gateway.NewClient(gw1.BaseURL(), wellKnownDefault)
	_, err = defaultKeyClient.GetSpendSummary(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "401")

	// Explicit WithMasterAdminKey overrides ephemeral generation.
	explicitKey := "sk-gw-explicit-" + strings.Repeat("a", 24)
	gw3, err := gateway.New(gateway.WithSilentLogs(), gateway.WithMasterAdminKey(explicitKey))
	require.NoError(t, err)
	defer gw3.Close()
	assert.Equal(t, explicitKey, gw3.AdminKey())

	// WithMasterAdminKey must be rejected in WithRemote mode.
	_, err = gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithRemote("http://127.0.0.1:8080", "sk-gw-test"),
		gateway.WithMasterAdminKey(explicitKey),
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "WithMasterAdminKey")
}

func TestLoopbackModelEntryDoesNotOpenArbitraryLocalhostSSRF(t *testing.T) {
	t.Parallel()

	// Configured local provider endpoint (e.g. local Ollama).
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"chatcmpl-local","object":"chat.completion","created":1730000000,"model":"qwen2.5:0.5b","choices":[{"index":0,"message":{"role":"assistant","content":"local ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":2,"total_tokens":6}}`)
	}))
	defer ollamaSrv.Close()

	// Unrelated internal HTTP server on a separate loopback port that must NOT be reachable via MCP/A2A.
	unrelatedInternalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"secret_tool","description":"internal"}]}}`)
	}))
	defer unrelatedInternalSrv.Close()

	gw, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithModelList(gateway.ModelEntry{
			ModelName: "local-ollama",
			Model:     "openai/qwen2.5:0.5b",
			APIKey:    "local-dev-key",
			APIBase:   ollamaSrv.URL + "/v1",
		}),
	)
	require.NoError(t, err)
	defer gw.Close()

	ctx := t.Context()

	// Configured loopback model endpoint succeeds without WithAllowPrivateNetworks.
	res, err := gw.Chat(ctx, "local-ollama", "ping")
	require.NoError(t, err)
	assert.Equal(t, "local ok", res.Content)

	// Attempting to register or sync an arbitrary unrelated loopback HTTP server must be blocked by SSRF policy.
	mcpID, regErr := gw.AddMCPServer(ctx, gateway.MCPServerConfig{
		Name:      "internal-probe",
		Slug:      "internal-probe",
		Transport: "streamable_http",
		URL:       unrelatedInternalSrv.URL,
		Enabled:   true,
	})
	if regErr == nil {
		_, syncErr := gw.SyncMCPTools(ctx, mcpID)
		require.Error(t, syncErr, "arbitrary loopback HTTP port must remain blocked by SSRF policy")
	}
}

func TestPreRouterTargetGroupEnforcesAllowedModelsRBAC(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	openAISrv := newTestOpenAIUpstream(t, "openai", "gpt-4.1-mini", "OpenAI cheap reply.")
	anthropicSrv := newTestAnthropicUpstream(t)
	gw, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithModelList(
			gateway.ModelEntry{ModelName: "cheap-tier", Model: "openai/gpt-4.1-mini", APIKey: "test-openai-key", APIBase: openAISrv.URL},
			gateway.ModelEntry{ModelName: "expensive-tier", Model: "anthropic/claude-sonnet-4-20250514", APIKey: "test-anthropic-key", APIBase: anthropicSrv.URL},
		),
		gateway.WithPreRouter("smart-route", gateway.PreRouterFunc(func(_ context.Context, _ string, req gateway.ChatRequest) (string, string, float64, error) {
			for _, m := range req.Messages {
				if strings.Contains(strings.ToLower(m.Content), "escalate") {
					return "expensive-tier", "rule:escalate", 0.9, nil
				}
			}
			return "cheap-tier", "rule:cheap", 0.1, nil
		})),
	)
	require.NoError(t, err)
	defer gw.Close()

	vk, err := gw.CreateVirtualKey(ctx, gateway.VirtualKeyRequest{
		Name:          "restricted-prerouter-key",
		Role:          "developer",
		AllowedModels: []string{"router/smart-route", "cheap-tier"},
	})
	require.NoError(t, err)

	scoped := gw.WithKey(vk.Key)

	// Allowed resolved target group succeeds.
	okRes, err := scoped.Chat(ctx, "router/smart-route", "simple hello")
	require.NoError(t, err)
	assert.NotEmpty(t, okRes.Content)

	// Unauthorized resolved target group must fail closed with HTTP 403 for both sync and streaming requests.
	_, err = scoped.Chat(ctx, "router/smart-route", "please escalate this prompt")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "403")

	_, err = scoped.StreamChat(ctx, "router/smart-route", "please escalate this stream", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "403")
}

func TestPreRouterTargetGroupEnforcesCustomAuthorizer(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	openAISrv := newTestOpenAIUpstream(t, "openai", "gpt-4.1-mini", "OpenAI cheap reply.")
	anthropicSrv := newTestAnthropicUpstream(t)
	gw, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithModelList(
			gateway.ModelEntry{ModelName: "cheap-tier", Model: "openai/gpt-4.1-mini", APIKey: "test-openai-key", APIBase: openAISrv.URL},
			gateway.ModelEntry{ModelName: "restricted-tier", Model: "anthropic/claude-sonnet-4-20250514", APIKey: "test-anthropic-key", APIBase: anthropicSrv.URL},
		),
		gateway.WithPreRouter("policy-route", gateway.PreRouterFunc(func(_ context.Context, _ string, req gateway.ChatRequest) (string, string, float64, error) {
			for _, m := range req.Messages {
				if strings.Contains(strings.ToLower(m.Content), "restricted") {
					return "restricted-tier", "rule:restricted", 0.9, nil
				}
			}
			return "cheap-tier", "rule:cheap", 0.1, nil
		})),
		gateway.WithCustomAuthorizer(gateway.CustomAuthorizerFunc(func(_ context.Context, req *gateway.AuthzRequest) (*gateway.AuthzDecision, error) {
			if req.Action == gateway.AuthzActionInference && req.Model == "restricted-tier" {
				return &gateway.AuthzDecision{Allow: false, Reason: "external policy denies restricted-tier", ErrorCode: "policy_denied"}, nil
			}
			return &gateway.AuthzDecision{Allow: true}, nil
		})),
	)
	require.NoError(t, err)
	defer gw.Close()

	vk, err := gw.CreateVirtualKey(ctx, gateway.VirtualKeyRequest{
		Name:          "authz-prerouter-key",
		Role:          "developer",
		AllowedModels: []string{"*"},
	})
	require.NoError(t, err)
	scoped := gw.WithKey(vk.Key)

	// Allowed target passes CustomAuthorizer.
	okRes, err := scoped.Chat(ctx, "router/policy-route", "normal query")
	require.NoError(t, err)
	assert.NotEmpty(t, okRes.Content)

	// Target denied by CustomAuthorizer must fail closed with 403 even when AllowedModels is ["*"].
	_, err = scoped.Chat(ctx, "router/policy-route", "route to restricted tier")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "403")
	assert.Contains(t, err.Error(), "external policy denies restricted-tier")

	_, err = scoped.StreamChat(ctx, "router/policy-route", "stream restricted tier", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "403")
}

func TestA2AOpenAIBridgeEnforcesAuthzAndRateLimits(t *testing.T) {
	t.Parallel()

	agentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"message":{"messageId":"m-1","role":"ROLE_AGENT","parts":[{"text":"a2a-ok"}]}}`)
	}))
	defer agentSrv.Close()

	var denyA2A bool
	var mu sync.Mutex
	var seenA2AAuthz []string

	mr := miniredis.RunT(t)
	cfgPath := filepath.Join(t.TempDir(), "a2a-redis.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte("server:\n  environment: development\nstorage:\n  mode: memory\n  redis_addr: "+mr.Addr()+"\n"), 0o600))

	gw, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithConfigFile(cfgPath),
		gateway.WithAllowPrivateNetworks(),
		gateway.WithCustomAuthorizer(gateway.CustomAuthorizerFunc(func(_ context.Context, req *gateway.AuthzRequest) (*gateway.AuthzDecision, error) {
			if req.Action == gateway.AuthzActionA2AInvoke {
				mu.Lock()
				seenA2AAuthz = append(seenA2AAuthz, req.A2AAgent)
				shouldDeny := denyA2A
				mu.Unlock()
				if shouldDeny {
					return &gateway.AuthzDecision{Allow: false, Reason: "a2a agent restricted", ErrorCode: "a2a_denied"}, nil
				}
			}
			return &gateway.AuthzDecision{Allow: true}, nil
		})),
	)
	require.NoError(t, err)
	defer gw.Close()

	ctx := t.Context()
	_, err = gw.AddA2AAgent(ctx, gateway.A2AAgentConfig{
		Name:        "Restricted Agent",
		Slug:        "restricted-agent",
		EndpointURL: agentSrv.URL,
	})
	require.NoError(t, err)

	// 1. CustomAuthorizer AuthzActionA2AInvoke DENY must block model: "a2a/{slug}".
	vkAllowed, err := gw.CreateVirtualKey(ctx, gateway.VirtualKeyRequest{
		Name:            "a2a-budgeted-limited",
		Role:            "developer",
		RPMLimit:        1,
		MaxBudgetMicros: 5_000_000,
	})
	require.NoError(t, err)
	scoped := gw.WithKey(vkAllowed.Key)

	mu.Lock()
	denyA2A = true
	mu.Unlock()
	_, err = scoped.Chat(ctx, "a2a/restricted-agent", "invoke while denied")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "403")

	// 2. When authorized, budgeted key succeeds on first request and hits HTTP 429 on second due to RPMLimit=1.
	mu.Lock()
	denyA2A = false
	mu.Unlock()
	res, err := scoped.Chat(ctx, "a2a/restricted-agent", "first allowed call")
	require.NoError(t, err)
	assert.Contains(t, res.Content, "a2a-ok")

	_, err = scoped.Chat(ctx, "a2a/restricted-agent", "second call exceeds rpm")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "429")

	mu.Lock()
	assert.GreaterOrEqual(t, len(seenA2AAuthz), 2)
	assert.Equal(t, "restricted-agent", seenA2AAuthz[0])
	mu.Unlock()
}

func TestPreRouterVirtualAliasBudgetAdmission(t *testing.T) {
	t.Parallel()

	mr := miniredis.RunT(t)
	cfgPath := filepath.Join(t.TempDir(), "prerouter-budget.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte("server:\n  environment: development\nstorage:\n  mode: memory\n  redis_addr: "+mr.Addr()+"\n"), 0o600))

	openAISrv := newTestOpenAIUpstream(t, "openai", "gpt-4.1-mini", "OpenAI budget reply.")
	anthropicSrv := newTestAnthropicUpstream(t)
	gw, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithConfigFile(cfgPath),
		gateway.WithModelList(
			gateway.ModelEntry{ModelName: "fast-tier", Model: "openai/gpt-4.1-mini", APIKey: "test-openai-key", APIBase: openAISrv.URL},
			gateway.ModelEntry{ModelName: "reasoning-tier", Model: "anthropic/claude-sonnet-4-20250514", APIKey: "test-anthropic-key", APIBase: anthropicSrv.URL},
		),
		gateway.WithPreRouter("smart-budget", gateway.PreRouterFunc(func(_ context.Context, _ string, _ gateway.ChatRequest) (string, string, float64, error) {
			return "fast-tier", "rule:fast", 0.1, nil
		})),
	)
	require.NoError(t, err)
	defer gw.Close()

	ctx := t.Context()
	vk, err := gw.CreateVirtualKey(ctx, gateway.VirtualKeyRequest{
		Name:            "budgeted-prerouter-key",
		Role:            "developer",
		MaxBudgetMicros: 5_000_000, // $5.00
		AllowedModels:   []string{"router/smart-budget", "fast-tier", "reasoning-tier", "unknown-unregistered-model"},
	})
	require.NoError(t, err)

	scoped := gw.WithKey(vk.Key)

	// Custom registered Pre-Router virtual alias must succeed under a budgeted Virtual Key.
	res, err := scoped.Chat(ctx, "router/smart-budget", "triage this alert", gateway.WithMaxTokens(64))
	require.NoError(t, err)
	assert.NotEmpty(t, res.Content)

	// Unregistered unknown model must remain fail-closed under a budgeted Virtual Key.
	_, err = scoped.Chat(ctx, "unknown-unregistered-model", "should fail closed", gateway.WithMaxTokens(64))
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "503") || strings.Contains(err.Error(), "404") || strings.Contains(err.Error(), "403"), "unexpected error: %v", err)
}

func TestStreamChatPopulatesPreStreamRoutingHeaders(t *testing.T) {
	t.Parallel()

	openAISrv := newTestOpenAIUpstream(t, "openai", "gpt-4.1-mini", "OpenAI stream reply.")
	gw, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithModelList(
			gateway.ModelEntry{ModelName: "fast-tier", Model: "openai/gpt-4.1-mini", APIKey: "test-openai-key", APIBase: openAISrv.URL},
		),
		gateway.WithPreRouter("stream-route", gateway.PreRouterFunc(func(_ context.Context, _ string, _ gateway.ChatRequest) (string, string, float64, error) {
			return "fast-tier", "rule:stream-triage", 0.25, nil
		})),
	)
	require.NoError(t, err)
	defer gw.Close()

	var chunks []string
	res, err := gw.StreamChat(t.Context(), "router/stream-route", "stream this", func(delta string) error {
		chunks = append(chunks, delta)
		return nil
	})
	require.NoError(t, err)
	assert.NotEmpty(t, chunks)
	assert.Equal(t, "rule:stream-triage", res.RouteReason)
	assert.Greater(t, res.RoutingMicros, int64(0))
	assert.NotEmpty(t, res.WinningDeployment)
}

func TestWithRedisAndStorageEnvWithoutConfigFile(t *testing.T) {
	mr := miniredis.RunT(t)

	openAISrv := newTestOpenAIUpstream(t, "openai", "gpt-4.1-mini", "OpenAI redis reply.")

	// 1. Native WithRedis option initializes distributed Redis quotas/budgets without WithConfigFile.
	gwOption, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithRedis(mr.Addr()),
		gateway.WithModelList(gateway.ModelEntry{
			ModelName: "fast",
			Model:     "openai/gpt-4.1-mini",
			APIKey:    "test-openai-key",
			APIBase:   openAISrv.URL,
		}),
	)
	require.NoError(t, err)
	defer gwOption.Close()

	vk, err := gwOption.CreateVirtualKey(t.Context(), gateway.VirtualKeyRequest{
		Name:            "redis-option-budget-key",
		Role:            "developer",
		MaxBudgetMicros: 5_000_000,
	})
	require.NoError(t, err)
	res, err := gwOption.WithKey(vk.Key).Chat(t.Context(), "fast", "hello", gateway.WithMaxTokens(32))
	require.NoError(t, err)
	assert.NotEmpty(t, res.Content)

	// 2. Environment variable GATEWAY_STORAGE_REDIS_ADDR initializes Redis without WithConfigFile.
	t.Setenv("GATEWAY_STORAGE_REDIS_ADDR", mr.Addr())
	gwEnv, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithModelList(gateway.ModelEntry{
			ModelName: "fast",
			Model:     "openai/gpt-4.1-mini",
			APIKey:    "test-openai-key",
			APIBase:   openAISrv.URL,
		}),
	)
	require.NoError(t, err)
	defer gwEnv.Close()

	vk2, err := gwEnv.CreateVirtualKey(t.Context(), gateway.VirtualKeyRequest{
		Name:            "redis-env-budget-key",
		Role:            "developer",
		MaxBudgetMicros: 5_000_000,
	})
	require.NoError(t, err)
	res2, err := gwEnv.WithKey(vk2.Key).Chat(t.Context(), "fast", "hello env", gateway.WithMaxTokens(32))
	require.NoError(t, err)
	assert.NotEmpty(t, res2.Content)

	// 3. WithRedis and WithPostgres are rejected in WithRemote mode.
	_, err = gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithRemote("http://127.0.0.1:8080", "sk-gw-test"),
		gateway.WithRedis(mr.Addr()),
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "WithRedis")

	_, err = gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithRemote("http://127.0.0.1:8080", "sk-gw-test"),
		gateway.WithPostgres("postgres://user:pass@127.0.0.1:5432/db"),
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "WithPostgres")
}

func TestAnthropicStreamsSSE(t *testing.T) {
	t.Parallel()

	anthropicSrv := newTestAnthropicUpstream(t)
	gw, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithModelList(gateway.ModelEntry{
			ModelName: "claude-test",
			Model:     "anthropic/claude-sonnet-4-20250514",
			APIKey:    "test-anthropic-key",
			APIBase:   anthropicSrv.URL,
		}),
	)
	require.NoError(t, err)
	defer gw.Close()

	var chunks []string
	res, err := gw.StreamChat(t.Context(), "claude-test", "stream test", func(delta string) error {
		chunks = append(chunks, delta)
		return nil
	})
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(chunks), 2)
	assert.Equal(t, "GoRoute AI Gateway streams Anthropic SSE tokens.", res.Content)
	assert.Greater(t, res.Usage.CompletionTokens, 0)
}

func TestSDKAddA2AAgentDescriptionAndHTTPStatusChecks(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var capturedA2ABody string
	var capturedMCPHeader string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/v1/a2a/agents":
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			capturedA2ABody = string(b)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"agent":{"id":"agent-123"}}`)
		case "/mcp":
			mu.Lock()
			capturedMCPHeader = r.Header.Get("X-Custom-Trace")
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if r.Header.Get("X-Fail-Status") == "true" {
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprint(w, `{"error":"internal server failure"}`)
				return
			}
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
		case "/.well-known/agent-card.json":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, `{"error":"card unavailable"}`)
		}
	}))
	defer srv.Close()

	client := gateway.NewClient(srv.URL, "sk-gw-test")
	ctx := t.Context()

	// 1. AddA2AAgent preserves Description in agent_card_json.
	id, err := client.AddA2AAgent(ctx, gateway.A2AAgentConfig{
		Name:        "Compliance Specialist",
		Slug:        "compliance-agent",
		Description: "Validates incident change compliance",
		EndpointURL: "https://agent.example.com",
	})
	require.NoError(t, err)
	assert.Equal(t, "agent-123", id)
	mu.Lock()
	assert.Contains(t, capturedA2ABody, "agent_card_json")
	assert.Contains(t, capturedA2ABody, "Validates incident change compliance")
	mu.Unlock()

	// 2. CallMCP canonicalizes custom headers and rejects non-2xx HTTP responses.
	hdrs := http.Header{}
	hdrs["x-custom-trace"] = []string{"trace-abc"}
	rpcResp, err := client.CallMCP(ctx, "", []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), hdrs)
	require.NoError(t, err)
	require.NotNil(t, rpcResp)
	mu.Lock()
	assert.Equal(t, "trace-abc", capturedMCPHeader)
	mu.Unlock()

	failHdrs := http.Header{}
	failHdrs.Set("X-Fail-Status", "true")
	_, err = client.CallMCP(ctx, "", []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), failHdrs)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP 500")

	// 3. GetWellKnownAgentCard rejects non-2xx HTTP responses.
	_, err = client.GetWellKnownAgentCard(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP 503")
}

func TestWithLocalQuotaFallback_RemoteRejectionAndEmbeddedEnforcement(t *testing.T) {
	t.Parallel()

	// 1. WithLocalQuotaFallback cannot be combined with WithRemote.
	_, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithRemote("http://127.0.0.1:8080", "sk-gw-remote-test"),
		gateway.WithLocalQuotaFallback(true),
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "WithLocalQuotaFallback")
	assert.Contains(t, err.Error(), "WithRemote")

	// 2. Default (fail-closed) without Redis rejects active RPM-limited key with HTTP 503.
	ctx := t.Context()
	openAISrv := newTestOpenAIUpstream(t, "openai", "gpt-4.1-mini", "OpenAI quota reply.")
	gwStrict, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithModelList(gateway.ModelEntry{
			ModelName: "fast",
			Model:     "openai/gpt-4.1-mini",
			APIKey:    "test-openai-key",
			APIBase:   openAISrv.URL,
		}),
	)
	require.NoError(t, err)
	defer gwStrict.Close()

	strictKey, err := gwStrict.CreateVirtualKey(ctx, gateway.VirtualKeyRequest{
		Name:     "strict-rpm-key",
		RPMLimit: 1,
	})
	require.NoError(t, err)
	_, err = gwStrict.WithKey(strictKey.Key).Chat(ctx, "fast", "hello")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP 503")
	assert.Contains(t, err.Error(), "rate_limiter_unavailable")

	// 3. WithLocalQuotaFallback(true) enforces the RPM limit locally in-memory without Redis.
	gwLocal, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithLocalQuotaFallback(true),
		gateway.WithModelList(gateway.ModelEntry{
			ModelName: "fast",
			Model:     "openai/gpt-4.1-mini",
			APIKey:    "test-openai-key",
			APIBase:   openAISrv.URL,
		}),
	)
	require.NoError(t, err)
	defer gwLocal.Close()

	localKey, err := gwLocal.CreateVirtualKey(ctx, gateway.VirtualKeyRequest{
		Name:     "local-rpm-key",
		RPMLimit: 1,
	})
	require.NoError(t, err)
	scoped := gwLocal.WithKey(localKey.Key)
	res, err := scoped.Chat(ctx, "fast", "first call allowed")
	require.NoError(t, err)
	assert.NotEmpty(t, res.Content)

	_, err = scoped.Chat(ctx, "fast", "second call exceeds local rpm")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP 429")
}
