package gateway_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/pkg/gateway"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithKeyDropsMasterAdminKey(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	gw, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithDemoMocksIfEnvMissing(),
		gateway.WithModelList(gateway.ModelEntry{
			ModelName: "fast",
			Model:     "openai/gpt-4.1-mini",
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

	_, err = scoped.SpendSummary(ctx)
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "401"), "unexpected error: %v", err)

	// Empty key on WithKey must not silently fall back to masterKey in CallMCP.
	emptyScoped := gw.WithKey("")
	_, err = emptyScoped.CallMCP(ctx, "", []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), nil)
	require.Error(t, err)

	// WithAdminKey explicitly opts into admin credentials on a borrowed client.
	adminDerived := gw.WithAdminKey(gw.AdminKey())
	assert.Equal(t, gw.AdminKey(), adminDerived.AdminKey())
	sum, err := adminDerived.SpendSummary(ctx)
	require.NoError(t, err)
	assert.NotNil(t, sum)
	adminDerived.Close() // borrowed close must remain a no-op
	_, err = gw.SpendSummary(context.Background())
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
