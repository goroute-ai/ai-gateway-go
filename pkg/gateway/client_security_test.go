package gateway_test

import (
	"context"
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
