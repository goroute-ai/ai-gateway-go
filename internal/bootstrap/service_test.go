package bootstrap_test

import (
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/bootstrap"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestService_RunIsIdempotentAndSeedsModelList(t *testing.T) {
	ctx := t.Context()
	// Ensure ambient provider keys do not leak into the test.
	for _, envVar := range []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GROQ_API_KEY", "OPENROUTER_API_KEY", "OLLAMA_API_KEY", "OLLAMA_HOST", "OLLAMA_BASE_URL", "GEMINI_API_KEY", "GOOGLE_API_KEY"} {
		t.Setenv(envVar, "")
	}

	repo := storage.NewMemoryRepository()
	vault, err := auth.NewVault(strings.Repeat("a", 64))
	require.NoError(t, err)

	cfg := config.Default()
	cfg.Auth.DefaultOrgID = "org_boot"
	cfg.Auth.DefaultVirtualKey = "sk-gw-boot-" + strings.Repeat("x", 32)
	cfg.ModelList = []config.ModelListEntry{
		{
			ModelName: "chat-main",
			ModelParams: config.ModelParams{
				Model:  "openai/gpt-4o-mini",
				APIKey: "test-synthetic-" + strings.Repeat("k", 16),
				Weight: 80,
			},
			Fallbacks: []string{"chat-backup"},
		},
	}

	svc := bootstrap.NewService(cfg, repo, vault, bootstrap.Dependencies{
		CatalogueSeeder: storage.ResolveCapabilities(repo).GlobalCatalogueSeeder,
	})

	require.NoError(t, svc.Run(ctx))
	// Second run must be completely idempotent (no duplicate deployments or key conflict errors).
	require.NoError(t, svc.Run(ctx))

	org, err := repo.GetOrganization(ctx, "org_boot")
	require.NoError(t, err)
	assert.True(t, org.IsActive)

	vk, err := repo.GetVirtualKeyByHash(ctx, auth.HashKey(cfg.Auth.DefaultVirtualKey))
	require.NoError(t, err)
	assert.Equal(t, "vk_default", vk.ID)

	mg, err := repo.GetModelGroupByAlias(ctx, "org_boot", "chat-main")
	require.NoError(t, err)
	assert.Equal(t, []string{"chat-backup"}, mg.FallbackGroupIDs)

	deps, err := repo.ListDeploymentsByGroup(ctx, mg.ID)
	require.NoError(t, err)
	require.Len(t, deps, 1)
	assert.Equal(t, 80, deps[0].Weight)
}

func TestDiscoverEnvModelEntries_OllamaNormalization(t *testing.T) {
	for _, envVar := range []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GROQ_API_KEY", "OPENROUTER_API_KEY", "OLLAMA_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"} {
		t.Setenv(envVar, "")
	}
	t.Setenv("OLLAMA_HOST", "localhost:11434/")
	t.Setenv("OLLAMA_BASE_URL", "")
	t.Setenv("OLLAMA_DEFAULT_MODEL", "llama3.2:1b")

	entries := bootstrap.DiscoverEnvModelEntries(nil)
	require.Len(t, entries, 1)
	assert.Equal(t, "llama3.2:1b", entries[0].ModelName)
	assert.Equal(t, "http://localhost:11434", entries[0].ModelParams.APIBase)
}
