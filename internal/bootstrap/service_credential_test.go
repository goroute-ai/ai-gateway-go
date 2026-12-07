package bootstrap

import (
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEncryptCredentialForProvider_FailClosedWithoutAPIKey(t *testing.T) {
	t.Parallel()

	vault, err := auth.NewVault(strings.Repeat("b", 64))
	require.NoError(t, err)
	svc := &Service{vault: vault}

	// Non-Ollama providers must fail closed rather than encrypting a placeholder credential.
	openAICred := &domain.ProviderCredential{ID: "cred-openai", OrgID: "org_1", Provider: domain.ProviderOpenAI}
	err = svc.encryptCredentialForProvider(openAICred, domain.ProviderOpenAI, "", "openai-bootstrap-1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing API key")
	assert.Empty(t, openAICred.EncryptedAPIKey)

	// Ollama allows an empty API key for unauthenticated local deployments.
	ollamaCred := &domain.ProviderCredential{ID: "cred-ollama", OrgID: "org_1", Provider: domain.ProviderOllama}
	require.NoError(t, svc.encryptCredentialForProvider(ollamaCred, domain.ProviderOllama, "", "ollama-bootstrap-1"))
}
