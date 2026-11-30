package gateway

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestToDomainIdentity_AllowlistSemantics(t *testing.T) {
	t.Parallel()

	t.Run("RunPostChecks true preserves tri-state nil vs empty allowlists and defaults empty endpoints to wildcard", func(t *testing.T) {
		got := toDomainIdentity(&Identity{
			OrgID:             "org_1",
			TeamID:            "team_1",
			AllowedModels:     []string{},        // explicit empty -> deny all
			AllowedMCPServers: nil,               // nil -> inherit
			AllowedA2AAgents:  []string{"agent"}, // explicit allowlist
			AllowedEndpoints:  []string{},        // empty defaults to ["*"]
			RPMLimit:          30,
		}, true)
		require.NotNil(t, got)
		assert.NotNil(t, got.KeyAllowedModels)
		assert.Empty(t, got.KeyAllowedModels)
		assert.Nil(t, got.KeyAllowedMCPServers)
		assert.Equal(t, []string{"agent"}, got.KeyAllowedA2AAgents)
		assert.Equal(t, []string{"*"}, got.AllowedEndpoints)
		assert.Equal(t, 30, got.KeyRPMLimit)
	})

	t.Run("RunPostChecks true honors explicit AllowedEndpoints", func(t *testing.T) {
		got := toDomainIdentity(&Identity{
			OrgID:            "org_1",
			AllowedEndpoints: []string{"/v1/chat/completions"},
		}, true)
		require.NotNil(t, got)
		assert.Equal(t, []string{"/v1/chat/completions"}, got.AllowedEndpoints)
	})

	t.Run("RunPostChecks false skips inline allowlists and limits and defaults AllowedEndpoints to wildcard", func(t *testing.T) {
		got := toDomainIdentity(&Identity{
			OrgID:            "org_1",
			AllowedModels:    []string{"gpt-4o-mini"},
			AllowedEndpoints: []string{"/v1/chat/completions"},
			RPMLimit:         10,
			MaxBudgetMicros:  1_000_000,
		}, false)
		require.NotNil(t, got)
		assert.Nil(t, got.KeyAllowedModels)
		assert.Equal(t, []string{"*"}, got.AllowedEndpoints)
		assert.Zero(t, got.KeyRPMLimit)
		assert.Zero(t, got.KeyMaxBudgetMicros)
	})
}
