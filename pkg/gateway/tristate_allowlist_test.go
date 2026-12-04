package gateway_test

import (
	"encoding/json"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/pkg/gateway"
	"github.com/stretchr/testify/require"
)

func TestVirtualKeyRequestPreservesTriStateAllowlists(t *testing.T) {
	denyAll, err := json.Marshal(gateway.VirtualKeyRequest{
		Name:             "deny-all",
		AllowedModels:    []string{},
		AllowedEndpoints: []string{},
	})
	require.NoError(t, err)

	var denyPayload map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(denyAll, &denyPayload))
	require.Equal(t, "[]", string(denyPayload["allowed_models"]))
	require.Equal(t, "[]", string(denyPayload["allowed_endpoints"]))

	inherit, err := json.Marshal(gateway.VirtualKeyRequest{Name: "inherit"})
	require.NoError(t, err)

	var inheritPayload map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(inherit, &inheritPayload))
	require.Equal(t, "null", string(inheritPayload["allowed_models"]))
	require.Equal(t, "null", string(inheritPayload["allowed_endpoints"]))
}

func TestCreateRequestTriStateAllowlistsEncodeEmptySlice(t *testing.T) {
	teamPayload, err := json.Marshal(gateway.TeamCreateRequest{Name: "team", AllowedModels: []string{}})
	require.NoError(t, err)
	var team map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(teamPayload, &team))
	require.Equal(t, "[]", string(team["allowed_models"]))

	endUserPayload, err := json.Marshal(gateway.EndUserUpsertRequest{EndUserID: "u1", AllowedModels: []string{}})
	require.NoError(t, err)
	var endUser map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(endUserPayload, &endUser))
	require.Equal(t, "[]", string(endUser["allowed_models"]))
}
