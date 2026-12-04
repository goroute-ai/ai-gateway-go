package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/server"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/require"
)

func TestAdminListUsersPaginationBounds(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	require.NoError(t, repo.CreateOrganization(ctx, &domain.Organization{ID: "org-page", Name: "Pagination Org", IsActive: true}))
	for i := 0; i < 150; i++ {
		require.NoError(t, repo.CreateUser(ctx, &domain.User{
			ID:       fmt.Sprintf("usr-%03d", i),
			OrgID:    "org-page",
			Email:    fmt.Sprintf("user-%03d@page.example", i),
			Name:     fmt.Sprintf("User %03d", i),
			Role:     domain.RoleDeveloper,
			IsActive: true,
		}))
	}

	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "sk-gw-master-pagination-test"
	cfg.Auth.DefaultOrgID = "org-page"
	gw, err := server.New(cfg, repo, nil, nil)
	require.NoError(t, err)
	gw.StartWorkers(ctx)
	defer gw.Shutdown(ctx)
	ts := httptest.NewServer(gw.Handler())
	defer ts.Close()

	get := func(query string) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, ts.URL+"/admin/v1/users"+query, nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		var out map[string]any
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
		return resp.StatusCode, out
	}

	status, out := get("")
	require.Equal(t, http.StatusOK, status)
	require.Len(t, out["data"].([]any), server.DefaultListLimit)
	require.EqualValues(t, 150, out["total"])
	require.EqualValues(t, server.DefaultListLimit, out["limit"])
	require.EqualValues(t, 0, out["offset"])

	status, out = get("?limit=50&offset=100")
	require.Equal(t, http.StatusOK, status)
	require.Len(t, out["data"].([]any), 50)
	require.EqualValues(t, 50, out["limit"])
	require.EqualValues(t, 100, out["offset"])

	status, out = get("?limit=999999")
	require.Equal(t, http.StatusOK, status)
	require.Len(t, out["data"].([]any), 150)
	require.EqualValues(t, server.MaxListLimit, out["limit"])

	for _, query := range []string{"?limit=-1", "?limit=0", "?limit=abc", "?offset=-5", "?offset=abc"} {
		status, _ = get(query)
		require.Equal(t, http.StatusBadRequest, status, query)
	}
}
