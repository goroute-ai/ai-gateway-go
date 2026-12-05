package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/require"
)

func setupRemoteBatchFixture(t *testing.T) (*GatewayServer, *storage.MemoryRepository, *domain.Organization, *domain.VirtualKey) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	repo := storage.NewMemoryRepository()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-remote-batch",
			"object":  "chat.completion",
			"created": time.Now().Unix(),
			"model":   "allowed-m",
			"choices": []map[string]any{{
				"index":         0,
				"message":       map[string]any{"role": "assistant", "content": "ok"},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{"prompt_tokens": 2, "completion_tokens": 2, "total_tokens": 4},
		})
	}))
	t.Cleanup(upstream.Close)

	adminKey := "sk-gw-" + strings.Repeat("a", 24)
	cfg := config.Default()
	cfg.Server.FileStorageDir = dir
	cfg.Auth.MasterAdminKey = adminKey
	cfg.Auth.MasterEncryptionKey = strings.Repeat("b", 64)
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true

	srv, err := New(cfg, repo, nil, upstream.Client())
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

	org := &domain.Organization{ID: "org-remote-batch", Name: "Remote Batch Org", Slug: "remote-batch-org", IsActive: true}
	require.NoError(t, repo.CreateOrganization(ctx, org))

	credPayload, _ := json.Marshal(map[string]any{
		"org_id":   org.ID,
		"provider": "openai",
		"name":     "openai-remote-batch",
		"base_url": upstream.URL + "/v1",
		"api_key":  "test-upstream-" + strings.Repeat("c", 16),
	})
	credReq := httptest.NewRequest(http.MethodPost, "/admin/v1/credentials", bytes.NewReader(credPayload))
	credReq.Header.Set("Authorization", "Bearer "+adminKey)
	credReq.Header.Set("Content-Type", "application/json")
	credRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(credRec, credReq)
	require.Equal(t, http.StatusCreated, credRec.Code, credRec.Body.String())

	var cred domain.ProviderCredential
	require.NoError(t, json.Unmarshal(credRec.Body.Bytes(), &cred))

	gm := &domain.GlobalModel{
		ID:                "openai/allowed-m",
		Provider:          domain.ProviderOpenAI,
		ModelName:         "allowed-m",
		SupportsInference: true,
		LifecycleStatus:   domain.ModelStatusActive,
		PricingStatus:     domain.PricingStatusVerified,
	}
	require.NoError(t, repo.UpsertGlobalModel(ctx, gm))

	mg := &domain.ModelGroup{
		ID:              "mg-allowed",
		OrgID:           org.ID,
		Alias:           "allowed-m",
		RoutingStrategy: domain.StrategyWeightedShuffle,
		IsActive:        true,
	}
	require.NoError(t, repo.CreateModelGroup(ctx, mg))

	dep := &domain.Deployment{
		ID:             "dep-allowed",
		ModelGroupID:   mg.ID,
		GlobalModelID:  gm.ID,
		CredentialID:   cred.ID,
		DeploymentName: "dep-allowed",
		Weight:         100,
		Status:         domain.DeploymentStatusActive,
		Tags:           []string{"tier:public"},
		GlobalModel:    gm,
		Credential:     &cred,
	}
	require.NoError(t, repo.CreateDeployment(ctx, dep))

	vk := &domain.VirtualKey{
		ID:                 "vk-restricted",
		OrgID:              org.ID,
		Name:               "restricted-batch-vk",
		KeyPrefix:          "sk-gw-test",
		KeyHash:            strings.Repeat("d", 64),
		IsActive:           true,
		AllowedModels:      []string{"allowed-m"},
		AllowedRoutingTags: []string{"tier:public"},
	}
	require.NoError(t, repo.CreateVirtualKey(ctx, vk))

	inputPath := filepath.Join(dir, "remote_batch.jsonl")
	jsonl := strings.Join([]string{
		`{"custom_id":"ok-1","method":"POST","url":"/v1/chat/completions","body":{"model":"allowed-m","messages":[{"role":"user","content":"hi"}]}}`,
		`{"custom_id":"bad-tag","method":"POST","url":"/v1/chat/completions","body":{"model":"allowed-m","messages":[{"role":"user","content":"hi"}],"goroute_extensions":{"tags":["tier:secret"]}}}`,
		`{"custom_id":"bad-model","method":"POST","url":"/v1/chat/completions","body":{"model":"forbidden-m","messages":[{"role":"user","content":"hi"}]}}`,
	}, "\n") + "\n"
	require.NoError(t, os.WriteFile(inputPath, []byte(jsonl), 0o600))
	require.NoError(t, repo.CreateFile(ctx, &domain.CanonicalFile{
		ID: "file-remote", OrgID: org.ID, Filename: "remote_batch.jsonl", Purpose: "batch",
		Status: "uploaded", StoragePath: inputPath,
	}))

	return srv, repo, org, vk
}

// TestBatchWorker_RemoteClaimHydratesVirtualKeyPolicy verifies that when a
// remote replica claims a batch lease without local in-memory override state,
// processBatchJob re-authenticates the submitting virtual key from storage so
// AllowedRoutingTags and AllowedModels remain enforced and revoked keys fail
// closed.
func TestBatchWorker_RemoteClaimHydratesVirtualKeyPolicy(t *testing.T) {
	ctx := context.Background()
	srv, repo, org, vk := setupRemoteBatchFixture(t)

	// 1. Remote claim (no in-memory override) must hydrate VK policies and reject bad-tag + bad-model.
	batch1 := &domain.CanonicalBatch{
		ID: "batch-remote-1", OrgID: org.ID, VirtualKeyID: vk.ID, InputFileID: "file-remote",
		Endpoint: "/v1/chat/completions", Status: "validating", CompletionWindow: "24h", CreatedAt: time.Now().UTC(),
	}
	require.NoError(t, repo.CreateBatch(ctx, batch1))
	claimed1, err := repo.ClaimNextBatchJob(ctx, "replica-2", time.Minute, 4)
	require.NoError(t, err)
	require.NotNil(t, claimed1)
	srv.batchPool.runJob(ctx, claimed1)

	final1, err := repo.GetBatch(ctx, org.ID, batch1.ID)
	require.NoError(t, err)
	require.NotNil(t, final1)
	require.Equal(t, "completed", final1.Status, "last_error=%q", final1.LastError)
	require.NotEmpty(t, final1.OutputFileID)

	outFile, err := repo.GetFile(ctx, org.ID, final1.OutputFileID)
	require.NoError(t, err)
	outBytes, err := os.ReadFile(outFile.StoragePath)
	require.NoError(t, err)
	outStr := string(outBytes)
	require.Contains(t, outStr, `"ok-1"`)
	require.Contains(t, outStr, `"routing_tag_not_allowed"`)
	require.Contains(t, outStr, `"model_not_permitted"`)

	// 2. Revoking the virtual key before a remote replica claims the batch must fail closed.
	vk.IsActive = false
	require.NoError(t, repo.UpdateVirtualKey(ctx, vk))
	batch2 := &domain.CanonicalBatch{
		ID: "batch-remote-revoked", OrgID: org.ID, VirtualKeyID: vk.ID, InputFileID: "file-remote",
		Endpoint: "/v1/chat/completions", Status: "validating", CompletionWindow: "24h", CreatedAt: time.Now().UTC(),
	}
	require.NoError(t, repo.CreateBatch(ctx, batch2))
	claimed2, err := repo.ClaimNextBatchJob(ctx, "replica-2", time.Minute, 4)
	require.NoError(t, err)
	require.NotNil(t, claimed2)
	srv.batchPool.runJob(ctx, claimed2)

	final2, err := repo.GetBatch(ctx, org.ID, batch2.ID)
	require.NoError(t, err)
	require.NotNil(t, final2)
	require.Equal(t, "failed", final2.Status)
	require.Contains(t, final2.LastError, "unavailable or revoked")
}
