package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/server"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/require"
)

func TestAudioSTTSettlesActualCostToRedisBudget(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	cfg := defaultTestConfig()
	cfg.Auth.MasterAdminKey = "admin_secret_key"
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true

	audioSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"text":"billing check","duration":3.5}`))
	}))
	defer audioSrv.Close()

	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	t.Cleanup(func() { _ = fabric.Close() })

	gw, err := server.New(cfg, repo, fabric, audioSrv.Client())
	require.NoError(t, err)
	t.Cleanup(func() { _ = gw.Shutdown(context.Background()) })
	handler := gw.Handler()

	org := &domain.Organization{ID: "org-audio-billing", Name: "Audio Billing", Slug: "audio-billing", IsActive: true}
	require.NoError(t, repo.CreateOrganization(ctx, org))

	keyBody, _ := json.Marshal(map[string]any{
		"org_id":            org.ID,
		"name":              "audio-billing-key",
		"max_budget_micros": 1_000_000,
		"allowed_endpoints": []string{"*"},
		"allowed_models":    []string{"*"},
	})
	keyReq, _ := http.NewRequest(http.MethodPost, "/admin/v1/keys", bytes.NewReader(keyBody))
	keyReq.Header.Set("Authorization", "Bearer admin_secret_key")
	keyReq.Header.Set("Content-Type", "application/json")
	keyRec := httptest.NewRecorder()
	handler.ServeHTTP(keyRec, keyReq)
	require.Equal(t, http.StatusCreated, keyRec.Code, keyRec.Body.String())
	var issuedKey domain.VirtualKey
	require.NoError(t, json.Unmarshal(keyRec.Body.Bytes(), &issuedKey))

	var cred domain.ProviderCredential
	credBody, _ := json.Marshal(map[string]any{
		"org_id":   org.ID,
		"provider": "openai",
		"name":     "openai-audio-billing",
		"base_url": audioSrv.URL + "/v1",
		"api_key":  "sk-openai-audio-billing",
	})
	credReq, _ := http.NewRequest(http.MethodPost, "/admin/v1/credentials", bytes.NewReader(credBody))
	credReq.Header.Set("Authorization", "Bearer admin_secret_key")
	credReq.Header.Set("Content-Type", "application/json")
	credRec := httptest.NewRecorder()
	handler.ServeHTTP(credRec, credReq)
	require.Equal(t, http.StatusCreated, credRec.Code, credRec.Body.String())
	require.NoError(t, json.Unmarshal(credRec.Body.Bytes(), &cred))

	sttGM := &domain.GlobalModel{
		ID:                          "openai/whisper-1",
		Provider:                    domain.ProviderOpenAI,
		ModelName:                   "whisper-1",
		SupportsInference:           true,
		LifecycleStatus:             domain.ModelStatusActive,
		PricingStatus:               domain.PricingStatusVerified,
		PricingProvenanceSource:     "test-suite",
		AudioSTTCostMicrosPerSecond: 100,
		Capabilities:                domain.ModelCapabilities{AudioSTT: domain.CapabilitySupported},
	}
	require.NoError(t, repo.UpsertGlobalModel(ctx, sttGM))
	sttMG := &domain.ModelGroup{ID: "mg-whisper-billing", OrgID: org.ID, Alias: "whisper-1", IsActive: true}
	require.NoError(t, repo.CreateModelGroup(ctx, sttMG))
	dep := &domain.Deployment{
		ID: "dep-whisper-billing", ModelGroupID: sttMG.ID, GlobalModelID: sttGM.ID,
		DeploymentName: "whisper-billing", Status: domain.DeploymentStatusActive,
		GlobalModel: sttGM, Credential: &cred,
	}
	require.NoError(t, repo.CreateDeployment(ctx, dep))

	bodyBuf := &bytes.Buffer{}
	mpWriter := multipart.NewWriter(bodyBuf)
	_ = mpWriter.WriteField("model", "whisper-1")
	filePart, err := mpWriter.CreateFormFile("file", "test.mp3")
	require.NoError(t, err)
	_, _ = filePart.Write([]byte("fake-audio-bytes-data"))
	require.NoError(t, mpWriter.Close())

	req, _ := http.NewRequest(http.MethodPost, "/v1/audio/transcriptions", bodyBuf)
	req.Header.Set("Authorization", "Bearer "+issuedKey.RawKey)
	req.Header.Set("Content-Type", mpWriter.FormDataContentType())
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	spendKey := "gw:spend:{org:" + org.ID + "}:key:" + issuedKey.ID
	stored, err := mr.Get(spendKey)
	require.NoError(t, err, "expected live Redis spend key %s", spendKey)
	if stored != "350" {
		t.Fatalf("live Redis spend = %s, want 350 (actual STT micros, not $0)", stored)
	}
}
