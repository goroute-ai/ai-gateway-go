package server

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestBatches_AttestedZeroCostAdmissionUnderExhaustedBudget(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	rf := storage.NewRedisFabric(mr.Addr(), "", 0)
	defer func() { _ = rf.Client().Close() }()

	mockUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-batch-0","object":"chat.completion","model":"qwen2.5:0.5b","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`))
	}))
	defer mockUp.Close()

	tmpDir := t.TempDir()
	cfg := config.Default()
	cfg.Server.Environment = "development"
	cfg.Server.FileStorageDir = tmpDir
	cfg.Auth.MasterAdminKey = "admin-secret-batch-zero"
	cfg.Security.Network.OutboundSSRF.AllowLoopbackHTTP = true
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true
	cfg.RateLimit.Enabled = true
	cfg.FinOps.AttestedZeroCostAdmission = "allow"

	repo := storage.NewMemoryRepository()
	srv, err := New(cfg, repo, rf, mockUp.Client())
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer srv.Shutdown(ctx)

	org := &domain.Organization{ID: "org-batch-zero", Name: "Batch Zero Org", Slug: "org-batch-zero", MaxBudgetMicros: 10, SpentMicros: 10, IsActive: true}
	if err := repo.CreateOrganization(ctx, org); err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	gm := &domain.GlobalModel{
		ID:                      "ollama/qwen2.5:0.5b",
		Provider:                domain.ProviderOllama,
		ModelName:               "qwen2.5:0.5b",
		DisplayName:             "Qwen 2.5 0.5B",
		SupportsInference:       true,
		LifecycleStatus:         domain.ModelStatusActive,
		PricingStatus:           domain.PricingStatusVerified,
		PricingProvenanceSource: "self-hosted-attested-zero",
		InputCostMicrosPer1M:    0,
		OutputCostMicrosPer1M:   0,
		SupportedOperations:     []domain.OperationType{domain.OperationChat},
	}
	if err := repo.UpsertGlobalModel(ctx, gm); err != nil {
		t.Fatalf("UpsertGlobalModel: %v", err)
	}

	var cred domain.ProviderCredential
	credBody, _ := json.Marshal(map[string]any{
		"org_id":   org.ID,
		"provider": "ollama",
		"name":     "local-ollama",
		"base_url": mockUp.URL,
		"api_key":  "ollama",
	})
	credReq := httptest.NewRequest(http.MethodPost, "/admin/v1/credentials", bytes.NewReader(credBody))
	credReq.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	credReq.Header.Set("Content-Type", "application/json")
	credRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(credRec, credReq)
	if credRec.Code != http.StatusCreated {
		t.Fatalf("create credential: %d %s", credRec.Code, credRec.Body.String())
	}
	_ = json.Unmarshal(credRec.Body.Bytes(), &cred)

	mg := &domain.ModelGroup{ID: "mg-batch-zero", OrgID: org.ID, Alias: "ollama-zero", RoutingStrategy: domain.StrategyRoundRobin, IsActive: true}
	if err := repo.CreateModelGroup(ctx, mg); err != nil {
		t.Fatalf("CreateModelGroup: %v", err)
	}
	if err := repo.CreateDeployment(ctx, &domain.Deployment{
		ID:            "dep-batch-zero",
		ModelGroupID:  mg.ID,
		GlobalModelID: gm.ID,
		CredentialID:  cred.ID,
		Weight:        100,
		Status:        domain.DeploymentStatusActive,
	}); err != nil {
		t.Fatalf("CreateDeployment: %v", err)
	}

	var vk domain.VirtualKey
	keyBody, _ := json.Marshal(map[string]any{
		"org_id":            org.ID,
		"name":              "batch-exhausted-key",
		"allowed_models":    []string{"*"},
		"allowed_endpoints": []string{"*"},
		"max_budget_micros": 1,
	})
	keyReq := httptest.NewRequest(http.MethodPost, "/admin/v1/keys", bytes.NewReader(keyBody))
	keyReq.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	keyReq.Header.Set("Content-Type", "application/json")
	keyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(keyRec, keyReq)
	if keyRec.Code != http.StatusCreated {
		t.Fatalf("create virtual key: %d %s", keyRec.Code, keyRec.Body.String())
	}
	_ = json.Unmarshal(keyRec.Body.Bytes(), &vk)
	// Exhaust the virtual key's monetary budget.
	storedVK, err := repo.GetVirtualKeyByID(ctx, vk.ID)
	if err != nil {
		t.Fatalf("GetVirtualKeyByID: %v", err)
	}
	storedVK.SpentMicros = 1
	if err := repo.UpdateVirtualKey(ctx, storedVK); err != nil {
		t.Fatalf("UpdateVirtualKey: %v", err)
	}
	// Also attach an exhausted rolling_24h window so acquireBatchItemQuota exercises WithoutDescriptorBudgets.
	if err := repo.UpsertBudgetWindowLimit(ctx, &domain.BudgetWindowLimit{
		ID:              "bwl-batch-zero",
		OrgID:           org.ID,
		ScopeType:       domain.QuotaScopeKey,
		ScopeID:         vk.ID,
		WindowType:      domain.BudgetWindowRolling24h,
		MaxBudgetMicros: 1,
		SpentMicros:     1,
	}); err != nil {
		t.Fatalf("UpsertBudgetWindowLimit: %v", err)
	}

	// Upload 1-line JSONL file targeting attested $0 alias.
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	_ = mw.WriteField("purpose", "batch")
	fw, _ := mw.CreateFormFile("file", "zero.jsonl")
	_, _ = fw.Write([]byte(`{"custom_id":"item-1","method":"POST","url":"/v1/chat/completions","body":{"model":"ollama-zero","messages":[{"role":"user","content":"hi"}],"max_tokens":8}}` + "\n"))
	_ = mw.Close()

	upReq := httptest.NewRequest(http.MethodPost, "/v1/files", &mp)
	upReq.Header.Set("Authorization", "Bearer "+vk.RawKey)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusCreated && upRec.Code != http.StatusOK {
		t.Fatalf("upload batch file failed: %d %s", upRec.Code, upRec.Body.String())
	}
	var upOut struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(upRec.Body.Bytes(), &upOut)
	if upOut.ID == "" {
		t.Fatalf("expected uploaded file ID, got %s", upRec.Body.String())
	}

	// 1. In default allow mode, attested $0 batch MUST be admitted (201 Created), never 503 budget_reservation_unavailable.
	batBody := `{"input_file_id":"` + upOut.ID + `","endpoint":"/v1/chat/completions","completion_window":"24h"}`
	batReq := httptest.NewRequest(http.MethodPost, "/v1/batches", strings.NewReader(batBody))
	batReq.Header.Set("Authorization", "Bearer "+vk.RawKey)
	batReq.Header.Set("Content-Type", "application/json")
	batRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(batRec, batReq)
	if batRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for attested $0 batch under exhausted budget, got %d %s", batRec.Code, batRec.Body.String())
	}
	var createdBatch struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(batRec.Body.Bytes(), &createdBatch)

	// Wait briefly for async batch item processing to finish cleanly (including acquireBatchItemQuota).
	deadline := time.Now().Add(3 * time.Second)
	var completed bool
	for time.Now().Before(deadline) {
		b, _ := repo.GetBatch(ctx, org.ID, createdBatch.ID)
		if b != nil && b.Status == "completed" && b.RequestCounts.Completed == 1 {
			completed = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !completed {
		b, _ := repo.GetBatch(ctx, org.ID, createdBatch.ID)
		t.Fatalf("expected attested $0 batch item to complete cleanly under exhausted rolling_24h window, got %+v", b)
	}

	// 2. Switching attested_zero_cost_admission to "deny" MUST fail closed (non-2xx).
	cfg.FinOps.AttestedZeroCostAdmission = "deny"
	denyReq := httptest.NewRequest(http.MethodPost, "/v1/batches", strings.NewReader(batBody))
	denyReq.Header.Set("Authorization", "Bearer "+vk.RawKey)
	denyReq.Header.Set("Content-Type", "application/json")
	denyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(denyRec, denyReq)
	if denyRec.Code < 400 {
		t.Fatalf("expected attested $0 batch rejected when attested_zero_cost_admission=deny, got %d %s", denyRec.Code, denyRec.Body.String())
	}
}

func TestAudioSpend_RecordsCanonicalResolvedModel(t *testing.T) {
	ctx := context.Background()
	mockOAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/audio/transcriptions") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"text":"hello","duration":1.0}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/audio/speech") {
			w.Header().Set("Content-Type", "audio/mpeg")
			_, _ = w.Write([]byte("ID3-mock-mp3"))
			return
		}
		http.NotFound(w, r)
	}))
	defer mockOAI.Close()

	cfg := config.Default()
	cfg.Server.Environment = "development"
	cfg.Auth.MasterAdminKey = "admin-secret-audio-spend"
	cfg.Security.Network.OutboundSSRF.AllowLoopbackHTTP = true
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true
	cfg.FinOps.FlushInterval = 25 * time.Millisecond

	repo := storage.NewMemoryRepository()
	srv, err := New(cfg, repo, nil, mockOAI.Client())
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	srv.spendWorker.Start(ctx)
	var shutdownOnce bool
	defer func() {
		if !shutdownOnce {
			srv.Shutdown(ctx)
		}
	}()

	org := &domain.Organization{ID: "org-audio-spend", Name: "Audio Spend Org", Slug: "org-audio-spend", IsActive: true}
	if err := repo.CreateOrganization(ctx, org); err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}

	var cred domain.ProviderCredential
	credBody, _ := json.Marshal(map[string]any{
		"org_id":   org.ID,
		"provider": "openai",
		"name":     "oai-audio",
		"base_url": mockOAI.URL + "/v1",
		"api_key":  "sk-test-audio",
	})
	credReq := httptest.NewRequest(http.MethodPost, "/admin/v1/credentials", bytes.NewReader(credBody))
	credReq.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	credReq.Header.Set("Content-Type", "application/json")
	credRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(credRec, credReq)
	if credRec.Code != http.StatusCreated {
		t.Fatalf("create credential: %d %s", credRec.Code, credRec.Body.String())
	}
	_ = json.Unmarshal(credRec.Body.Bytes(), &cred)

	gmSTT := &domain.GlobalModel{
		ID:                          "openai/whisper-1",
		Provider:                    domain.ProviderOpenAI,
		ModelName:                   "whisper-1",
		DisplayName:                 "Whisper 1",
		SupportsInference:           true,
		LifecycleStatus:             domain.ModelStatusActive,
		PricingStatus:               domain.PricingStatusVerified,
		PricingProvenanceSource:     "test",
		AudioSTTCostMicrosPerSecond: 100,
		SupportedOperations:         []domain.OperationType{domain.OperationAudioSTT},
		Capabilities:                domain.ModelCapabilities{AudioSTT: domain.CapabilitySupported},
	}
	gmTTS := &domain.GlobalModel{
		ID:                           "openai/tts-1",
		Provider:                     domain.ProviderOpenAI,
		ModelName:                    "tts-1",
		DisplayName:                  "TTS 1",
		SupportsInference:            true,
		LifecycleStatus:              domain.ModelStatusActive,
		PricingStatus:                domain.PricingStatusVerified,
		PricingProvenanceSource:      "test",
		AudioTTSCostMicrosPer1KChars: 15000,
		SupportedOperations:          []domain.OperationType{domain.OperationAudioTTS},
		Capabilities:                 domain.ModelCapabilities{AudioTTS: domain.CapabilitySupported},
	}
	if err := repo.UpsertGlobalModel(ctx, gmSTT); err != nil {
		t.Fatalf("UpsertGlobalModel STT: %v", err)
	}
	if err := repo.UpsertGlobalModel(ctx, gmTTS); err != nil {
		t.Fatalf("UpsertGlobalModel TTS: %v", err)
	}

	mgSTT := &domain.ModelGroup{ID: "mg-stt", OrgID: org.ID, Alias: "custom-stt-alias", RoutingStrategy: domain.StrategyRoundRobin, IsActive: true}
	mgTTS := &domain.ModelGroup{ID: "mg-tts", OrgID: org.ID, Alias: "custom-tts-alias", RoutingStrategy: domain.StrategyRoundRobin, IsActive: true}
	_ = repo.CreateModelGroup(ctx, mgSTT)
	_ = repo.CreateModelGroup(ctx, mgTTS)
	_ = repo.CreateDeployment(ctx, &domain.Deployment{ID: "dep-stt", ModelGroupID: mgSTT.ID, GlobalModelID: gmSTT.ID, CredentialID: cred.ID, Weight: 100, Status: domain.DeploymentStatusActive})
	_ = repo.CreateDeployment(ctx, &domain.Deployment{ID: "dep-tts", ModelGroupID: mgTTS.ID, GlobalModelID: gmTTS.ID, CredentialID: cred.ID, Weight: 100, Status: domain.DeploymentStatusActive})

	var vk domain.VirtualKey
	keyBody, _ := json.Marshal(map[string]any{
		"org_id":            org.ID,
		"name":              "audio-key",
		"allowed_models":    []string{"*"},
		"allowed_endpoints": []string{"*"},
	})
	keyReq := httptest.NewRequest(http.MethodPost, "/admin/v1/keys", bytes.NewReader(keyBody))
	keyReq.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	keyReq.Header.Set("Content-Type", "application/json")
	keyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(keyRec, keyReq)
	if keyRec.Code != http.StatusCreated {
		t.Fatalf("create key: %d %s", keyRec.Code, keyRec.Body.String())
	}
	_ = json.Unmarshal(keyRec.Body.Bytes(), &vk)

	// Call STT via custom alias.
	var sttBuf bytes.Buffer
	mw := multipart.NewWriter(&sttBuf)
	_ = mw.WriteField("model", "custom-stt-alias")
	fw, _ := mw.CreateFormFile("file", "clip.wav")
	_, _ = fw.Write([]byte("RIFF0000WAVEfmt "))
	_ = mw.Close()
	sttReq := httptest.NewRequest(http.MethodPost, "/v1/audio/transcriptions", &sttBuf)
	sttReq.Header.Set("Authorization", "Bearer "+vk.RawKey)
	sttReq.Header.Set("Content-Type", mw.FormDataContentType())
	sttRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(sttRec, sttReq)
	if sttRec.Code != http.StatusOK {
		t.Fatalf("STT failed: %d %s", sttRec.Code, sttRec.Body.String())
	}

	// Call TTS via custom alias.
	ttsReq := httptest.NewRequest(http.MethodPost, "/v1/audio/speech", strings.NewReader(`{"model":"custom-tts-alias","input":"hello world","voice":"alloy"}`))
	ttsReq.Header.Set("Authorization", "Bearer "+vk.RawKey)
	ttsReq.Header.Set("Content-Type", "application/json")
	ttsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(ttsRec, ttsReq)
	if ttsRec.Code != http.StatusOK {
		t.Fatalf("TTS failed: %d %s", ttsRec.Code, ttsRec.Body.String())
	}

	// Flush pending FinOps spend events deterministically via Shutdown.
	shutdownOnce = true
	srv.Shutdown(ctx)
	sum, err := repo.GetSpendSummary(ctx, org.ID)
	if err != nil {
		t.Fatalf("GetSpendSummary: %v", err)
	}
	if _, hasEmpty := sum.SpendByModel[""]; hasEmpty {
		t.Fatalf("spend_by_model contains empty model key: %+v", sum.SpendByModel)
	}
	if sum.SpendByModel["whisper-1"] <= 0 {
		t.Fatalf("expected whisper-1 in spend_by_model, got %+v", sum.SpendByModel)
	}
	if sum.SpendByModel["tts-1"] <= 0 {
		t.Fatalf("expected tts-1 in spend_by_model, got %+v", sum.SpendByModel)
	}
}

func TestReadyz_ReturnsServiceUnavailableWhileDraining(t *testing.T) {
	cfg := config.Default()
	srv, err := New(cfg, storage.NewMemoryRepository(), nil, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer srv.Shutdown(context.Background())

	rec1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200 /readyz before drain, got %d %s", rec1.Code, rec1.Body.String())
	}

	srv.SetDraining(true)
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec2.Code != http.StatusServiceUnavailable || !strings.Contains(rec2.Body.String(), "server_draining") {
		t.Fatalf("expected 503 server_draining on /readyz while draining, got %d %s", rec2.Code, rec2.Body.String())
	}

	srv.SetDraining(false)
	rec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200 /readyz after clearing drain, got %d", rec3.Code)
	}
}

func TestFileStorageDir_ConfigAndEnvPrecedence(t *testing.T) {
	cfgDir := filepath.Join(t.TempDir(), "cfg-files")
	envDir := filepath.Join(t.TempDir(), "env-files")
	legacyDir := filepath.Join(t.TempDir(), "legacy-files")

	t.Setenv("GATEWAY_FILE_STORAGE_DIR", envDir)
	t.Setenv("GOROUTE_FILES_DIR", legacyDir)

	cfg := config.Default()
	cfg.Server.FileStorageDir = cfgDir
	srv := &GatewayServer{cfg: cfg}
	if got := srv.fileStorageDir(); got != cfgDir {
		t.Fatalf("expected config file_storage_dir %q, got %q", cfgDir, got)
	}
	if _, err := os.Stat(cfgDir); err != nil {
		t.Fatalf("expected cfgDir created: %v", err)
	}

	cfg.Server.FileStorageDir = ""
	if got := srv.fileStorageDir(); got != envDir {
		t.Fatalf("expected GATEWAY_FILE_STORAGE_DIR %q, got %q", envDir, got)
	}

	t.Setenv("GATEWAY_FILE_STORAGE_DIR", "")
	if got := srv.fileStorageDir(); got != legacyDir {
		t.Fatalf("expected legacy GOROUTE_FILES_DIR %q, got %q", legacyDir, got)
	}
}
