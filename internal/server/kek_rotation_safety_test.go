package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/a2a"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func seedAllEightEncryptedTables(t *testing.T, ctx context.Context, repo *storage.MemoryRepository, v *auth.Vault) {
	t.Helper()

	// 1. provider_credentials
	cred := &domain.ProviderCredential{ID: "cred-rot-1", OrgID: "org_default", Provider: domain.ProviderOpenAI, Name: "oai"}
	if err := v.EncryptCredential(cred, "provider-key-plain"); err != nil {
		t.Fatalf("EncryptCredential: %v", err)
	}
	if err := repo.CreateProviderCredential(ctx, cred); err != nil {
		t.Fatalf("CreateProviderCredential: %v", err)
	}

	// 2. mcp_servers
	mcpC, mcpD, err := v.EncryptString("mcp-server-secret-plain")
	if err != nil {
		t.Fatalf("EncryptString mcp: %v", err)
	}
	if err := repo.CreateMCPServer(ctx, &domain.MCPServer{
		ID: "mcp-rot-1", OrgID: "org_default", Name: "rot", Slug: "rot-mcp",
		EndpointURL: "https://mcp.example.com", AuthType: "static",
		EncryptedAuthSecret: mcpC, EncryptedAuthDEK: mcpD, IsActive: true,
	}); err != nil {
		t.Fatalf("CreateMCPServer: %v", err)
	}

	// 3. a2a_agents
	a2aC, a2aD, err := v.EncryptString("a2a-agent-secret-plain")
	if err != nil {
		t.Fatalf("EncryptString a2a: %v", err)
	}
	if err := repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID: "a2a-rot-1", OrgID: "org_default", Name: "rot-ag", Slug: "rot-ag",
		EndpointURL: "https://a2a.example.com", AuthType: "static",
		EncryptedAuthSecret: a2aC, EncryptedAuthDEK: a2aD, IsActive: true,
	}); err != nil {
		t.Fatalf("CreateA2AAgent: %v", err)
	}

	// 4. guardrail_definitions
	grC, grD, err := v.EncryptString(`{"token":"gr-secret-plain"}`)
	if err != nil {
		t.Fatalf("EncryptString guardrail: %v", err)
	}
	if err := repo.CreateGuardrailDefinition(ctx, &domain.GuardrailDefinition{
		ID: "gr-rot-1", OrgID: "org_default", Name: "rot-gr", Provider: "generic_http",
		EventHooks: []domain.GuardrailHook{domain.GuardrailHookPreCall},
		Enabled:    true, EncryptedSecrets: grC, EncryptedDEK: grD,
	}); err != nil {
		t.Fatalf("CreateGuardrailDefinition: %v", err)
	}

	// 5. virtual_keys (staged key)
	vkC, vkD, err := v.EncryptString("staged-vk-secret-plain")
	if err != nil {
		t.Fatalf("EncryptString staged vk: %v", err)
	}
	if err := repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID: "vk-rot-1", OrgID: "org_default", KeyHash: "hash-rot-1", KeyPrefix: "sk-gw-rot1",
		Name: "rot-vk", IsActive: true, StagedEncryptedRawKey: vkC, StagedKeyDEK: vkD,
	}); err != nil {
		t.Fatalf("CreateVirtualKey: %v", err)
	}

	// 6. operator_sessions
	sessC, sessD, err := v.EncryptString("oidc-id-token-plain")
	if err != nil {
		t.Fatalf("EncryptString session: %v", err)
	}
	if err := repo.CreateOperatorSession(ctx, &domain.OperatorSession{
		ID: "sess-rot-1", UserID: "usr-rot-1", OrgID: "org_default", Role: string(domain.OperatorRoleOrgAdmin),
		CSRFToken: "csrf-1", EncryptedIDToken: sessC, EncryptedIDTokenDEK: sessD,
		ExpiresAt: time.Now().UTC().Add(time.Hour), CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("CreateOperatorSession: %v", err)
	}

	// 7. mcp_user_credentials
	byokC, byokD, err := v.EncryptString("mcp-byok-secret-plain")
	if err != nil {
		t.Fatalf("EncryptString byok: %v", err)
	}
	if err := repo.SetMCPUserCredential(ctx, &domain.MCPUserCredential{
		ID: "byok-rot-1", ServerID: "mcp-rot-1", UserID: "usr-rot-1", OrgID: "org_default",
		EncryptedToken: byokC, EncryptedDEK: byokD,
	}); err != nil {
		t.Fatalf("SetMCPUserCredential: %v", err)
	}

	// 8. a2a_push_notification_configs
	pushC, pushD, err := v.EncryptString("a2a-push-token-plain")
	if err != nil {
		t.Fatalf("EncryptString push: %v", err)
	}
	if err := repo.SetA2APushNotificationConfig(ctx, &domain.A2APushNotificationConfig{
		ID: "push-rot-1", TaskID: "task-rot-1", TargetURL: "https://hooks.example.com/a2a",
		AuthToken: "vault:" + pushC + ":" + pushD, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SetA2APushNotificationConfig: %v", err)
	}
}

func assertVaultStringDecryptsWithAAD(t *testing.T, v *auth.Vault, label, cipherHex, dekHex string, aad []byte, want string) {
	t.Helper()
	got, err := v.DecryptStringWithAAD(cipherHex, dekHex, aad)
	if err != nil || got != want {
		t.Fatalf("%s decrypt under new KEK with AAD failed: got=%q want=%q err=%v", label, got, want, err)
	}
}

func assertAllEightTablesDecryptUnderNewKEKOnly(t *testing.T, ctx context.Context, repo *storage.MemoryRepository, newOnlyVault *auth.Vault) {
	t.Helper()
	// Strict AAD-only mode proves KEK rotation upgraded legacy nil-AAD rows to canonical AAD-bound envelopes.
	newOnlyVault.SetAllowLegacyAADFallback(false)

	cred, err := repo.GetProviderCredential(ctx, "cred-rot-1")
	if err != nil {
		t.Fatalf("GetProviderCredential: %v", err)
	}
	if got, err := newOnlyVault.DecryptCredential(cred); err != nil || got != "provider-key-plain" {
		t.Fatalf("provider_credentials decrypt under new KEK failed: got=%q err=%v", got, err)
	}

	mcpSrv, err := repo.GetMCPServer(ctx, "mcp-rot-1")
	if err != nil {
		t.Fatalf("GetMCPServer: %v", err)
	}
	assertVaultStringDecryptsWithAAD(t, newOnlyVault, "mcp_servers", mcpSrv.EncryptedAuthSecret, mcpSrv.EncryptedAuthDEK,
		auth.BuildVaultAAD("mcp_servers", "encrypted_auth_secret", mcpSrv.OrgID, mcpSrv.ID), "mcp-server-secret-plain")

	ag, err := repo.GetA2AAgent(ctx, "a2a-rot-1")
	if err != nil {
		t.Fatalf("GetA2AAgent: %v", err)
	}
	assertVaultStringDecryptsWithAAD(t, newOnlyVault, "a2a_agents", ag.EncryptedAuthSecret, ag.EncryptedAuthDEK,
		auth.BuildVaultAAD("a2a_agents", "encrypted_auth_secret", ag.OrgID, ag.ID), "a2a-agent-secret-plain")

	gd, err := repo.GetGuardrailDefinition(ctx, "gr-rot-1")
	if err != nil {
		t.Fatalf("GetGuardrailDefinition: %v", err)
	}
	assertVaultStringDecryptsWithAAD(t, newOnlyVault, "guardrail_definitions", gd.EncryptedSecrets, gd.EncryptedDEK,
		auth.BuildVaultAAD("guardrail_definitions", "encrypted_secrets", gd.OrgID, gd.ID), `{"token":"gr-secret-plain"}`)

	vk, err := repo.GetVirtualKeyByID(ctx, "vk-rot-1")
	if err != nil {
		t.Fatalf("GetVirtualKeyByID: %v", err)
	}
	assertVaultStringDecryptsWithAAD(t, newOnlyVault, "virtual_keys", vk.StagedEncryptedRawKey, vk.StagedKeyDEK,
		auth.BuildVaultAAD("virtual_keys", "staged_encrypted_raw_key", vk.OrgID, vk.ID), "staged-vk-secret-plain")

	sess, err := repo.GetOperatorSession(ctx, "sess-rot-1")
	if err != nil {
		t.Fatalf("GetOperatorSession: %v", err)
	}
	assertVaultStringDecryptsWithAAD(t, newOnlyVault, "operator_sessions", sess.EncryptedIDToken, sess.EncryptedIDTokenDEK,
		auth.BuildVaultAAD("operator_sessions", "encrypted_id_token", sess.OrgID, sess.ID), "oidc-id-token-plain")

	byok, err := repo.GetMCPUserCredential(ctx, "mcp-rot-1", "usr-rot-1")
	if err != nil {
		t.Fatalf("GetMCPUserCredential: %v", err)
	}
	assertVaultStringDecryptsWithAAD(t, newOnlyVault, "mcp_user_credentials", byok.EncryptedToken, byok.EncryptedDEK,
		auth.BuildVaultAAD("mcp_user_credentials", "encrypted_token", byok.OrgID, byok.ID), "mcp-byok-secret-plain")

	pushCfg, err := repo.GetA2APushNotificationConfig(ctx, "task-rot-1")
	if err != nil {
		t.Fatalf("GetA2APushNotificationConfig: %v", err)
	}
	rest := strings.TrimPrefix(pushCfg.AuthToken, "vault:")
	pCipher, pDEK, ok := strings.Cut(rest, ":")
	if !ok {
		t.Fatalf("malformed push AuthToken: %q", pushCfg.AuthToken)
	}
	assertVaultStringDecryptsWithAAD(t, newOnlyVault, "a2a_push_notification_configs", pCipher, pDEK,
		a2a.PushNotificationAuthAAD(pushCfg.TaskID), "a2a-push-token-plain")
}

func TestRotateKEK_RewrapsAllEightTablesAndPersistsAuthoritativeState(t *testing.T) {
	ctx := context.Background()
	oldKey := strings.Repeat("5e", 32)
	newKey := strings.Repeat("6f", 32)

	cfg := defaultTestConfig()
	cfg.Auth.MasterAdminKey = "sk-gw-master-admin-kek-8table-test"
	cfg.Auth.MasterEncryptionKey = oldKey
	cfg.Security.Vault.AllowLegacyAADFallback = new(true)
	mr := miniredis.RunT(t)
	rf := storage.NewRedisFabric(mr.Addr(), "", 0)
	defer rf.Client().Close()

	repo := storage.NewMemoryRepository()
	gw, err := New(cfg, repo, rf, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	gw.StartWorkers(ctx)
	defer gw.Shutdown(ctx)

	seedAllEightEncryptedTables(t, ctx, repo, gw.vault)

	ts := httptest.NewServer(gw.Handler())
	defer ts.Close()

	status, raw := doAdminTestJSON(t, ts, http.MethodPost, "/admin/v1/security/rotate-kek", cfg.Auth.MasterAdminKey, map[string]any{
		"new_master_key": newKey,
	})
	if status != http.StatusOK {
		t.Fatalf("rotate-kek status=%d want 200; body=%s", status, string(raw))
	}

	var resp struct {
		ActiveFingerprint string         `json:"active_fingerprint"`
		KEKVersion        int            `json:"kek_version"`
		Rewrapped         map[string]any `json:"rewrapped"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}

	for _, key := range []string{
		"credentials_rewrapped",
		"mcp_servers_rewrapped",
		"a2a_agents_rewrapped",
		"guardrails_rewrapped",
		"staged_virtual_keys_rewrapped",
		"operator_sessions_rewrapped",
		"mcp_user_creds_rewrapped",
		"a2a_push_configs_rewrapped",
	} {
		if got, ok := resp.Rewrapped[key].(float64); !ok || int(got) != 1 {
			t.Fatalf("expected rewrapped[%q]=1, got %v (full=%+v)", key, resp.Rewrapped[key], resp.Rewrapped)
		}
	}

	// Authoritative kek_state must match the rotated key.
	kekState, err := repo.GetKEKState(ctx)
	if err != nil || kekState == nil {
		t.Fatalf("GetKEKState failed: state=%v err=%v", kekState, err)
	}
	if kekState.ActiveFingerprint != resp.ActiveFingerprint || kekState.Version != 1 {
		t.Fatalf("unexpected kek_state: %+v", kekState)
	}

	// Prove ALL 8 persisted tables decrypt with ONLY the new KEK (no old KEK fallback).
	newOnlyVault, err := auth.NewVault(newKey)
	if err != nil {
		t.Fatalf("newOnlyVault: %v", err)
	}
	assertAllEightTablesDecryptUnderNewKEKOnly(t, ctx, repo, newOnlyVault)
}

type failingKEKStateRepo struct {
	storage.Repository
}

func (f *failingKEKStateRepo) GetKEKState(ctx context.Context) (*domain.KEKState, error) {
	return nil, storage.ErrNotFound
}

func (f *failingKEKStateRepo) UpsertKEKState(_ context.Context, _, _ string) (*domain.KEKState, error) {
	return nil, errors.New("simulated kek_state write failure")
}

func TestRotateKEK_FailsBeforePromoteKEKWhenKEKStatePersistenceFails(t *testing.T) {
	ctx := context.Background()
	oldKey := strings.Repeat("7a", 32)
	newKey := strings.Repeat("8b", 32)

	cfg := defaultTestConfig()
	cfg.Auth.MasterAdminKey = "sk-gw-master-admin-kek-state-fail"
	cfg.Auth.MasterEncryptionKey = oldKey
	mr := miniredis.RunT(t)
	rf := storage.NewRedisFabric(mr.Addr(), "", 0)
	defer rf.Client().Close()

	baseRepo := storage.NewMemoryRepository()
	wrappedRepo := &failingKEKStateRepo{Repository: baseRepo}

	gw, err := New(cfg, wrappedRepo, rf, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	gw.StartWorkers(ctx)
	defer gw.Shutdown(ctx)

	origFP := gw.vault.Fingerprint()
	ts := httptest.NewServer(gw.Handler())
	defer ts.Close()

	status, raw := doAdminTestJSON(t, ts, http.MethodPost, "/admin/v1/security/rotate-kek", cfg.Auth.MasterAdminKey, map[string]any{
		"new_master_key": newKey,
	})
	if status != http.StatusInternalServerError {
		t.Fatalf("expected 500 when kek_state persistence fails, got %d: %s", status, string(raw))
	}
	if !strings.Contains(string(raw), "kek_state_persist_failed") {
		t.Fatalf("expected kek_state_persist_failed error code, got: %s", string(raw))
	}
	if gw.vault.Fingerprint() != origFP {
		t.Fatalf("vault KEK was prematurely promoted despite kek_state persistence failure: got %s want %s", gw.vault.Fingerprint(), origFP)
	}
}
