package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestAuditM11RotateKEKEndpointCoversAllEncryptedRecords(t *testing.T) {
	ctx := context.Background()
	oldKey := strings.Repeat("1", 64)
	newKey := strings.Repeat("2", 64)
	oldVault, err := auth.NewVault(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	newVault, err := auth.NewVault(newKey)
	if err != nil {
		t.Fatal(err)
	}
	repo := storage.NewMemoryRepository()

	sessionData, sessionDEK, _ := oldVault.EncryptString("synthetic-oidc-token")
	byokData, byokDEK, _ := oldVault.EncryptString("synthetic-byok-token")
	pushData, pushDEK, _ := oldVault.EncryptString("synthetic-push-token")
	if err := repo.CreateOperatorSession(ctx, &domain.OperatorSession{
		ID: "session-rotation", UserID: "user-rotation", OrgID: "org-rotation", Role: "org_admin", CSRFToken: "synthetic-csrf",
		EncryptedIDToken: sessionData, EncryptedIDTokenDEK: sessionDEK, ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SetMCPUserCredential(ctx, &domain.MCPUserCredential{
		ID: "byok-rotation", ServerID: "server-rotation", UserID: "user-rotation", OrgID: "org-rotation", EncryptedToken: byokData, EncryptedDEK: byokDEK,
	}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SetA2APushNotificationConfig(ctx, &domain.A2APushNotificationConfig{
		ID: "push-rotation", TaskID: "task-rotation", TargetURL: "https://example.com/hook", AuthToken: "vault:" + pushData + ":" + pushDEK,
	}); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "sk-gw-master-kek-coverage-test"
	cfg.Auth.MasterEncryptionKey = oldKey
	srv, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown(context.Background())

	req := httptest.NewRequest(http.MethodPost, "/admin/v1/security/rotate-kek", strings.NewReader(`{"new_master_key":"`+newKey+`"}`))
	req.Header.Set("Authorization", "Bearer "+cfg.Auth.MasterAdminKey)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("rotation failed: %d %s", rec.Code, rec.Body.String())
	}
	var response struct {
		ActiveFingerprint string `json:"active_fingerprint"`
		Rewrapped         struct {
			Sessions int `json:"operator_sessions_rewrapped"`
			BYOK     int `json:"mcp_user_credentials_rewrapped"`
			Push     int `json:"a2a_push_notification_configs_rewrapped"`
		} `json:"rewrapped"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.ActiveFingerprint != newVault.Fingerprint() || response.Rewrapped.Sessions != 1 || response.Rewrapped.BYOK != 1 || response.Rewrapped.Push != 1 {
		t.Fatalf("incomplete rotation response: %s", rec.Body.String())
	}
	state, err := repo.GetKEKState(ctx)
	if err != nil || state.ActiveFingerprint != newVault.Fingerprint() {
		t.Fatalf("authoritative state was not committed: %+v, %v", state, err)
	}

	sess, _ := repo.GetOperatorSession(ctx, "session-rotation")
	if plain, err := newVault.DecryptString(sess.EncryptedIDToken, sess.EncryptedIDTokenDEK); err != nil || plain != "synthetic-oidc-token" {
		t.Fatalf("new KEK cannot decrypt operator session: %q, %v", plain, err)
	}
	byok, _ := repo.GetMCPUserCredential(ctx, "server-rotation", "user-rotation")
	if plain, err := newVault.DecryptString(byok.EncryptedToken, byok.EncryptedDEK); err != nil || plain != "synthetic-byok-token" {
		t.Fatalf("new KEK cannot decrypt BYOK credential: %q, %v", plain, err)
	}
	push, _ := repo.GetA2APushNotificationConfig(ctx, "task-rotation")
	parts := strings.SplitN(push.AuthToken, ":", 3)
	if len(parts) != 3 {
		t.Fatalf("malformed rotated push credential")
	}
	if plain, err := newVault.DecryptString(parts[1], parts[2]); err != nil || plain != "synthetic-push-token" {
		t.Fatalf("new KEK cannot decrypt push credential: %q, %v", plain, err)
	}
}
