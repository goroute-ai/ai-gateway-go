package storage_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestAuditM11RotationCoversSessionBYOKAndPushCredentials(t *testing.T) {
	ctx := context.Background()
	oldVault, err := auth.NewVault(strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	newVault, err := auth.NewVault(strings.Repeat("b", 64))
	if err != nil {
		t.Fatal(err)
	}
	sessionData, sessionDEK, err := oldVault.EncryptString("synthetic-oidc-id-token")
	if err != nil {
		t.Fatal(err)
	}
	byokData, byokDEK, err := oldVault.EncryptString("synthetic-user-mcp-token")
	if err != nil {
		t.Fatal(err)
	}
	pushData, pushDEK, err := oldVault.EncryptString("synthetic-push-token")
	if err != nil {
		t.Fatal(err)
	}

	repo := storage.NewMemoryRepository()
	if err := repo.CreateOperatorSession(ctx, &domain.OperatorSession{
		ID: "session-1", UserID: "user-1", OrgID: "org-1", Role: "org_admin", CSRFToken: "synthetic-csrf",
		EncryptedIDToken: sessionData, EncryptedIDTokenDEK: sessionDEK, ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SetMCPUserCredential(ctx, &domain.MCPUserCredential{
		ID: "byok-1", ServerID: "server-1", UserID: "user-1", OrgID: "org-1", EncryptedToken: byokData, EncryptedDEK: byokDEK,
	}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SetA2APushNotificationConfig(ctx, &domain.A2APushNotificationConfig{
		ID: "push-1", TaskID: "task-1", TargetURL: "https://example.com/hook", AuthToken: "vault:" + pushData + ":" + pushDEK,
	}); err != nil {
		t.Fatal(err)
	}

	summary, state, err := repo.RotateKEKsTransactionally(ctx, newVault.Fingerprint(), "test-admin", func(batch storage.KEKRotationBatch) (storage.KEKRotationBatch, error) {
		var out storage.KEKRotationBatch
		for _, sess := range batch.OperatorSessions {
			cp := *sess
			cp.EncryptedIDTokenDEK, err = oldVault.ReWrapString(sess.EncryptedIDTokenDEK, newVault)
			if err != nil {
				return out, err
			}
			out.OperatorSessions = append(out.OperatorSessions, &cp)
		}
		for _, cred := range batch.MCPUserCredentials {
			cp := *cred
			cp.EncryptedDEK, err = oldVault.ReWrapString(cred.EncryptedDEK, newVault)
			if err != nil {
				return out, err
			}
			out.MCPUserCredentials = append(out.MCPUserCredentials, &cp)
		}
		for _, cfg := range batch.A2APushNotificationConfigs {
			parts := strings.SplitN(cfg.AuthToken, ":", 3)
			if len(parts) != 3 {
				return out, errors.New("malformed test push credential")
			}
			newDEK, err := oldVault.ReWrapString(parts[2], newVault)
			if err != nil {
				return out, err
			}
			cp := *cfg
			cp.AuthToken = "vault:" + parts[1] + ":" + newDEK
			out.A2APushNotificationConfigs = append(out.A2APushNotificationConfigs, &cp)
		}
		return out, nil
	})
	if err != nil {
		t.Fatalf("rotate all encrypted records: %v", err)
	}
	if summary.OperatorSessionsRewrapped != 1 || summary.MCPUserCredentialsRewrapped != 1 || summary.A2APushNotificationConfigsRewrapped != 1 {
		t.Fatalf("missing rotation coverage: %+v", summary)
	}
	if state == nil || state.ActiveFingerprint != newVault.Fingerprint() {
		t.Fatalf("authoritative state not committed with rotation: %+v", state)
	}

	sess, _ := repo.GetOperatorSession(ctx, "session-1")
	if sess.EncryptedIDTokenDEK == sessionDEK {
		t.Fatal("operator session DEK was not changed")
	}
	if plain, err := newVault.DecryptString(sess.EncryptedIDToken, sess.EncryptedIDTokenDEK); err != nil || plain != "synthetic-oidc-id-token" {
		t.Fatalf("new-KEK-only session decrypt failed: %q, %v", plain, err)
	}
	byok, _ := repo.GetMCPUserCredential(ctx, "server-1", "user-1")
	if byok.EncryptedDEK == byokDEK {
		t.Fatal("MCP BYOK DEK was not changed")
	}
	if plain, err := newVault.DecryptString(byok.EncryptedToken, byok.EncryptedDEK); err != nil || plain != "synthetic-user-mcp-token" {
		t.Fatalf("new-KEK-only BYOK decrypt failed: %q, %v", plain, err)
	}
	push, _ := repo.GetA2APushNotificationConfig(ctx, "task-1")
	parts := strings.SplitN(push.AuthToken, ":", 3)
	if len(parts) != 3 || parts[2] == pushDEK {
		t.Fatalf("push DEK was not changed: %q", push.AuthToken)
	}
	if plain, err := newVault.DecryptString(parts[1], parts[2]); err != nil || plain != "synthetic-push-token" {
		t.Fatalf("new-KEK-only push decrypt failed: %q, %v", plain, err)
	}

	_, _, err = repo.RotateKEKsTransactionally(ctx, "rollback-fingerprint", "test-admin", func(batch storage.KEKRotationBatch) (storage.KEKRotationBatch, error) {
		return storage.KEKRotationBatch{}, errors.New("injected rotation failure")
	})
	if err == nil {
		t.Fatal("expected injected rollback failure")
	}
	unchanged, _ := repo.GetOperatorSession(ctx, "session-1")
	if unchanged.EncryptedIDTokenDEK != sess.EncryptedIDTokenDEK {
		t.Fatal("rollback changed the operator session DEK")
	}
	state, err = repo.GetKEKState(ctx)
	if err != nil || state.ActiveFingerprint != newVault.Fingerprint() {
		t.Fatalf("rollback changed authoritative state: %+v, %v", state, err)
	}
}
