package vault

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestVault_DecryptMalformedNonceAndTruncatedCiphertextNeverPanics(t *testing.T) {
	v, err := NewVault(strings.Repeat("a1", 32))
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}

	validCred := &domain.ProviderCredential{ID: "cred-valid"}
	if err := v.EncryptCredential(validCred, "provider-secret-value"); err != nil {
		t.Fatalf("EncryptCredential: %v", err)
	}

	cases := []struct {
		name string
		cred *domain.ProviderCredential
	}{
		{
			name: "short_dek_nonce",
			cred: &domain.ProviderCredential{
				ID:              "cred-short-dek-nonce",
				EncryptedAPIKey: validCred.EncryptedAPIKey,
				DataNonce:       validCred.DataNonce,
				EncryptedDEK:    validCred.EncryptedDEK,
				DEKNonce:        []byte{1, 2, 3},
			},
		},
		{
			name: "oversized_dek_nonce",
			cred: &domain.ProviderCredential{
				ID:              "cred-long-dek-nonce",
				EncryptedAPIKey: validCred.EncryptedAPIKey,
				DataNonce:       validCred.DataNonce,
				EncryptedDEK:    validCred.EncryptedDEK,
				DEKNonce:        make([]byte, 24),
			},
		},
		{
			name: "short_data_nonce",
			cred: &domain.ProviderCredential{
				ID:              "cred-short-data-nonce",
				EncryptedAPIKey: validCred.EncryptedAPIKey,
				DataNonce:       []byte{9, 8},
				EncryptedDEK:    validCred.EncryptedDEK,
				DEKNonce:        validCred.DEKNonce,
			},
		},
		{
			name: "truncated_encrypted_dek",
			cred: &domain.ProviderCredential{
				ID:              "cred-trunc-dek",
				EncryptedAPIKey: validCred.EncryptedAPIKey,
				DataNonce:       validCred.DataNonce,
				EncryptedDEK:    []byte{1, 2, 3, 4},
				DEKNonce:        validCred.DEKNonce,
			},
		},
		{
			name: "truncated_encrypted_api_key",
			cred: &domain.ProviderCredential{
				ID:              "cred-trunc-data",
				EncryptedAPIKey: []byte{1, 2, 3},
				DataNonce:       validCred.DataNonce,
				EncryptedDEK:    validCred.EncryptedDEK,
				DEKNonce:        validCred.DEKNonce,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plain, decErr := v.DecryptCredential(tc.cred)
			if decErr == nil {
				t.Fatalf("expected error for malformed credential %s, got plaintext %q", tc.name, plain)
			}
		})
	}

	// Also verify DecryptString rejects truncated ciphertext after 12-byte nonce without panicking.
	shortPacked := hex.EncodeToString(make([]byte, 14)) // 12-byte nonce + 2-byte ciphertext (< 16-byte GCM tag)
	if _, err := v.DecryptString(shortPacked, shortPacked); err == nil {
		t.Fatal("expected DecryptString to reject truncated ciphertext below GCM overhead")
	}
}

func TestVault_ReWrapVaultToken(t *testing.T) {
	oldVault, err := NewVault(strings.Repeat("1a", 32))
	if err != nil {
		t.Fatalf("oldVault: %v", err)
	}
	newVault, err := NewVault(strings.Repeat("2b", 32))
	if err != nil {
		t.Fatalf("newVault: %v", err)
	}

	cipherHex, dekHex, err := oldVault.EncryptString("push-webhook-bearer-secret")
	if err != nil {
		t.Fatalf("EncryptString: %v", err)
	}
	origToken := "vault:" + cipherHex + ":" + dekHex

	rewrapped, err := oldVault.ReWrapVaultToken(origToken, newVault)
	if err != nil {
		t.Fatalf("ReWrapVaultToken: %v", err)
	}
	if !strings.HasPrefix(rewrapped, "vault:") {
		t.Fatalf("unexpected rewrapped token format: %q", rewrapped)
	}
	rest := strings.TrimPrefix(rewrapped, "vault:")
	cHex, dHex, ok := strings.Cut(rest, ":")
	if !ok {
		t.Fatalf("malformed rewrapped token: %q", rewrapped)
	}
	plain, err := newVault.DecryptString(cHex, dHex)
	if err != nil || plain != "push-webhook-bearer-secret" {
		t.Fatalf("newVault decrypt failed: plain=%q err=%v", plain, err)
	}
	if _, oldErr := oldVault.DecryptString(cHex, dHex); oldErr == nil {
		t.Fatal("expected oldVault without new KEK to fail decrypting rewrapped token")
	}
	if _, badErr := oldVault.ReWrapVaultToken("vault:onlyonepart", newVault); badErr == nil {
		t.Fatal("expected malformed vault token to return error")
	}
}

func TestKEKCoordinator_CheckStagingFailsClosedOnCorruptHeartbeatAndPublishFailure(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	rf := storage.NewRedisFabric(mr.Addr(), "", 0)
	defer rf.Client().Close()

	oldVault, err := NewVault(strings.Repeat("3c", 32))
	if err != nil {
		t.Fatalf("oldVault: %v", err)
	}
	newVault, err := NewVault(strings.Repeat("4d", 32))
	if err != nil {
		t.Fatalf("newVault: %v", err)
	}
	candidateFP := newVault.Fingerprint()

	coord := NewKEKCoordinator("pod-self", oldVault, storage.NewMemoryRepository(), rf)

	// 1. Corrupt peer heartbeat JSON must fail closed instead of being silently ignored.
	mr.HSet(kekHeartbeatHashKey, "pod-corrupt", "{not-valid-json")
	rep := coord.CheckStaging(ctx, candidateFP)
	if rep.Verified || rep.AllStaged || rep.CheckError != "corrupt_replica_heartbeat" {
		t.Fatalf("expected fail-closed corrupt_replica_heartbeat, got %+v", rep)
	}

	// 2. Replace with valid staged peer heartbeat -> verified and all_staged.
	mr.HDel(kekHeartbeatHashKey, "pod-corrupt")
	stagedPeerVault, err := NewVaultWithPreviousKeys(strings.Repeat("3c", 32), []string{strings.Repeat("4d", 32)})
	if err != nil {
		t.Fatalf("stagedPeerVault: %v", err)
	}
	peerCoord := NewKEKCoordinator("pod-peer", stagedPeerVault, storage.NewMemoryRepository(), rf)
	if err := peerCoord.publishHeartbeat(ctx); err != nil {
		t.Fatalf("peer publishHeartbeat: %v", err)
	}
	rep = coord.CheckStaging(ctx, candidateFP)
	if !rep.Verified || !rep.AllStaged || len(rep.LiveReplicas) != 2 {
		t.Fatalf("expected verified all_staged across 2 replicas, got %+v", rep)
	}

	// 3. Stale peer with zero/old timestamp is pruned, while self must still be present.
	mr.HSet(kekHeartbeatHashKey, "pod-stale", `{"replica_id":"pod-stale","primary_fp":"old","updated_at":"`+time.Now().Add(-10*time.Minute).UTC().Format(time.RFC3339)+`"}`)
	rep = coord.CheckStaging(ctx, candidateFP)
	if !rep.Verified || !rep.AllStaged {
		t.Fatalf("expected stale peer pruned and live peers verified, got %+v", rep)
	}

	// 4. Redis down -> publishHeartbeat fails closed with replica_heartbeats_unavailable.
	mr.Close()
	rep = coord.CheckStaging(ctx, candidateFP)
	if rep.Verified || rep.AllStaged || rep.CheckError != "replica_heartbeats_unavailable" {
		t.Fatalf("expected fail-closed replica_heartbeats_unavailable on Redis outage, got %+v", rep)
	}
}
