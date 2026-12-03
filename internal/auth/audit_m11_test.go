package auth

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestAuditM11MalformedCredentialCiphertextReturnsError(t *testing.T) {
	vault, err := NewVault(strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	newVault, err := NewVault(strings.Repeat("b", 64))
	if err != nil {
		t.Fatal(err)
	}

	base := &domain.ProviderCredential{}
	if err := vault.EncryptCredential(base, "synthetic-provider-secret"); err != nil {
		t.Fatalf("encrypt credential: %v", err)
	}
	clone := func() *domain.ProviderCredential {
		cp := *base
		cp.EncryptedAPIKey = append([]byte(nil), base.EncryptedAPIKey...)
		cp.DataNonce = append([]byte(nil), base.DataNonce...)
		cp.EncryptedDEK = append([]byte(nil), base.EncryptedDEK...)
		cp.DEKNonce = append([]byte(nil), base.DEKNonce...)
		return &cp
	}
	cases := []struct {
		name        string
		mutate      func(*domain.ProviderCredential)
		rewrapFails bool
	}{
		{name: "nil DEK nonce", mutate: func(c *domain.ProviderCredential) { c.DEKNonce = nil }, rewrapFails: true},
		{name: "short DEK nonce", mutate: func(c *domain.ProviderCredential) { c.DEKNonce = []byte{1, 2} }, rewrapFails: true},
		{name: "oversized data nonce", mutate: func(c *domain.ProviderCredential) { c.DataNonce = make([]byte, 128) }},
		{name: "truncated DEK", mutate: func(c *domain.ProviderCredential) { c.EncryptedDEK = c.EncryptedDEK[:2] }, rewrapFails: true},
		{name: "truncated data", mutate: func(c *domain.ProviderCredential) { c.EncryptedAPIKey = c.EncryptedAPIKey[:2] }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decryptCred := clone()
			tc.mutate(decryptCred)
			if _, err := vault.DecryptCredential(decryptCred); err == nil {
				t.Fatal("expected malformed credential decryption to return an error")
			}
			rewrapCred := clone()
			tc.mutate(rewrapCred)
			_, rewrapErr := vault.ReWrapCredential(rewrapCred, newVault)
			if tc.rewrapFails && rewrapErr == nil {
				t.Fatal("expected malformed wrapped DEK rewrap to return an error")
			}
			if !tc.rewrapFails && rewrapErr != nil {
				t.Fatalf("rewrap must not decrypt data ciphertext: %v", rewrapErr)
			}
		})
	}
}

func TestAuditM11HeartbeatVerificationFailsClosed(t *testing.T) {
	ctx := context.Background()
	vault, err := NewVault(strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	mr := miniredis.RunT(t)
	fabric := storage.NewRedisFabric(mr.Addr(), "", 0)
	defer func() { _ = fabric.Client().Close() }()
	coordinator := NewKEKCoordinator("pod-self", vault, storage.NewMemoryRepository(), fabric)
	candidate := strings.Repeat("b", 64)

	mr.SetError("WRITE heartbeat writes denied")
	report := coordinator.CheckStaging(ctx, candidate)
	if report.Verified || report.AllStaged || report.CheckError != "replica_heartbeat_publish_failed" {
		t.Fatalf("heartbeat publication failure was not fail-closed: %+v", report)
	}
	mr.SetError("")

	for _, tc := range []struct {
		name      string
		payload   string
		updatedAt time.Time
		wantCode  string
	}{
		{name: "missing self heartbeat", wantCode: "self_heartbeat_missing"},
		{name: "malformed self heartbeat", payload: "{", wantCode: "self_heartbeat_invalid"},
		{name: "stale self heartbeat", payload: "stale", updatedAt: time.Now().Add(-time.Hour), wantCode: "self_heartbeat_stale"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mr.FlushAll()
			if tc.payload != "" {
				hb := KEKReplicaHeartbeat{ReplicaID: "pod-self", PrimaryFP: vault.Fingerprint(), UpdatedAt: tc.updatedAt}
				payload := tc.payload
				if tc.updatedAt.IsZero() == false {
					encoded, _ := json.Marshal(hb)
					payload = string(encoded)
				}
				if err := fabric.Client().HSet(ctx, kekHeartbeatHashKey, "pod-self", payload).Err(); err != nil {
					t.Fatal(err)
				}
			}
			report := coordinator.readStagingReport(ctx, candidate)
			if report.Verified || report.AllStaged || report.CheckError != tc.wantCode {
				t.Fatalf("expected %s, got %+v", tc.wantCode, report)
			}
		})
	}
}
