package auth

import (
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestNewServiceWithDeps(t *testing.T) {
	t.Parallel()

	repo := storage.NewMemoryRepository()
	jitFalse := false
	fixedNow := time.Date(2026, 6, 1, 15, 30, 0, 0, time.UTC)
	vault, err := NewVault("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	jwtVerifier := NewJWTVerifier(JWTConfig{Issuer: "https://issuer.example.com"})
	sessionMgr := NewSessionManager(repo, nil, []byte("session-test-secret"), time.Hour)

	invalidationCount := 0
	svc := NewServiceWithDeps(ServiceDeps{
		Store:                       repo,
		MasterAdminKey:              "admin-test-key",
		MasterEncryptionKey:         "0123456789abcdef0123456789abcdef",
		Vault:                       vault,
		L1TTL:                       20 * time.Second,
		L2TTL:                       2 * time.Minute,
		AllowMasterKeyDataPlane:     true,
		CustomAPIKeyHeader:          " X-Custom-Key ",
		RequireClientAppHeader:      true,
		AllowViewerControlPlaneRead: true,
		JITRequireMembership:        &jitFalse,
		JWTVerifier:                 jwtVerifier,
		SessionManager:              sessionMgr,
		ReplicaID:                   "pod-alpha",
		InvalidationPollInterval:    7 * time.Second,
		InvalidationHandlers: []func(storage.InvalidationEvent){
			nil,
			func(storage.InvalidationEvent) { invalidationCount++ },
		},
		NowFunc: func() time.Time { return fixedNow },
	})

	if svc.Repo() != repo || svc.vault != vault {
		t.Fatal("expected repo and vault to be wired")
	}
	if !svc.AllowMasterKeyDataPlane() || !svc.RequireClientAppHeader() || !svc.AllowViewerControlPlaneRead() {
		t.Fatal("expected policy flags to be true")
	}
	if svc.jitRequireMembership.Load() {
		t.Fatal("expected jitRequireMembership=false from explicit pointer")
	}
	if got := svc.ExtractorOptions().CustomHeaderName; got != "X-Custom-Key" {
		t.Fatalf("CustomHeaderName = %q, want %q", got, "X-Custom-Key")
	}
	if svc.JWTVerifier() != jwtVerifier || svc.SessionManager() != sessionMgr {
		t.Fatal("expected jwtVerifier and sessionManager to be wired")
	}
	if svc.ReplicaID() != "pod-alpha" {
		t.Fatalf("ReplicaID = %q, want pod-alpha", svc.ReplicaID())
	}
	if svc.invalidationPollInterval != 7*time.Second {
		t.Fatalf("invalidationPollInterval = %v, want 7s", svc.invalidationPollInterval)
	}
	if len(svc.invalidationHandlers) != 1 {
		t.Fatalf("len(invalidationHandlers) = %d, want 1", len(svc.invalidationHandlers))
	}
	svc.invalidationHandlers[0](storage.InvalidationEvent{})
	if invalidationCount != 1 {
		t.Fatalf("invalidationCount = %d, want 1", invalidationCount)
	}
	if !svc.now().Equal(fixedNow) {
		t.Fatalf("now() = %v, want %v", svc.now(), fixedNow)
	}
}

func TestNewServiceWithDepsDefaults(t *testing.T) {
	t.Parallel()

	repo := storage.NewMemoryRepository()
	def := NewServiceWithDeps(ServiceDeps{Store: repo})
	if def.l1TTL != 15*time.Second || def.l2TTL != 5*time.Minute || !def.jitRequireMembership.Load() {
		t.Fatalf("unexpected defaults: l1=%v l2=%v jit=%v", def.l1TTL, def.l2TTL, def.jitRequireMembership.Load())
	}
}
