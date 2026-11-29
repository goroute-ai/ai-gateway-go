package auth

import (
	"context"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestVault_FingerprintAndPromoteByFingerprint(t *testing.T) {
	k1 := "1111111111111111111111111111111111111111111111111111111111111111"
	k2 := "2222222222222222222222222222222222222222222222222222222222222222"
	k3 := "3333333333333333333333333333333333333333333333333333333333333333"

	v2, err := NewVault(k2)
	if err != nil {
		t.Fatalf("NewVault(k2): %v", err)
	}
	v3, err := NewVault(k3)
	if err != nil {
		t.Fatalf("NewVault(k3): %v", err)
	}

	// Peer replica starts with primary=k1 and staged previous=[k2]
	peer, err := NewVaultWithPreviousKeys(k1, []string{k2})
	if err != nil {
		t.Fatalf("NewVaultWithPreviousKeys: %v", err)
	}
	if len(peer.KnownFingerprints()) != 2 {
		t.Fatalf("expected 2 known fingerprints, got %v", peer.KnownFingerprints())
	}

	// Promoting staged k2 succeeds and preserves k1 for in-flight decryption
	if !peer.PromoteByFingerprint(v2.Fingerprint()) {
		t.Fatal("expected PromoteByFingerprint(k2) to succeed")
	}
	if peer.Fingerprint() != v2.Fingerprint() {
		t.Fatalf("primary fp = %s, want %s", peer.Fingerprint(), v2.Fingerprint())
	}

	// Promoting unstaged k3 returns false
	if peer.PromoteByFingerprint(v3.Fingerprint()) {
		t.Fatal("expected PromoteByFingerprint(unstaged k3) to return false")
	}

	// Coordinator marks replica degraded on unstaged rotation, and recovers when staged key becomes active
	repo := storage.NewMemoryRepository()
	coord := NewKEKCoordinator("peer-2", peer, repo, nil)
	if coord.HandleRotationEvent(context.Background(), v3.Fingerprint()) {
		t.Fatal("expected HandleRotationEvent(unstaged k3) to return false")
	}
	if !coord.IsDegraded() {
		t.Fatal("expected coordinator to be marked degraded for /readyz 503 draining")
	}
	if !coord.HandleRotationEvent(context.Background(), v2.Fingerprint()) || coord.IsDegraded() {
		t.Fatal("expected coordinator to recover when active fingerprint matches staged key")
	}
}

func TestResolveOrProvisionOperatorUser_ControlPlaneJIT(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	_ = repo.CreateOrganization(ctx, &domain.Organization{ID: "org_default", Name: "Default", Slug: "default", IsActive: true})

	issuer := "https://idp.example.test/realms/prod"
	ov := &OIDCVerifier{
		issuer:              issuer,
		defaultOrgID:        "org_default",
		autoRegister:        true,
		defaultRole:         string(domain.RoleDeveloper),
		groupRoleMappings:   []GroupRoleMappingRule{{Group: "goroute-admins", Role: string(domain.RoleOrgAdmin)}},
		roleMappingStrategy: "highest_privilege",
	}
	svc := NewService(repo, nil, "", 0, 0)
	svc.SetJWTVerifier(&JWTVerifier{defaultVerifier: ov, issuers: map[string]*OIDCVerifier{issuer: ov}})

	// 1. First-time operator with mapped org_admin group is JIT-provisioned on control plane
	user, err := svc.resolveOrProvisionOperatorUser(ctx, &JWTClaims{
		Issuer:  issuer,
		Subject: "kc-sub-admin-1",
		Email:   "ops-admin@example.test",
		Groups:  []string{"goroute-admins"},
	})
	if err != nil || user == nil || user.Role != domain.RoleOrgAdmin {
		t.Fatalf("expected JIT org_admin user, got user=%+v err=%v", user, err)
	}

	// 2. First-time developer (non-operator role) is NOT provisioned via control plane
	_, err = svc.resolveOrProvisionOperatorUser(ctx, &JWTClaims{
		Issuer:  issuer,
		Subject: "kc-sub-dev-1",
		Email:   "dev@example.test",
		Groups:  []string{"developers"},
	})
	if err == nil {
		t.Fatal("expected non-operator role JWT to be rejected with unknown_operator")
	}
}
