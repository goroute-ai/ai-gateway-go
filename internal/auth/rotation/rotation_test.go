package rotation_test

import (
	"slices"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth/rotation"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestAllowedEndpointSlicesAreSealed(t *testing.T) {
	t.Parallel()

	mgmt1 := rotation.ManagementAllowedEndpoints()
	mgmt1[0] = "/mutated"
	mgmt2 := rotation.ManagementAllowedEndpoints()
	if slices.Contains(mgmt2, "/mutated") || !slices.Contains(mgmt2, "/admin/v1/*") {
		t.Fatalf("expected ManagementAllowedEndpoints to return defensive clone, got %v", mgmt2)
	}

	ro1 := rotation.ReadOnlyAllowedEndpoints()
	ro1[0] = "/mutated"
	ro2 := rotation.ReadOnlyAllowedEndpoints()
	if slices.Contains(ro2, "/mutated") || !slices.Contains(ro2, "/v1/models") {
		t.Fatalf("expected ReadOnlyAllowedEndpoints to return defensive clone, got %v", ro2)
	}
}

func TestKeyExpiryAlertManager_RunOnceRecordsAlert(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	repo := storage.NewMemoryRepository()
	now := time.Date(2027, 2, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(36 * time.Hour)

	if err := repo.CreateOrganization(ctx, &domain.Organization{
		ID:       "org-exp",
		Name:     "Expiry Org",
		Slug:     "expiry-org",
		IsActive: true,
	}); err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	if err := repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:        "vk-exp-1",
		OrgID:     "org-exp",
		Name:      "expiring-soon",
		KeyPrefix: "sk-gw-exp",
		KeyHash:   "hash-exp-1",
		IsActive:  true,
		ExpiresAt: &exp,
	}); err != nil {
		t.Fatalf("CreateVirtualKey: %v", err)
	}

	mgr := rotation.NewKeyExpiryAlertManager(repo, nil, rotation.KeyExpiryAlertConfig{
		Now: func() time.Time { return now },
	})
	res, err := mgr.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if !res.LockAcquired || res.ScannedKeys != 1 || res.AlertsRecorded != 1 {
		t.Fatalf("unexpected sweep result: %+v", res)
	}
}
