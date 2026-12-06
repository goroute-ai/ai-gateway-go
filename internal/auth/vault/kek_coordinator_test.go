package vault

import (
	"context"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestKEKCoordinator_CheckStaging_FailClosedOnRedisError(t *testing.T) {
	ctx := context.Background()
	k1 := strings.Repeat("a", 64)
	k2 := strings.Repeat("b", 64)

	v1, err := NewVaultWithPreviousKeys(k1, []string{k2})
	if err != nil {
		t.Fatalf("NewVaultWithPreviousKeys: %v", err)
	}
	v2, err := NewVault(k2)
	if err != nil {
		t.Fatalf("NewVault(k2): %v", err)
	}

	// 1. Intentional single-replica (no Redis) reports Verified=true, AllStaged=true.
	noRedisCoord := NewKEKCoordinator("single-node", v1, storage.NewMemoryRepository(), nil)
	noRedisRep := noRedisCoord.CheckStaging(ctx, v2.Fingerprint())
	if !noRedisRep.Verified || !noRedisRep.AllStaged || noRedisRep.CheckError != "" {
		t.Fatalf("expected verified single-node report, got %+v", noRedisRep)
	}

	// 2. Healthy Redis with peer staged reports Verified=true, AllStaged=true.
	mr := miniredis.RunT(t)
	rf := storage.NewRedisFabric(mr.Addr(), "", 0)
	defer func() { _ = rf.Client().Close() }()

	c1 := NewKEKCoordinator("pod-1", v1, storage.NewMemoryRepository(), rf)
	c2 := NewKEKCoordinator("pod-2", v1, storage.NewMemoryRepository(), rf)
	c1.publishHeartbeat(ctx)
	c2.publishHeartbeat(ctx)

	okRep := c1.CheckStaging(ctx, v2.Fingerprint())
	if !okRep.Verified || !okRep.AllStaged || len(okRep.LiveReplicas) != 2 {
		t.Fatalf("expected verified multi-replica staged report, got %+v", okRep)
	}

	// 3. Redis outage MUST fail closed: AllStaged=false, Verified=false, CheckError populated.
	mr.Close()
	failRep := c1.CheckStaging(ctx, v2.Fingerprint())
	if failRep.AllStaged || failRep.Verified || failRep.CheckError != "replica_heartbeats_unavailable" {
		t.Fatalf("expected fail-closed staging report on Redis error, got %+v", failRep)
	}
}

func TestKEKCoordinator_StopDeregistersHeartbeat(t *testing.T) {
	ctx := context.Background()
	k1 := strings.Repeat("a", 64)
	k2 := strings.Repeat("b", 64)

	vUnstaged, err := NewVault(k1)
	if err != nil {
		t.Fatalf("NewVault(k1): %v", err)
	}
	vStaged, err := NewVaultWithPreviousKeys(k1, []string{k2})
	if err != nil {
		t.Fatalf("NewVaultWithPreviousKeys: %v", err)
	}
	vTarget, err := NewVault(k2)
	if err != nil {
		t.Fatalf("NewVault(k2): %v", err)
	}

	mr := miniredis.RunT(t)
	rf := storage.NewRedisFabric(mr.Addr(), "", 0)
	defer func() { _ = rf.Client().Close() }()

	// Simulate rolling deploy: pod-1a (unstaged) stops gracefully and pod-1b (staged) replaces it.
	pod1a := NewKEKCoordinator("pod-1a", vUnstaged, storage.NewMemoryRepository(), rf)
	pod2 := NewKEKCoordinator("pod-2", vStaged, storage.NewMemoryRepository(), rf)
	pod1a.Start(ctx)
	pod2.Start(ctx)
	defer pod2.Stop()

	before := pod2.CheckStaging(ctx, vTarget.Fingerprint())
	if before.AllStaged || len(before.LiveReplicas) != 2 {
		t.Fatalf("expected pod-1a unstaged before rollout, got %+v", before)
	}

	// Graceful stop of pod-1a removes its heartbeat immediately.
	pod1a.Stop()
	pod1b := NewKEKCoordinator("pod-1b", vStaged, storage.NewMemoryRepository(), rf)
	pod1b.Start(ctx)
	defer pod1b.Stop()

	after := pod2.CheckStaging(ctx, vTarget.Fingerprint())
	if !after.Verified || !after.AllStaged || len(after.LiveReplicas) != 2 || len(after.MissingReplicas) != 0 {
		t.Fatalf("expected 2 live staged replicas immediately after pod-1a graceful Stop(), got %+v", after)
	}
}
