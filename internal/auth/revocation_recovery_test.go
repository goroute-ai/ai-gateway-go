package auth_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
)

type retentionGapRepository struct {
	*storage.MemoryRepository
	gap bool
}

func (r *retentionGapRepository) ListAuthInvalidationEventsAfter(ctx context.Context, afterSeq int64, limit int) ([]storage.AuthInvalidationRecord, int64, int64, error) {
	if r.gap {
		return nil, 2, 1, nil
	}
	return r.MemoryRepository.ListAuthInvalidationEventsAfter(ctx, afterSeq, limit)
}

type outageAndSlotHook struct {
	failAll          atomic.Bool
	failEpochGets    atomic.Bool
	mu               sync.Mutex
	multiKeyCommands []string
}

func (h *outageAndSlotHook) DialHook(next redis.DialHook) redis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return next(ctx, network, addr)
	}
}

func (h *outageAndSlotHook) recordIfMultiKey(cmd redis.Cmder) {
	name := strings.ToUpper(cmd.Name())
	args := cmd.Args()
	if name == "MGET" {
		h.mu.Lock()
		h.multiKeyCommands = append(h.multiKeyCommands, fmt.Sprintf("MGET(%d)", len(args)-1))
		h.mu.Unlock()
	}
	if name == "DEL" && len(args) > 2 {
		h.mu.Lock()
		h.multiKeyCommands = append(h.multiKeyCommands, fmt.Sprintf("DEL(%d)", len(args)-1))
		h.mu.Unlock()
	}
}

func (h *outageAndSlotHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		h.recordIfMultiKey(cmd)
		if h.failAll.Load() {
			return errors.New("simulated redis outage")
		}
		if h.failEpochGets.Load() && strings.EqualFold(cmd.Name(), "GET") && len(cmd.Args()) >= 2 {
			if key, ok := cmd.Args()[1].(string); ok && strings.Contains(key, "org_epoch:") {
				return errors.New("simulated redis epoch read error")
			}
		}
		return next(ctx, cmd)
	}
}

func (h *outageAndSlotHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		for _, cmd := range cmds {
			h.recordIfMultiKey(cmd)
		}
		if h.failAll.Load() {
			for _, cmd := range cmds {
				cmd.SetErr(errors.New("simulated redis outage"))
			}
			return errors.New("simulated redis outage")
		}
		if h.failEpochGets.Load() {
			for _, cmd := range cmds {
				if strings.EqualFold(cmd.Name(), "GET") && len(cmd.Args()) >= 2 {
					if key, ok := cmd.Args()[1].(string); ok && strings.Contains(key, "org_epoch:") {
						cmd.SetErr(errors.New("simulated redis epoch read error"))
						return errors.New("simulated redis epoch read error")
					}
				}
			}
		}
		return next(ctx, cmds)
	}
}

func requireAuthResult(t *testing.T, ctx context.Context, svc *auth.Service, rawKey string, wantErr bool, label string) {
	t.Helper()
	_, err := svc.AuthenticateVirtualKey(ctx, rawKey)
	if wantErr && err == nil {
		t.Fatalf("%s: expected error, got nil", label)
	}
	if !wantErr && err != nil {
		t.Fatalf("%s: unexpected error: %v", label, err)
	}
}

func requireSyncOnce(t *testing.T, ctx context.Context, svc *auth.Service, label string) {
	t.Helper()
	if err := svc.SyncInvalidationsOnce(ctx); err != nil {
		t.Fatalf("%s: SyncInvalidationsOnce failed: %v", label, err)
	}
}

func TestRevocation_RedisOutageRecoveryNeverResurrectsStaleL2(t *testing.T) {
	ctx := t.Context()
	mr := miniredis.RunT(t)

	rfWriter := storage.NewRedisFabric(mr.Addr(), "", 0)
	defer rfWriter.Client().Close()
	rfReader := storage.NewRedisFabric(mr.Addr(), "", 0)
	defer rfReader.Client().Close()

	writerHook := &outageAndSlotHook{}
	rfWriter.Client().AddHook(writerHook)

	repo := storage.NewMemoryRepository()
	if err := repo.CreateOrganization(ctx, &domain.Organization{ID: "org-outage", Name: "Outage Org", IsActive: true}); err != nil {
		t.Fatal(err)
	}

	writerSvc := auth.NewService(repo, rfWriter, "master-key", time.Minute, 5*time.Minute)
	writerSvc.SetReplicaID("replica-writer")
	readerSvc := auth.NewService(repo, rfReader, "master-key", time.Minute, 5*time.Minute)
	readerSvc.SetReplicaID("replica-reader")

	vk, err := writerSvc.IssueVirtualKey(ctx, &domain.VirtualKey{OrgID: "org-outage", Name: "revocable-key"})
	if err != nil {
		t.Fatal(err)
	}

	requireSyncOnce(t, ctx, writerSvc, "writer initial sync")
	requireSyncOnce(t, ctx, readerSvc, "reader initial sync")
	requireAuthResult(t, ctx, writerSvc, vk.RawKey, false, "writer warm auth")
	requireAuthResult(t, ctx, readerSvc, vk.RawKey, false, "reader warm auth")

	staleL2Key := "gw:auth:key:v3:0:" + vk.KeyHash
	if !mr.Exists(staleL2Key) {
		t.Fatalf("expected versioned L2 key %q to be cached in Redis", staleL2Key)
	}

	// Simulate Redis outage during revocation on writerSvc while stale L2 entry remains in Redis.
	writerHook.failAll.Store(true)
	if err := writerSvc.RevokeKey(ctx, vk.ID); err != nil {
		t.Fatalf("RevokeKey should succeed durably even during Redis outage: %v", err)
	}
	if writerSvc.InvalidationDeleteFailures() == 0 || rfWriter.InvalidationPublishFailures() == 0 {
		t.Fatalf("expected delete/publish failure counters > 0, got delete=%d publish=%d",
			writerSvc.InvalidationDeleteFailures(), rfWriter.InvalidationPublishFailures())
	}
	if !mr.Exists(staleL2Key) {
		t.Fatal("expected stale L2 key to remain in Redis while outage blocked deletion")
	}

	// During outage, writerSvc must fail closed to DB and reject revoked key.
	requireAuthResult(t, ctx, writerSvc, vk.RawKey, true, "writer auth during outage")

	// Redis recovers with staleL2Key STILL present; writerSvc recovery bumps shared cache_epoch,
	// and readerSvc durable replay evicts L1/L2.
	writerHook.failAll.Store(false)
	requireSyncOnce(t, ctx, writerSvc, "writer recovery sync")
	if epochVal, err := mr.Get("gw:auth:cache_epoch"); err != nil || epochVal == "" || epochVal == "0" {
		t.Fatalf("expected shared gw:auth:cache_epoch to be incremented on outage recovery, got %q (err=%v)", epochVal, err)
	}
	requireSyncOnce(t, ctx, readerSvc, "reader durable replay")

	// Neither existing replicas nor a brand-new cold replica may resurrect the revoked key from stale L2.
	requireAuthResult(t, ctx, writerSvc, vk.RawKey, true, "writer auth after recovery")
	requireAuthResult(t, ctx, readerSvc, vk.RawKey, true, "reader auth after durable replay")
	coldSvc := auth.NewService(repo, rfReader, "master-key", time.Minute, 5*time.Minute)
	requireAuthResult(t, ctx, coldSvc, vk.RawKey, true, "cold replica auth after recovery")
}

func TestRevocation_DurableReplayRetentionGapClearsL1AndBumpsCacheEpoch(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	rf := storage.NewRedisFabric(mr.Addr(), "", 0)
	defer rf.Client().Close()

	repo := &retentionGapRepository{MemoryRepository: storage.NewMemoryRepository()}
	if err := repo.CreateOrganization(ctx, &domain.Organization{ID: "org-gap", Name: "Gap Org", IsActive: true}); err != nil {
		t.Fatal(err)
	}

	svc := auth.NewService(repo, rf, "master-key", time.Minute, 5*time.Minute)
	svc.SetReplicaID("replica-gap")
	if err := svc.SyncInvalidationsOnce(ctx); err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	vk, err := svc.IssueVirtualKey(ctx, &domain.VirtualKey{OrgID: "org-gap", Name: "gap-key"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AuthenticateVirtualKey(ctx, vk.RawKey); err != nil {
		t.Fatalf("warm auth: %v", err)
	}

	// Revoke directly via repo (simulating another replica while this replica was offline), then prune log.
	if err := repo.RevokeVirtualKeyWithActor(ctx, vk.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	// Inject a storage-level retention gap to exercise fail-closed recovery independently of safe pruning.
	repo.gap = true

	// Re-sync detects retention gap, clears L1, and bumps shared gw:auth:cache_epoch.
	if err := svc.SyncInvalidationsOnce(ctx); err != nil {
		t.Fatalf("gap recovery sync: %v", err)
	}
	epochVal, err := mr.Get("gw:auth:cache_epoch")
	if err != nil || epochVal != "1" {
		t.Fatalf("expected gw:auth:cache_epoch=1 after retention gap, got %q (err=%v)", epochVal, err)
	}
	if _, err := svc.AuthenticateVirtualKey(ctx, vk.RawKey); err == nil {
		t.Fatal("expected revoked key to be rejected after retention gap recovery cleared L1 and bumped L2 epoch")
	}
}

func TestRevocation_ClusterSafeSingleKeyCommandsAndFailClosedFetchEpochs(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	rf := storage.NewRedisFabric(mr.Addr(), "", 0)
	defer rf.Client().Close()

	hook := &outageAndSlotHook{}
	rf.Client().AddHook(hook)

	repo := storage.NewMemoryRepository()
	if err := repo.CreateOrganization(ctx, &domain.Organization{ID: "org-slot", Name: "Slot Org", IsActive: true}); err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateTeam(ctx, &domain.Team{ID: "team-slot", OrgID: "org-slot", Name: "Team Slot", IsActive: true}); err != nil {
		t.Fatal(err)
	}

	svc1 := auth.NewService(repo, rf, "master-key", time.Minute, 5*time.Minute)
	svc2 := auth.NewService(repo, rf, "master-key", time.Minute, 5*time.Minute)

	vk, err := svc1.IssueVirtualKey(ctx, &domain.VirtualKey{OrgID: "org-slot", TeamID: "team-slot", Name: "slot-key"})
	if err != nil {
		t.Fatal(err)
	}

	// Warm L2 via svc1, then read L2 via svc2 (triggers fetchEpochs across org+team keys).
	if _, err := svc1.AuthenticateVirtualKey(ctx, vk.RawKey); err != nil {
		t.Fatalf("svc1 auth: %v", err)
	}
	if _, err := svc2.AuthenticateVirtualKey(ctx, vk.RawKey); err != nil {
		t.Fatalf("svc2 L2 auth: %v", err)
	}

	// Now deactivate org in DB directly while stale L2 remains in Redis, and force org_epoch GET to error.
	// svc3 must NOT silently treat Redis error as epoch 0 and serve the stale L2 entry!
	if err := repo.UpdateOrganization(ctx, &domain.Organization{ID: "org-slot", Name: "Slot Org", IsActive: false}); err != nil {
		t.Fatal(err)
	}
	svc3 := auth.NewService(repo, rf, "master-key", time.Minute, 5*time.Minute)
	hook.failEpochGets.Store(true)
	if _, err := svc3.AuthenticateVirtualKey(ctx, vk.RawKey); err == nil {
		t.Fatal("expected fail-closed DB read (rejecting inactive org) when Redis epoch GET fails")
	}
	hook.failEpochGets.Store(false)

	// InvalidateKeyHash must delete keys via single-key commands (never multi-key DEL).
	svc1.InvalidateKeyHash(ctx, vk.KeyHash)

	hook.mu.Lock()
	defer hook.mu.Unlock()
	if len(hook.multiKeyCommands) > 0 {
		t.Fatalf("detected non-cluster-safe multi-key Redis commands: %v", hook.multiKeyCommands)
	}
}

func TestRevocation_PubSubDisconnectFailsClosedToDBUntilReconnect(t *testing.T) {
	ctx := t.Context()

	mr := miniredis.RunT(t)
	rf := storage.NewRedisFabric(mr.Addr(), "", 0)
	defer rf.Client().Close()

	repo := storage.NewMemoryRepository()
	if err := repo.CreateOrganization(ctx, &domain.Organization{ID: "org-ps", Name: "PS Org", IsActive: true}); err != nil {
		t.Fatal(err)
	}

	svc := auth.NewService(repo, rf, "master-key", time.Minute, 5*time.Minute)
	svc.SetReplicaID("replica-pubsub")
	svc.SetInvalidationPollInterval(50 * time.Millisecond)
	svc.StartInvalidationListener(ctx)
	defer svc.StopInvalidationListener()

	if !svc.IsInvalidationCaughtUp() {
		t.Fatal("expected replica to be caught up after healthy StartInvalidationListener")
	}

	vk, err := svc.IssueVirtualKey(ctx, &domain.VirtualKey{OrgID: "org-ps", Name: "ps-key"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AuthenticateVirtualKey(ctx, vk.RawKey); err != nil {
		t.Fatalf("warm auth: %v", err)
	}

	// Drop Redis so Pub/Sub disconnects; replica must mark itself not caught up and clear L1.
	mr.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && svc.IsInvalidationCaughtUp() {
		time.Sleep(15 * time.Millisecond)
	}
	if svc.IsInvalidationCaughtUp() {
		t.Fatal("expected IsInvalidationCaughtUp() == false after Redis Pub/Sub disconnect")
	}

	// Revoke in DB directly while Redis is down; svc must bypass L1/L2 and reject immediately.
	if err := repo.RevokeVirtualKeyWithActor(ctx, vk.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AuthenticateVirtualKey(ctx, vk.RawKey); err == nil {
		t.Fatal("expected revoked key to be rejected via DB-only bypass while Pub/Sub is disconnected")
	}
}

type countingBundleRepo struct {
	*storage.MemoryRepository
	bundleCalls atomic.Int32
}

func (r *countingBundleRepo) GetVirtualKeyAuthBundleByHash(ctx context.Context, keyHash string, now time.Time) (*storage.VirtualKeyAuthBundle, error) {
	r.bundleCalls.Add(1)
	return r.MemoryRepository.GetVirtualKeyAuthBundleByHash(ctx, keyHash, now)
}

func TestAuthenticateVirtualKey_FastFormatValidationAndBoundedNegativeCache(t *testing.T) {
	ctx := context.Background()
	mem := storage.NewMemoryRepository()
	if err := mem.CreateOrganization(ctx, &domain.Organization{ID: "org-neg", Name: "Neg Org", IsActive: true}); err != nil {
		t.Fatal(err)
	}
	repo := &countingBundleRepo{MemoryRepository: mem}

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc := auth.NewService(repo, nil, "master-key", time.Minute, time.Minute)
	svc.SetNowFunc(func() time.Time { return now })
	svc.SetNegativeCacheConfig(16, 3*time.Second)

	// 1. Oversized and control-character tokens are rejected before touching storage.
	oversized := "sk-gw-" + strings.Repeat("a", 600)
	if _, err := svc.AuthenticateVirtualKey(ctx, oversized); err == nil {
		t.Fatal("expected oversized token to be rejected")
	}
	if _, err := svc.AuthenticateVirtualKey(ctx, "sk-gw-bad\x00token"); err == nil {
		t.Fatal("expected control-character token to be rejected")
	}
	if _, err := svc.AuthenticateVirtualKey(ctx, "sk-gw-bad token"); err == nil {
		t.Fatal("expected whitespace-containing token to be rejected")
	}
	if got := repo.bundleCalls.Load(); got != 0 {
		t.Fatalf("expected 0 DB calls for malformed tokens, got %d", got)
	}

	// 2. Repeated invalid valid-format key hits DB once, then served by negative cache until TTL expires.
	unknown := "sk-gw-unknown-00000000000000000000000000"
	for i := range 5 {
		if _, err := svc.AuthenticateVirtualKey(ctx, unknown); err == nil {
			t.Fatalf("attempt %d: expected unknown key to fail", i)
		}
	}
	if got := repo.bundleCalls.Load(); got != 1 {
		t.Fatalf("expected 1 DB call due to short-TTL negative cache, got %d", got)
	}

	// Advance past negative cache TTL -> next lookup hits DB again.
	now = now.Add(4 * time.Second)
	if _, err := svc.AuthenticateVirtualKey(ctx, unknown); err == nil {
		t.Fatal("expected unknown key to still fail after TTL expiry")
	}
	if got := repo.bundleCalls.Load(); got != 2 {
		t.Fatalf("expected 2 DB calls after negative cache TTL expiry, got %d", got)
	}

	// 3. Hard LRU bound under high-cardinality invalid key flood.
	for i := range 64 {
		tok := fmt.Sprintf("sk-gw-flood-%08d-000000000000000000", i)
		_, _ = svc.AuthenticateVirtualKey(ctx, tok)
	}
	if got := svc.NegativeCacheLen(); got > 16 {
		t.Fatalf("expected negative cache size <= 16 under flood, got %d", got)
	}
}
