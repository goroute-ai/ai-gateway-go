package cache

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLocalBackend_BasicGetSetTTLAndEviction(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	b := NewLocalBackend(2, 1024)
	b.nowFn = func() time.Time { return now }

	ctx := context.Background()
	require.NoError(t, b.Set(ctx, "org-1", "k1", []byte(`{"v":1}`), EntryMeta{OrgID: "org-1", Model: "m1"}, 10*time.Second))
	require.NoError(t, b.Set(ctx, "org-1", "k2", []byte(`{"v":2}`), EntryMeta{OrgID: "org-1", Model: "m2"}, 10*time.Second))

	// Touch k1 so k2 becomes LRU.
	val, hit, err := b.Get(ctx, "org-1", "k1")
	require.NoError(t, err)
	require.True(t, hit)
	assert.Equal(t, `{"v":1}`, string(val))

	// Inserting k3 evicts k2 (LRU).
	require.NoError(t, b.Set(ctx, "org-1", "k3", []byte(`{"v":3}`), EntryMeta{OrgID: "org-1", Model: "m1"}, 10*time.Second))

	_, hit, _ = b.Get(ctx, "org-1", "k2")
	assert.False(t, hit, "k2 should have been evicted as LRU")
	_, hit, _ = b.Get(ctx, "org-1", "k1")
	assert.True(t, hit)
	_, hit, _ = b.Get(ctx, "org-1", "k3")
	assert.True(t, hit)

	stats := b.Stats()
	assert.Equal(t, 2, stats.Entries)
	assert.Equal(t, 2, stats.Capacity)
	assert.Equal(t, uint64(1), stats.Evictions)

	// Advance clock past TTL -> lazy expiration.
	now = now.Add(11 * time.Second)
	_, hit, _ = b.Get(ctx, "org-1", "k1")
	assert.False(t, hit)
}

func TestLocalBackend_MaxItemBytesGuard(t *testing.T) {
	b := NewLocalBackend(16, 10)
	ctx := context.Background()

	require.NoError(t, b.Set(ctx, "org-1", "oversized", []byte("0123456789_extra"), EntryMeta{OrgID: "org-1", Model: "m1"}, time.Minute))
	_, hit, err := b.Get(ctx, "org-1", "oversized")
	require.NoError(t, err)
	assert.False(t, hit, "oversized entry must not be stored")
	assert.Equal(t, 0, b.Stats().Entries)
}

func TestLocalBackend_ScopedInvalidation(t *testing.T) {
	b := NewLocalBackend(16, 1024)
	ctx := context.Background()

	require.NoError(t, b.Set(ctx, "org-a", "k1", []byte("1"), EntryMeta{OrgID: "org-a", Model: "gpt-4o"}, time.Minute))
	require.NoError(t, b.Set(ctx, "org-a", "k2", []byte("2"), EntryMeta{OrgID: "org-a", Model: "claude-sonnet"}, time.Minute))
	require.NoError(t, b.Set(ctx, "org-b", "k3", []byte("3"), EntryMeta{OrgID: "org-b", Model: "gpt-4o"}, time.Minute))

	// Invalidate (org-a, gpt-4o) -> only k1 should be purged (AND semantics, not OR).
	purged, err := b.Invalidate(ctx, "org-a", "gpt-4o")
	require.NoError(t, err)
	assert.Equal(t, 1, purged)

	_, hit, _ := b.Get(ctx, "org-a", "k1")
	assert.False(t, hit)
	_, hit, _ = b.Get(ctx, "org-a", "k2")
	assert.True(t, hit, "other model in org-a must remain")
	_, hit, _ = b.Get(ctx, "org-b", "k3")
	assert.True(t, hit, "same model in org-b must remain")

	// Model-only invalidation across all orgs.
	purged, err = b.Invalidate(ctx, "", "gpt-4o")
	require.NoError(t, err)
	assert.Equal(t, 1, purged)

	// Global invalidation clears remaining entries.
	purged, err = b.Invalidate(ctx, "", "")
	require.NoError(t, err)
	assert.Equal(t, 1, purged)
	assert.Equal(t, 0, b.Stats().Entries)
}

func TestLocalBackend_ConcurrentRaceSafety(t *testing.T) {
	b := NewLocalBackend(64, 4096)
	ctx := context.Background()

	var wg sync.WaitGroup
	for g := range 12 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 100 {
				k := fmt.Sprintf("key-%d-%d", id%4, i%20)
				_ = b.Set(ctx, "org-1", k, []byte(`{"ok":true}`), EntryMeta{OrgID: "org-1", Model: "m1"}, time.Minute)
				val, hit, _ := b.Get(ctx, "org-1", k)
				if hit && len(val) > 0 {
					val[0] = 'X' // Mutate returned copy to verify isolation.
				}
				if i%37 == 0 {
					_, _ = b.Invalidate(ctx, "org-1", "m1")
				}
			}
		}(g)
	}
	wg.Wait()
	stats := b.Stats()
	assert.GreaterOrEqual(t, stats.Bytes, int64(0))
	assert.LessOrEqual(t, stats.Bytes, stats.MaxBytes)
	_, err := b.Invalidate(ctx, "", "")
	require.NoError(t, err)
	assert.Equal(t, int64(0), b.Stats().Bytes)
}

func TestLocalBackend_ByteCeilingTrackingAcrossAllMutations(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	sk := localStorageKey("org-1", "k1")
	val20 := []byte("01234567890123456789")
	val60 := make([]byte, 60)
	itemBytes20 := localEntryBytes(sk, val20)
	itemBytes60 := localEntryBytes(sk, val60)
	maxBytes := itemBytes20*2 + 10 // Holds two 20-byte entries, not three.

	b := NewLocalBackendWithMaxBytes(100, 1024, maxBytes)
	b.nowFn = func() time.Time { return now }
	ctx := t.Context()

	// Insert k1 and k2 within maxBytes.
	require.NoError(t, b.Set(ctx, "org-1", "k1", val20, EntryMeta{OrgID: "org-1", Model: "m1"}, 10*time.Second))
	require.NoError(t, b.Set(ctx, "org-1", "k2", val20, EntryMeta{OrgID: "org-1", Model: "m2"}, 30*time.Second))
	stats := b.Stats()
	assert.Equal(t, 2, stats.Entries)
	assert.Equal(t, itemBytes20*2, stats.Bytes)
	assert.Equal(t, maxBytes, stats.MaxBytes)
	assert.Equal(t, uint64(0), stats.Evictions)

	// Single entry exceeding maxBytes (including key+overhead) is rejected without evicting k1/k2.
	oversizedBig := make([]byte, int(maxBytes)-len(localStorageKey("org-1", "big"))-int(localEntryOverheadBytes)+1)
	require.NoError(t, b.Set(ctx, "org-1", "big", oversizedBig, EntryMeta{OrgID: "org-1", Model: "m1"}, time.Minute))
	_, hit, _ := b.Get(ctx, "org-1", "big")
	assert.False(t, hit)
	assert.Equal(t, 2, b.Stats().Entries)
	assert.Equal(t, itemBytes20*2, b.Stats().Bytes)
	assert.Equal(t, uint64(0), b.Stats().Evictions)

	// Overwriting k1 with an entry exceeding maxBytes leaves k1 and k2 untouched.
	oversizedK1 := make([]byte, int(maxBytes)-len(localStorageKey("org-1", "k1"))-int(localEntryOverheadBytes)+1)
	require.NoError(t, b.Set(ctx, "org-1", "k1", oversizedK1, EntryMeta{OrgID: "org-1", Model: "m1"}, time.Minute))
	gotK1, hit, _ := b.Get(ctx, "org-1", "k1")
	require.True(t, hit)
	assert.Equal(t, val20, gotK1)
	assert.Equal(t, itemBytes20*2, b.Stats().Bytes)

	// Inserting k3 evicts LRU (k2, because Get("k1") promoted k1).
	require.NoError(t, b.Set(ctx, "org-1", "k3", val20, EntryMeta{OrgID: "org-1", Model: "m1"}, 40*time.Second))
	_, hit, _ = b.Get(ctx, "org-1", "k2")
	assert.False(t, hit)
	assert.Equal(t, 2, b.Stats().Entries)
	assert.Equal(t, itemBytes20*2, b.Stats().Bytes)
	assert.Equal(t, uint64(1), b.Stats().Evictions)

	// Overwrite k1 with a larger value that forces LRU eviction of k3.
	require.NoError(t, b.Set(ctx, "org-1", "k1", val60, EntryMeta{OrgID: "org-1", Model: "m1"}, 50*time.Second))
	_, hit, _ = b.Get(ctx, "org-1", "k3")
	assert.False(t, hit)
	assert.Equal(t, 1, b.Stats().Entries)
	assert.Equal(t, itemBytes60, b.Stats().Bytes)
	assert.Equal(t, uint64(2), b.Stats().Evictions)

	// Overwrite k1 with a smaller value -> bytes shrink without eviction.
	require.NoError(t, b.Set(ctx, "org-1", "k1", val20, EntryMeta{OrgID: "org-1", Model: "m1"}, 50*time.Second))
	assert.Equal(t, itemBytes20, b.Stats().Bytes)
	assert.Equal(t, uint64(2), b.Stats().Evictions)

	// Tail-prune on insert reclaims expired k1 bytes without counting as eviction.
	now = now.Add(51 * time.Second)
	require.NoError(t, b.Set(ctx, "org-1", "k4", val20, EntryMeta{OrgID: "org-1", Model: "m1"}, 10*time.Second))
	assert.Equal(t, 1, b.Stats().Entries)
	assert.Equal(t, itemBytes20, b.Stats().Bytes)
	assert.Equal(t, uint64(2), b.Stats().Evictions)

	// Lazy expiry in Get decrements bytes to zero.
	now = now.Add(11 * time.Second)
	_, hit, _ = b.Get(ctx, "org-1", "k4")
	assert.False(t, hit)
	assert.Equal(t, 0, b.Stats().Entries)
	assert.Equal(t, int64(0), b.Stats().Bytes)

	// Scoped and global Invalidate decrement bytes accurately.
	require.NoError(t, b.Set(ctx, "org-1", "k5", val20, EntryMeta{OrgID: "org-1", Model: "m1"}, time.Minute))
	require.NoError(t, b.Set(ctx, "org-1", "k6", val20, EntryMeta{OrgID: "org-1", Model: "m2"}, time.Minute))
	purged, err := b.Invalidate(ctx, "org-1", "m1")
	require.NoError(t, err)
	assert.Equal(t, 1, purged)
	assert.Equal(t, itemBytes20, b.Stats().Bytes)
	purged, err = b.Invalidate(ctx, "", "")
	require.NoError(t, err)
	assert.Equal(t, 1, purged)
	assert.Equal(t, int64(0), b.Stats().Bytes)
}

func TestResponseCache_PropagatesMaxBytesAndFallback(t *testing.T) {
	const customMaxBytes int64 = 1024
	for _, cacheType := range []string{config.CacheTypeLocal, config.CacheTypeRedis, config.CacheTypeRedisSemantic} {
		t.Run(cacheType, func(t *testing.T) {
			cfg := config.Default().Cache
			cfg.Type = cacheType
			cfg.MaxBytes = customMaxBytes
			rc := NewResponseCacheFromConfig(cfg, nil, nil)
			snap := rc.Metrics()
			assert.Equal(t, customMaxBytes, snap.MaxBytes)
			assert.Equal(t, int64(0), snap.Bytes)

			require.NoError(t, rc.backend.Set(t.Context(), "org-1", "k1", []byte("payload"), EntryMeta{OrgID: "org-1", Model: "m1"}, time.Minute))
			snap = rc.Metrics()
			assert.Equal(t, localEntryBytes(localStorageKey("org-1", "k1"), []byte("payload")), snap.Bytes)
		})
	}
}
