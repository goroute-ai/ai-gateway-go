package cache

import (
	"container/list"
	"context"
	"sync"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

const (
	defaultLocalMaxEntries         = 4096
	defaultLocalMaxItemBytes       = 1 << 20  // 1 MiB
	defaultLocalMaxBytes     int64 = 64 << 20 // 64 MiB
	localEntryOverheadBytes  int64 = 128
)

type localEntry struct {
	storageKey string
	value      []byte
	bytes      int64
	meta       EntryMeta
	expiresAt  time.Time
}

// LocalBackend is a bounded, process-local in-memory LRU cache with TTL expiration,
// a per-entry payload size cap, and a hard total-byte ceiling.
type LocalBackend struct {
	mu           sync.Mutex
	capacity     int
	maxItemBytes int
	maxBytes     int64
	curBytes     int64
	items        map[string]*list.Element
	order        *list.List
	evictions    uint64
	nowFn        func() time.Time
}

// NewLocalBackend constructs a bounded in-memory LRU Backend using the default total-byte ceiling.
func NewLocalBackend(maxEntries, maxItemBytes int) *LocalBackend {
	return NewLocalBackendWithMaxBytes(maxEntries, maxItemBytes, defaultLocalMaxBytes)
}

// NewLocalBackendWithMaxBytes constructs a bounded in-memory LRU Backend with an explicit
// total-byte ceiling (defaulting to 64 MiB when maxBytes <= 0).
func NewLocalBackendWithMaxBytes(maxEntries, maxItemBytes int, maxBytes int64) *LocalBackend {
	if maxEntries <= 0 {
		maxEntries = defaultLocalMaxEntries
	}
	if maxItemBytes <= 0 {
		maxItemBytes = defaultLocalMaxItemBytes
	}
	if maxBytes <= 0 {
		maxBytes = defaultLocalMaxBytes
	}
	return &LocalBackend{
		capacity:     maxEntries,
		maxItemBytes: maxItemBytes,
		maxBytes:     maxBytes,
		items:        make(map[string]*list.Element, min(maxEntries, 256)),
		order:        list.New(),
		nowFn:        time.Now,
	}
}

func localEntryBytes(storageKey string, value []byte) int64 {
	return int64(len(storageKey)) + int64(len(value)) + localEntryOverheadBytes
}

func (b *LocalBackend) removeElementLocked(elem *list.Element) {
	entry := elem.Value.(*localEntry)
	delete(b.items, entry.storageKey)
	b.order.Remove(elem)
	b.curBytes -= entry.bytes
	if b.curBytes < 0 {
		b.curBytes = 0
	}
}

func (b *LocalBackend) pruneExpiredTailLocked(now time.Time) {
	for elem := b.order.Back(); elem != nil; {
		entry := elem.Value.(*localEntry)
		if now.Before(entry.expiresAt) {
			break
		}
		prev := elem.Prev()
		b.removeElementLocked(elem)
		elem = prev
	}
}

// Type returns "local".
func (b *LocalBackend) Type() string { return config.CacheTypeLocal }

func localStorageKey(orgID, key string) string {
	return orgTag(orgID) + ":" + key
}

// Get retrieves an unexpired cached payload from memory and promotes it to MRU.
func (b *LocalBackend) Get(_ context.Context, orgID, key string) ([]byte, bool, error) {
	if b == nil || key == "" {
		return nil, false, nil
	}
	sk := localStorageKey(orgID, key)
	now := b.nowFn()

	b.mu.Lock()
	defer b.mu.Unlock()
	elem, ok := b.items[sk]
	if !ok {
		return nil, false, nil
	}
	entry := elem.Value.(*localEntry)
	if !now.Before(entry.expiresAt) {
		b.removeElementLocked(elem)
		return nil, false, nil
	}
	b.order.MoveToFront(elem)
	cp := make([]byte, len(entry.value))
	copy(cp, entry.value)
	return cp, true, nil
}

// Set stores a payload in the bounded in-memory LRU if within maxItemBytes and maxBytes.
func (b *LocalBackend) Set(_ context.Context, orgID, key string, value []byte, meta EntryMeta, ttl time.Duration) error {
	if b == nil || key == "" || len(value) == 0 || ttl <= 0 {
		return nil
	}
	if b.maxItemBytes > 0 && len(value) > b.maxItemBytes {
		return nil
	}
	sk := localStorageKey(orgID, key)
	entryBytes := localEntryBytes(sk, value)
	if b.maxBytes > 0 && entryBytes > b.maxBytes {
		return nil
	}
	now := b.nowFn()
	cp := make([]byte, len(value))
	copy(cp, value)

	b.mu.Lock()
	defer b.mu.Unlock()

	if elem, ok := b.items[sk]; ok {
		entry := elem.Value.(*localEntry)
		b.curBytes += entryBytes - entry.bytes
		entry.value = cp
		entry.bytes = entryBytes
		entry.meta = meta
		entry.expiresAt = now.Add(ttl)
		b.order.MoveToFront(elem)
		b.pruneExpiredTailLocked(now)
		for b.maxBytes > 0 && b.curBytes > b.maxBytes {
			oldest := b.order.Back()
			if oldest == nil || oldest == elem {
				break
			}
			b.removeElementLocked(oldest)
			b.evictions++
		}
		return nil
	}

	// Prune any expired entries at the LRU tail before evicting live entries.
	b.pruneExpiredTailLocked(now)

	for len(b.items) >= b.capacity || (b.maxBytes > 0 && b.curBytes+entryBytes > b.maxBytes) {
		oldest := b.order.Back()
		if oldest == nil {
			break
		}
		b.removeElementLocked(oldest)
		b.evictions++
	}

	b.items[sk] = b.order.PushFront(&localEntry{
		storageKey: sk,
		value:      cp,
		bytes:      entryBytes,
		meta:       meta,
		expiresAt:  now.Add(ttl),
	})
	b.curBytes += entryBytes
	return nil
}

// Invalidate removes entries matching orgID (when non-empty) and model (when non-empty).
// When both are empty, all entries are purged.
func (b *LocalBackend) Invalidate(_ context.Context, orgID, model string) (int, error) {
	if b == nil {
		return 0, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	purged := 0
	for elem := b.order.Back(); elem != nil; {
		prev := elem.Prev()
		entry := elem.Value.(*localEntry)
		matchOrg := orgID == "" || entry.meta.OrgID == orgID
		matchModel := model == "" || entry.meta.Model == model || entry.meta.RequestedModel == model
		if matchOrg && matchModel {
			b.removeElementLocked(elem)
			purged++
		}
		elem = prev
	}
	return purged, nil
}

// Stats returns current entry count, capacity, byte usage, byte ceiling, and lifetime eviction count.
func (b *LocalBackend) Stats() BackendStats {
	if b == nil {
		return BackendStats{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return BackendStats{
		Entries:   len(b.items),
		Capacity:  b.capacity,
		Bytes:     b.curBytes,
		MaxBytes:  b.maxBytes,
		Evictions: b.evictions,
	}
}
