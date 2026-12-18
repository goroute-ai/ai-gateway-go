package cache

import (
	"fmt"
	"testing"
	"time"
)

// BenchmarkLocalBackend_ByteBoundedSetGet measures steady-state byte-bounded LRU
// Set and Get throughput. Note that Get allocates a defensive byte-slice copy
// on every hit so callers cannot mutate cached entries in place.
func BenchmarkLocalBackend_ByteBoundedSetGet(b *testing.B) {
	const maxBytes int64 = 1 << 20 // 1 MiB
	backend := NewLocalBackendWithMaxBytes(4096, 64<<10, maxBytes)
	ctx := b.Context()
	payload := make([]byte, 512)
	meta := EntryMeta{OrgID: "org-bench", Model: "gpt-4o-mini"}
	keys := make([]string, 256)
	for i := range keys {
		keys[i] = fmt.Sprintf("bench-key-%03d", i)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		key := keys[i%len(keys)]
		if err := backend.Set(ctx, "org-bench", key, payload, meta, time.Minute); err != nil {
			b.Fatal(err)
		}
		if _, _, err := backend.Get(ctx, "org-bench", key); err != nil {
			b.Fatal(err)
		}
	}
}
