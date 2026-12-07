package storage

import (
	"fmt"
	"testing"
)

func TestOutboxShardForEvent(t *testing.T) {
	t.Parallel()

	t.Run("SmallPositiveLimitPinsToShardZero", func(t *testing.T) {
		t.Parallel()
		for limit := int64(1); limit < outboxCapacityShards; limit++ {
			for i := range 64 {
				id := fmt.Sprintf("evt-small-%d-%d", limit, i)
				if got := outboxShardForEvent(id, limit); got != 0 {
					t.Fatalf("outboxShardForEvent(%q, %d) = %d, want 0", id, limit, got)
				}
			}
		}
	})

	t.Run("LargeAndUnboundedLimitsDistributeDeterministically", func(t *testing.T) {
		t.Parallel()
		for _, limit := range []int64{-1, 0, outboxCapacityShards, 64, 16384} {
			seen := make(map[int16]int, outboxCapacityShards)
			for i := range 256 {
				id := fmt.Sprintf("evt-dist-%d", i)
				first := outboxShardForEvent(id, limit)
				second := outboxShardForEvent(id, limit)
				if first != second {
					t.Fatalf("non-deterministic shard for id=%q limit=%d: %d vs %d", id, limit, first, second)
				}
				if first < 0 || first >= outboxCapacityShards {
					t.Fatalf("shard out of range for id=%q limit=%d: %d", id, limit, first)
				}
				seen[first]++
			}
			if len(seen) < 8 {
				t.Fatalf("expected broad shard distribution for limit=%d, got only %d distinct shards: %v", limit, len(seen), seen)
			}
		}
	})
}
