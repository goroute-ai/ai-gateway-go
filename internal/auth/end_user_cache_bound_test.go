package auth

import (
	"strconv"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

func TestEndUserCacheIsStrictlyBounded(t *testing.T) {
	engine := NewRBACEngine(nil)
	expires := time.Now().UTC().Add(time.Minute)
	for i := 0; i < maxEndUserCacheEntries+2_000; i++ {
		key := "org\x00user-" + strconv.Itoa(i)
		engine.setEndUserCache(key, &domain.EndUser{ID: "id-" + strconv.Itoa(i)}, expires)
	}
	engine.endUserCacheMu.Lock()
	size := len(engine.endUserCache)
	orderLen := len(engine.endUserCacheOrder)
	engine.endUserCacheMu.Unlock()
	if size > maxEndUserCacheEntries || orderLen > maxEndUserCacheEntries {
		t.Fatalf("end user cache exceeded bound: map=%d order=%d cap=%d", size, orderLen, maxEndUserCacheEntries)
	}
}
