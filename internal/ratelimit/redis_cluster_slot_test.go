package ratelimit

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
)

func TestRedisClusterQuotaSlots(t *testing.T) {
	if os.Getenv("GATEWAY_REQUIRE_REDIS_CLUSTER") != "1" {
		t.Skip("requires the six-node Redis Cluster Compose fixture")
	}
	addrs := make([]string, 6)
	for i := range addrs {
		addrs[i] = fmt.Sprintf("127.0.0.1:%d", 17001+i)
	}
	fabric := storage.NewRedisFabricWithOptions(&redis.UniversalOptions{Addrs: addrs, DialTimeout: time.Second, ReadTimeout: time.Second, WriteTimeout: time.Second})
	defer fabric.Close()
	ctx := context.Background()
	deadline := time.Now().Add(30 * time.Second)
	for {
		info, err := fabric.Client().ClusterInfo(ctx).Result()
		if err == nil && strings.Contains(info, "cluster_state:ok") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Redis Cluster not ready: %q, %v", info, err)
		}
		time.Sleep(250 * time.Millisecond)
	}

	limiter := NewLimiter(fabric, 60, 300)
	orgID := "quota-cluster-" + uuid.NewString()
	idCtx := &domain.IdentityContext{
		VirtualKeyID: "vk-m18-cluster", OrgID: orgID, TeamID: "team-m18-cluster", UserID: "user-m18-cluster",
		KeyRPMLimit: 100, KeyTPMLimit: 1000, KeyMaxConcurrent: 10, KeyMaxBudgetMicros: 10000,
		TeamRPMLimit: 100, TeamTPMLimit: 1000, TeamMaxConcurrent: 10, TeamMaxBudgetMicros: 10000,
		UserRPMLimit: 100, UserTPMLimit: 1000, UserMaxConcurrent: 10, UserMaxBudgetMicros: 10000,
		OrgRPMLimit: 100, OrgTPMLimit: 1000, OrgMaxConcurrent: 10, OrgMaxBudgetMicros: 10000,
	}
	release, err := limiter.AcquireWithBudget(ctx, idCtx, 50, 100, "req-m18-cluster")
	if err != nil {
		t.Fatalf("cluster-safe acquire failed: %v", err)
	}
	release(50, 100)
	windows := []*domain.BudgetWindowLimit{
		{OrgID: orgID, ScopeType: domain.QuotaScopeOrg, ScopeID: orgID, WindowType: domain.BudgetWindowDaily},
		{OrgID: orgID + "-other", ScopeType: domain.QuotaScopeOrg, ScopeID: orgID + "-other", WindowType: domain.BudgetWindowDaily},
	}
	if err := limiter.ResetBudgetWindowSpend(ctx, windows); err != nil {
		t.Fatalf("reset quota windows across Redis slots: %v", err)
	}
}
