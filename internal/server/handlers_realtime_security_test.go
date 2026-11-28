package server

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRealtimeSession_AppendHistoryBounded(t *testing.T) {
	t.Run("enforces item count cap and evicts oldest", func(t *testing.T) {
		rs := &realtimeSession{}
		for i := 0; i < maxRealtimeHistoryItems+25; i++ {
			err := rs.appendHistoryBounded(domain.CanonicalMessage{
				Role:    "user",
				Content: fmt.Sprintf("msg-%d", i),
			})
			require.NoError(t, err)
		}
		assert.Len(t, rs.history, maxRealtimeHistoryItems)
		assert.Equal(t, "msg-25", rs.history[0].Content)
		assert.Equal(t, fmt.Sprintf("msg-%d", maxRealtimeHistoryItems+24), rs.history[len(rs.history)-1].Content)
	})

	t.Run("enforces cumulative 4 MiB byte cap", func(t *testing.T) {
		rs := &realtimeSession{}
		chunk := strings.Repeat("a", 1024*1024) // 1 MiB
		for i := 0; i < 6; i++ {
			err := rs.appendHistoryBounded(domain.CanonicalMessage{
				Role:    "user",
				Content: chunk,
			})
			require.NoError(t, err)
		}
		assert.LessOrEqual(t, rs.historyBytes, maxRealtimeHistoryBytes)
		assert.LessOrEqual(t, len(rs.history), 3)
	})

	t.Run("rejects single item exceeding 4 MiB budget", func(t *testing.T) {
		rs := &realtimeSession{}
		oversized := strings.Repeat("x", maxRealtimeHistoryBytes+1)
		err := rs.appendHistoryBounded(domain.CanonicalMessage{
			Role:    "user",
			Content: oversized,
		})
		require.Error(t, err)
		assert.Empty(t, rs.history)
		assert.Zero(t, rs.historyBytes)
	})
}

func TestMergeGoRouteExtensions_CapsRoutingTags(t *testing.T) {
	base := &domain.GoRouteExtensions{Tags: []string{"initial"}}
	for round := 0; round < 4; round++ {
		var batch []string
		for i := 0; i < 40; i++ {
			batch = append(batch, fmt.Sprintf("tag-%d-%d", round, i))
		}
		base = mergeGoRouteExtensions(base, &domain.GoRouteExtensions{Tags: batch})
	}
	assert.Len(t, base.Tags, maxRealtimeRoutingTags)

	var huge []string
	for i := 0; i < 120; i++ {
		huge = append(huge, fmt.Sprintf("huge-%d", i))
	}
	fromNilBase := mergeGoRouteExtensions(nil, &domain.GoRouteExtensions{Tags: huge})
	require.NotNil(t, fromNilBase)
	assert.Len(t, fromNilBase.Tags, maxRealtimeRoutingTags)

	fromNilOverride := mergeGoRouteExtensions(&domain.GoRouteExtensions{Tags: huge}, nil)
	require.NotNil(t, fromNilOverride)
	assert.Len(t, fromNilOverride.Tags, maxRealtimeRoutingTags)
}

func TestBuildOutboundClients_PropagatesBlockedIPsToGeminiMediaPolicy(t *testing.T) {
	cfg := config.Default()
	cfg.Security.Network.OutboundSSRF.BlockedIPs = []string{"203.0.113.42"}
	netPolicy, err := network.NewPolicy(cfg.Security.Network.OutboundSSRF)
	require.NoError(t, err)

	_, mediaClient, mediaPolicy, _, err := buildOutboundClients(cfg, netPolicy, nil)
	require.NoError(t, err)
	require.NotNil(t, mediaClient)
	require.NotNil(t, mediaPolicy)

	blockedURL, err := url.Parse("https://203.0.113.42/image.png")
	require.NoError(t, err)
	require.Error(t, mediaPolicy.ValidateURL(blockedURL), "operator BlockedIPs must be enforced by Gemini mediaPolicy")

	httpURL, err := url.Parse("http://example.com/image.png")
	require.NoError(t, err)
	require.Error(t, mediaPolicy.ValidateURL(httpURL), "Gemini mediaPolicy must enforce HTTPS-only")
}
