package a2a

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a/pb"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStreamSubscriberBufferCapacityIsConfigurable(t *testing.T) {
	sub := NewStreamSubscriber(nil, nil)
	if sub.bufferCapacity != 256 {
		t.Fatalf("expected default buffer capacity 256, got %d", sub.bufferCapacity)
	}
	sub.SetBufferCapacity(17)
	if sub.bufferCapacity != 17 {
		t.Fatalf("expected custom buffer capacity 17, got %d", sub.bufferCapacity)
	}
	sub.SetBufferCapacity(0)
	if sub.bufferCapacity != 17 {
		t.Fatalf("non-positive capacity should be ignored, got %d", sub.bufferCapacity)
	}
}

func TestUpstreamCardVerifierHonorsAllowedSigningAlgorithms(t *testing.T) {
	verifier := NewUpstreamCardVerifier(nil)
	verifier.AddTrustedKey("kid1", nil)
	verifier.SetAllowedAlgorithms([]string{"ES256"})

	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"PS256","kid":"kid1"}`))
	err := verifier.VerifyAgentCard(&pb.AgentCard{}, header+".e30.c2ln")
	require.ErrorContains(t, err, "not permitted by a2a.allowed_signing_algs")
}

func TestRouterServiceEnforcesMaxTaskLifespan(t *testing.T) {
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	agent := &domain.A2AAgent{
		ID:                 "agent_1",
		OrgID:              "org_test",
		Name:               "Test Agent",
		Slug:               "test-agent",
		EndpointURL:        "https://agent.example.com",
		TaskVisibilityMode: domain.TaskVisibilityKeyStrict,
		IsActive:           true,
		CreatedAt:          time.Now().UTC(),
		UpdatedAt:          time.Now().UTC(),
	}
	require.NoError(t, repo.CreateA2AAgent(ctx, agent))
	require.NoError(t, repo.CreateA2ATask(ctx, &domain.A2ATask{
		ID:           "task_old",
		AgentID:      agent.ID,
		OrgID:        "org_test",
		VirtualKeyID: "vk_caller_1",
		State:        domain.A2ATaskStateWorking,
		CreatedAt:    time.Now().UTC().Add(-2 * time.Hour),
		UpdatedAt:    time.Now().UTC().Add(-2 * time.Hour),
	}))

	policy, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: true,
		AllowInsecureHTTP:    false,
	})
	require.NoError(t, err)

	svc := NewRouterService(repo, nil, nil, policy, nil, nil, NewUpstreamCardVerifier(nil))
	svc.SetMaxTaskLifespan(time.Hour)

	_, err = svc.SendMessage(ctx, &domain.IdentityContext{
		KeyPrefix:    "sk-gw-client",
		VirtualKeyID: "vk_caller_1",
		OrgID:        "org_test",
	}, "test-agent", &pb.SendMessageRequest{
		Message: &pb.Message{
			MessageId: "msg_1",
			TaskId:    "task_old",
			Role:      pb.Role_ROLE_USER,
			Parts:     []*pb.Part{{Content: &pb.Part_Text{Text: "continue"}}},
		},
	})
	require.Error(t, err)
	var a2aErr *A2AError
	require.ErrorAs(t, err, &a2aErr)
	assert.Equal(t, CodeTaskStateTransitionInvalid, a2aErr.Code)
	assert.Contains(t, a2aErr.Message, "maximum task lifespan")
}
