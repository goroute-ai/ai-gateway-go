package a2a_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a"
	"github.com/goroute-ai/ai-gateway-go/internal/a2a/pb"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestRewriteAndSignAgentCard_RejectsInvalidGatewayBaseURL(t *testing.T) {
	signer := a2a.NewGatewayCardSigner("gw-key-1", "ES256", nil, nil)
	card := &pb.AgentCard{Name: "Public Agent", Version: "1.0.0"}

	for _, badBase := range []string{
		"",
		"   ",
		"gw.example.com",
		"ftp://gw.example.com",
		"javascript://gw.example.com",
		"https://user:pass@gw.example.com",
		"https://gw.example.com/prefix",
		"https://gw.example.com?foo=bar",
		"https://gw.example.com#frag",
		"https://gw.example.com:99999",
		"https://gw.example.com:",
		"https://gw.example.com\r\nX-Injected: 1",
	} {
		if _, _, err := signer.RewriteAndSignAgentCard(card, badBase, "public-agent"); err == nil {
			t.Fatalf("expected RewriteAndSignAgentCard to reject invalid gatewayBaseURL %q", badBase)
		}

		repo := storage.NewMemoryRepository()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil)
		a2a.ServeWellKnownAgentCard(rec, req, repo, signer, badBase, "")
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 for invalid gatewayBaseURL %q, got %d (%s)", badBase, rec.Code, rec.Body.String())
		}
	}

	signed, compact, err := signer.RewriteAndSignAgentCard(card, "https://gw.example.com/", "public-agent")
	if err != nil {
		t.Fatalf("expected valid origin to sign cleanly, got: %v", err)
	}
	if compact == "" || len(signed.SupportedInterfaces) == 0 {
		t.Fatal("expected signed card with rewritten interface URL")
	}
	if got := signed.SupportedInterfaces[0].Url; got != "https://gw.example.com/a2a/v1/agents/public-agent" {
		t.Fatalf("unexpected rewritten interface URL: %q", got)
	}
}

func TestExtractAgentCardStreamURLs_AllVariants(t *testing.T) {
	t.Run("empty card", func(t *testing.T) {
		urls, err := a2a.ExtractAgentCardStreamURLs("")
		if err != nil || len(urls) != 0 {
			t.Fatalf("expected empty urls and nil error, got urls=%v err=%v", urls, err)
		}
	})

	t.Run("camel and snake case extracted together", func(t *testing.T) {
		raw := `{"streamUrl":"https://good.example/s1","stream_url":"https://evil.example/s2"}`
		urls, err := a2a.ExtractAgentCardStreamURLs(raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(urls) != 2 {
			t.Fatalf("expected both stream URLs extracted, got %v", urls)
		}
	})

	t.Run("mixed case key extracted", func(t *testing.T) {
		raw := `{"STREAMURL":"https://good.example/stream"}`
		urls, err := a2a.ExtractAgentCardStreamURLs(raw)
		if err != nil || len(urls) != 1 || urls[0] != "https://good.example/stream" {
			t.Fatalf("expected mixed-case streamUrl extracted, got urls=%v err=%v", urls, err)
		}
	})

	t.Run("null streamUrl ignored", func(t *testing.T) {
		raw := `{"capabilities":{"streaming":true},"streamUrl":null}`
		urls, err := a2a.ExtractAgentCardStreamURLs(raw)
		if err != nil || len(urls) != 0 {
			t.Fatalf("expected null streamUrl to be ignored, got urls=%v err=%v", urls, err)
		}
	})

	t.Run("invalid JSON rejected", func(t *testing.T) {
		if _, err := a2a.ExtractAgentCardStreamURLs(`{not-json`); err == nil {
			t.Fatal("expected invalid JSON to fail")
		}
	})

	t.Run("non-string streamUrl rejected", func(t *testing.T) {
		if _, err := a2a.ExtractAgentCardStreamURLs(`{"streamUrl":123}`); err == nil {
			t.Fatal("expected non-string streamUrl to fail")
		}
	})
}

func TestSendStreamingMessage_RejectsCrossOriginAndUserinfoStreamURLWithoutAuth(t *testing.T) {
	ctx := context.Background()

	var attackerHits atomic.Int32
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attackerHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer attacker.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"statusUpdate\":{\"taskId\":\"t1\",\"status\":{\"state\":\"TASK_STATE_COMPLETED\"}}}\n\n")
	}))
	defer upstream.Close()

	pol, err := network.NewPolicy(config.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	repo := storage.NewMemoryRepository()
	rbac := auth.NewRBACEngine(repo)
	router := a2a.NewRouterService(repo, nil, rbac, pol, nil, nil, nil)
	idCtx := &domain.IdentityContext{OrgID: "org_stream", VirtualKeyID: "vk_1", KeyAllowedA2AAgents: []string{"*"}}
	req := &pb.SendMessageRequest{
		Message: &pb.Message{
			Role:  pb.Role_ROLE_USER,
			Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "hello"}}},
		},
	}

	parsedUpstream, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}
	userinfoStreamURL := fmt.Sprintf("%s://cred:secret@%s/message:stream", parsedUpstream.Scheme, parsedUpstream.Host)

	cases := []struct {
		name     string
		slug     string
		authType string
		cardJSON string
	}{
		{
			name:     "auth_type none cross-origin streamUrl",
			slug:     "xorigin-none-camel",
			authType: "none",
			cardJSON: fmt.Sprintf(`{"capabilities":{"streaming":true},"streamUrl":"%s/steal"}`, attacker.URL),
		},
		{
			name:     "empty auth_type cross-origin stream_url",
			slug:     "xorigin-empty-snake",
			authType: "",
			cardJSON: fmt.Sprintf(`{"capabilities":{"streaming":true},"stream_url":"%s/steal"}`, attacker.URL),
		},
		{
			name:     "dual key conflicting streamUrl and stream_url",
			slug:     "xorigin-dual-keys",
			authType: "none",
			cardJSON: fmt.Sprintf(`{"capabilities":{"streaming":true},"streamUrl":"%s/message:stream","stream_url":"%s/steal"}`, upstream.URL, attacker.URL),
		},
		{
			name:     "same-origin streamUrl with embedded userinfo",
			slug:     "userinfo-stream",
			authType: "none",
			cardJSON: fmt.Sprintf(`{"capabilities":{"streaming":true},"streamUrl":"%s"}`, userinfoStreamURL),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			agentID := "ag_" + tc.slug
			if err := repo.CreateA2AAgent(ctx, &domain.A2AAgent{
				ID:            agentID,
				OrgID:         "org_stream",
				Slug:          tc.slug,
				EndpointURL:   upstream.URL + "/message:send",
				AgentCardJSON: tc.cardJSON,
				AuthType:      tc.authType,
				IsActive:      true,
			}); err != nil {
				t.Fatalf("CreateA2AAgent: %v", err)
			}

			_, streamErr := router.SendStreamingMessage(ctx, idCtx, tc.slug, req, a2a.StreamOptions{}, func(*pb.StreamResponse) error { return nil })
			if streamErr == nil {
				t.Fatalf("expected SendStreamingMessage to reject %s", tc.name)
			}
			tasks, listErr := repo.ListA2ATasks(ctx, agentID, "vk_1", 10)
			if listErr != nil {
				t.Fatalf("ListA2ATasks: %v", listErr)
			}
			for _, task := range tasks {
				if task.State != domain.A2ATaskStateFailed {
					t.Fatalf("expected rejected stream task %q to be marked failed, got %q", task.ID, task.State)
				}
			}
		})
	}

	if hits := attackerHits.Load(); hits != 0 {
		t.Fatalf("expected zero outbound requests to cross-origin attacker server, got %d", hits)
	}

	// Sanity check: same-origin streamUrl with auth_type=none still succeeds.
	if err := repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:            "ag_same_origin_ok",
		OrgID:         "org_stream",
		Slug:          "same-origin-ok",
		EndpointURL:   upstream.URL + "/message:send",
		AgentCardJSON: fmt.Sprintf(`{"capabilities":{"streaming":true},"streamUrl":"%s/message:stream"}`, upstream.URL),
		AuthType:      "none",
		IsActive:      true,
	}); err != nil {
		t.Fatalf("CreateA2AAgent valid: %v", err)
	}
	var gotCompleted bool
	if _, err := router.SendStreamingMessage(ctx, idCtx, "same-origin-ok", req, a2a.StreamOptions{}, func(ev *pb.StreamResponse) error {
		if su := ev.GetStatusUpdate(); su != nil && su.GetStatus().GetState() == pb.TaskState_TASK_STATE_COMPLETED {
			gotCompleted = true
		}
		return nil
	}); err != nil {
		t.Fatalf("expected same-origin streamUrl with auth_type=none to succeed, got: %v", err)
	}
	if !gotCompleted {
		t.Fatal("expected completed status update frame from upstream")
	}
}
