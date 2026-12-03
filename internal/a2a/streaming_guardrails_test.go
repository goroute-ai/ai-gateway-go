package a2a

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a/pb"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func collectStreamResponseText(ev *pb.StreamResponse) string {
	if ev == nil {
		return ""
	}
	var b strings.Builder
	appendParts := func(parts []*pb.Part) {
		for _, p := range parts {
			if txt, ok := p.GetContent().(*pb.Part_Text); ok {
				b.WriteString(txt.Text)
			}
		}
	}
	switch p := ev.GetPayload().(type) {
	case *pb.StreamResponse_ArtifactUpdate:
		if p.ArtifactUpdate != nil && p.ArtifactUpdate.Artifact != nil {
			appendParts(p.ArtifactUpdate.Artifact.Parts)
		}
	case *pb.StreamResponse_StatusUpdate:
		if p.StatusUpdate != nil && p.StatusUpdate.Status != nil && p.StatusUpdate.Status.Message != nil {
			appendParts(p.StatusUpdate.Status.Message.Parts)
		}
	case *pb.StreamResponse_Message:
		if p.Message != nil {
			appendParts(p.Message.Parts)
		}
	case *pb.StreamResponse_Task:
		if p.Task != nil && p.Task.Status != nil && p.Task.Status.Message != nil {
			appendParts(p.Task.Status.Message.Parts)
		}
	}
	return b.String()
}

func newSplitSecretA2AUpstream(t *testing.T, part1, part2 string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/message:stream") {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)

			frames := []*pb.StreamResponse{
				{
					Payload: &pb.StreamResponse_ArtifactUpdate{
						ArtifactUpdate: &pb.TaskArtifactUpdateEvent{
							TaskId: "upstream-task",
							Artifact: &pb.Artifact{
								ArtifactId: "art-1",
								Parts:      []*pb.Part{{Content: &pb.Part_Text{Text: part1}}},
							},
						},
					},
				},
				{
					Payload: &pb.StreamResponse_ArtifactUpdate{
						ArtifactUpdate: &pb.TaskArtifactUpdateEvent{
							TaskId: "upstream-task",
							Artifact: &pb.Artifact{
								ArtifactId: "art-1",
								Parts:      []*pb.Part{{Content: &pb.Part_Text{Text: part2}}},
							},
						},
					},
				},
				{
					Payload: &pb.StreamResponse_StatusUpdate{
						StatusUpdate: &pb.TaskStatusUpdateEvent{
							TaskId: "upstream-task",
							Status: &pb.TaskStatus{
								State: pb.TaskState_TASK_STATE_COMPLETED,
								Message: &pb.Message{
									Role:  pb.Role_ROLE_AGENT,
									Parts: []*pb.Part{{Content: &pb.Part_Text{Text: " done"}}},
								},
							},
						},
					},
				},
			}
			for _, f := range frames {
				b, _ := ProtoJSONMarshaler.Marshal(f)
				_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
				if flusher != nil {
					flusher.Flush()
				}
			}
			return
		}
		http.NotFound(w, r)
	}))
}

func setupA2AStreamingGuardrailRouter(t *testing.T, pol *domain.GuardrailPolicy, endpointURL string) (*RouterService, storage.Repository) {
	t.Helper()
	ctx := context.Background()
	repo := storage.NewMemoryRepository()
	if err := repo.SetGuardrailPolicy(ctx, pol); err != nil {
		t.Fatalf("SetGuardrailPolicy: %v", err)
	}
	if err := repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:            "ag-split",
		OrgID:         pol.OrgID,
		Name:          "Split Guardrail Agent",
		Slug:          "split-agent",
		EndpointURL:   endpointURL + "/message:send",
		AgentCardJSON: `{"name":"Split Guardrail Agent","capabilities":{"streaming":true}}`,
		IsActive:      true,
	}); err != nil {
		t.Fatalf("CreateA2AAgent: %v", err)
	}
	router := newTestStreamingRouter(t, repo)
	router.SetGuardrails(guardrails.NewEngine(repo))
	return router, repo
}

func TestA2AStreamingGuardrails_CrossFrameSplitSecret_IncrementalAndBuffered(t *testing.T) {
	ctx := context.Background()
	secretPrefix := "sk-" + "proj-123456"
	secretSuffix := "7890abcdef"
	upstream := newSplitSecretA2AUpstream(t, "Token: "+secretPrefix, secretSuffix+" end")
	defer upstream.Close()

	idCtx := &domain.IdentityContext{OrgID: "org-a2a", VirtualKeyID: "vk-a2a"}
	req := &pb.SendMessageRequest{
		Message: &pb.Message{
			Role:  pb.Role_ROLE_USER,
			Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "run"}}},
		},
	}

	for _, tc := range []struct {
		name string
		mode string
	}{
		{name: "incremental", mode: streamGuardrailsIncremental},
		{name: "buffered", mode: streamGuardrailsBuffered},
	} {
		t.Run("redact_"+tc.name, func(t *testing.T) {
			pol := &domain.GuardrailPolicy{
				OrgID:                 "org-a2a",
				Mode:                  domain.GuardrailModeEnforce,
				RedactOutputPII:       true,
				EnableSecretDetection: true,
				SecretAction:          domain.GuardrailActionRedact,
			}
			router, _ := setupA2AStreamingGuardrailRouter(t, pol, upstream.URL)
			var combined strings.Builder
			_, err := router.SendStreamingMessage(ctx, idCtx, "split-agent", req, StreamOptions{
				OutboundGuardrails: tc.mode,
			}, func(ev *pb.StreamResponse) error {
				combined.WriteString(collectStreamResponseText(ev))
				return nil
			})
			if err != nil {
				t.Fatalf("SendStreamingMessage redact (%s) failed: %v", tc.name, err)
			}
			got := combined.String()
			if strings.Contains(got, secretPrefix) || strings.Contains(got, secretSuffix) {
				t.Fatalf("(%s) cross-frame split secret leaked: %q", tc.name, got)
			}
			if !strings.Contains(got, "[REDACTED_SECRET]") {
				t.Fatalf("(%s) expected [REDACTED_SECRET], got %q", tc.name, got)
			}
		})

		t.Run("block_"+tc.name, func(t *testing.T) {
			pol := &domain.GuardrailPolicy{
				OrgID:                 "org-a2a",
				Mode:                  domain.GuardrailModeEnforce,
				EnableSecretDetection: true,
				SecretAction:          domain.GuardrailActionBlock,
			}
			router, _ := setupA2AStreamingGuardrailRouter(t, pol, upstream.URL)
			var combined strings.Builder
			_, err := router.SendStreamingMessage(ctx, idCtx, "split-agent", req, StreamOptions{
				OutboundGuardrails: tc.mode,
			}, func(ev *pb.StreamResponse) error {
				combined.WriteString(collectStreamResponseText(ev))
				return nil
			})
			if err == nil {
				t.Fatalf("(%s) expected cross-frame split secret to be blocked; got %q", tc.name, combined.String())
			}
			if strings.Contains(combined.String(), secretPrefix) || strings.Contains(combined.String(), secretSuffix) {
				t.Fatalf("(%s) leaked split secret before block: %q", tc.name, combined.String())
			}
		})
	}
}

func TestA2AStreamingGuardrails_CrossPartSplitEmail_UnaryAndStreaming(t *testing.T) {
	ctx := context.Background()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/message:stream") {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			ev := &pb.StreamResponse{
				Payload: &pb.StreamResponse_StatusUpdate{
					StatusUpdate: &pb.TaskStatusUpdateEvent{
						TaskId: "upstream-part-task",
						Status: &pb.TaskStatus{
							State: pb.TaskState_TASK_STATE_COMPLETED,
							Message: &pb.Message{
								Role: pb.Role_ROLE_AGENT,
								Parts: []*pb.Part{
									{Content: &pb.Part_Text{Text: "Email alice@ex"}},
									{Content: &pb.Part_Text{Text: "ample.com please."}},
								},
							},
						},
					},
				},
			}
			b, _ := ProtoJSONMarshaler.Marshal(ev)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		resp := &pb.SendMessageResponse{
			Payload: &pb.SendMessageResponse_Task{
				Task: &pb.Task{
					Id: "unary-part-task",
					Status: &pb.TaskStatus{
						State: pb.TaskState_TASK_STATE_COMPLETED,
						Message: &pb.Message{
							Role: pb.Role_ROLE_AGENT,
							Parts: []*pb.Part{
								{Content: &pb.Part_Text{Text: "Email alice@ex"}},
								{Content: &pb.Part_Text{Text: "ample.com please."}},
							},
						},
					},
				},
			},
		}
		b, _ := ProtoJSONMarshaler.Marshal(resp)
		_, _ = w.Write(b)
	}))
	defer upstream.Close()

	pol := &domain.GuardrailPolicy{
		OrgID:              "org-parts",
		Mode:               domain.GuardrailModeEnforce,
		RedactOutputPII:    true,
		EnablePIIDetection: true,
		PIIAction:          domain.GuardrailActionRedact,
	}
	router, _ := setupA2AStreamingGuardrailRouter(t, pol, upstream.URL)
	idCtx := &domain.IdentityContext{OrgID: "org-parts", VirtualKeyID: "vk-parts"}
	req := &pb.SendMessageRequest{
		Message: &pb.Message{
			Role:  pb.Role_ROLE_USER,
			Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "hi"}}},
		},
	}

	// Unary cross-part PII redaction.
	unaryResp, err := router.SendMessage(ctx, idCtx, "split-agent", req)
	if err != nil {
		t.Fatalf("SendMessage failed: %v", err)
	}
	var unaryText strings.Builder
	for _, p := range unaryResp.GetTask().GetStatus().GetMessage().GetParts() {
		if txt, ok := p.GetContent().(*pb.Part_Text); ok {
			unaryText.WriteString(txt.Text)
		}
	}
	if strings.Contains(unaryText.String(), "alice@example.com") || !strings.Contains(unaryText.String(), "[REDACTED_EMAIL]") {
		t.Fatalf("unary cross-part email not redacted: %q", unaryText.String())
	}

	// Streaming cross-part PII redaction.
	var streamText strings.Builder
	_, err = router.SendStreamingMessage(ctx, idCtx, "split-agent", req, StreamOptions{}, func(ev *pb.StreamResponse) error {
		streamText.WriteString(collectStreamResponseText(ev))
		return nil
	})
	if err != nil {
		t.Fatalf("SendStreamingMessage failed: %v", err)
	}
	if strings.Contains(streamText.String(), "alice@example.com") || !strings.Contains(streamText.String(), "[REDACTED_EMAIL]") {
		t.Fatalf("streaming cross-part email not redacted: %q", streamText.String())
	}
}
