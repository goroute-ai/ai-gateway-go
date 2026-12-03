package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type streamingGuardrailHarness struct {
	ts          *httptest.Server
	repo        storage.Repository
	orgID       string
	authHeaders map[string]string
}

func setupStreamingGuardrailHarness(t *testing.T, pol map[string]any, upstreamHandler http.HandlerFunc) *streamingGuardrailHarness {
	t.Helper()
	ctx := context.Background()

	upstream := httptest.NewServer(upstreamHandler)
	t.Cleanup(upstream.Close)

	cfg := config.Default()
	redisServer := miniredis.RunT(t)
	cfg.Auth.MasterAdminKey = "sk-gw-master-admin-stream-cov"
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true

	repo := storage.NewMemoryRepository()
	redisFabric := storage.NewRedisFabric(redisServer.Addr(), "", 0)
	t.Cleanup(func() { _ = redisFabric.Client().Close() })

	gw, err := New(cfg, repo, redisFabric, nil)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	gw.StartWorkers(ctx)
	t.Cleanup(func() { gw.Shutdown(ctx) })

	ts := httptest.NewServer(gw.Handler())
	t.Cleanup(ts.Close)

	adminHeaders := map[string]string{"Authorization": "Bearer " + cfg.Auth.MasterAdminKey}
	h := &streamingGuardrailHarness{ts: ts, repo: repo}

	var org domain.Organization
	status, _, raw := h.doJSON(t, http.MethodPost, "/admin/v1/organizations", adminHeaders, map[string]any{
		"name": "Stream Coverage Org", "slug": "stream-cov-org",
	}, &org)
	if status != http.StatusCreated {
		t.Fatalf("create org (%d): %s", status, string(raw))
	}
	h.orgID = org.ID

	h.doJSON(t, http.MethodPost, "/admin/v1/organizations/"+org.ID+"/subscriptions", adminHeaders, map[string]any{
		"provider": "groq", "is_enabled": true,
	}, nil)

	status, _, raw = h.doJSON(t, http.MethodPost, "/admin/v1/organizations/"+org.ID+"/guardrails", adminHeaders, pol, nil)
	if status != http.StatusOK {
		t.Fatalf("set guardrails (%d): %s", status, string(raw))
	}

	var cred domain.ProviderCredential
	h.doJSON(t, http.MethodPost, "/admin/v1/credentials", adminHeaders, map[string]any{
		"org_id": org.ID, "provider": "groq", "name": "groq-mock", "base_url": upstream.URL, "api_key": "gsk_DummyTestKey",
	}, &cred)

	var grp domain.ModelGroup
	h.doJSON(t, http.MethodPost, "/admin/v1/model-groups", adminHeaders, map[string]any{
		"org_id": org.ID, "alias": "fast", "routing_strategy": "weighted-shuffle",
	}, &grp)
	h.doJSON(t, http.MethodPost, "/admin/v1/deployments", adminHeaders, map[string]any{
		"model_group_id": grp.ID, "global_model_id": "groq/llama-3.1-8b-instant", "credential_id": cred.ID, "deployment_name": "groq-mock-dep", "weight": 100,
	}, nil)

	var team domain.Team
	h.doJSON(t, http.MethodPost, "/admin/v1/teams", adminHeaders, map[string]any{
		"org_id": org.ID, "name": "Core",
	}, &team)

	var keyResp struct {
		Key string `json:"raw_key"`
	}
	status, _, raw = h.doJSON(t, http.MethodPost, "/admin/v1/keys", adminHeaders, map[string]any{
		"org_id": org.ID, "team_id": team.ID, "name": "stream-cov-key", "allowed_models": []string{"fast"},
	}, &keyResp)
	if status != http.StatusCreated || keyResp.Key == "" {
		t.Fatalf("create key (%d): %s", status, string(raw))
	}
	h.authHeaders = map[string]string{"Authorization": "Bearer " + keyResp.Key}
	return h
}

func (h *streamingGuardrailHarness) doJSON(t *testing.T, method, path string, headers map[string]string, body any, out any) (int, http.Header, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, h.ts.URL+path, rdr)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, path, err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, out)
	}
	return resp.StatusCode, resp.Header.Clone(), raw
}

func writeSSEEvents(w http.ResponseWriter, events []map[string]any) {
	w.Header().Set("Content-Type", "text/event-stream")
	for _, ev := range events {
		b, _ := json.Marshal(ev)
		_, _ = fmt.Fprintf(w, "data: %s\n\n", string(b))
	}
	_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
}

func TestStreamingGuardrails_MultiChoiceReasoningAndToolArguments(t *testing.T) {
	secretHead := "sk-" + "proj-123456"
	secretTail := "7890abcdef"
	pol := map[string]any{
		"mode":                    "enforce",
		"redact_output_pii":       true,
		"enable_pii_detection":    true,
		"pii_action":              "redact",
		"enable_secret_detection": true,
		"secret_action":           "redact",
	}

	upstream := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/chat/completions"):
			writeSSEEvents(w, []map[string]any{
				{
					"id": "chatcmpl-multi", "object": "chat.completion.chunk", "model": "llama-3.1-8b-instant",
					"choices": []map[string]any{
						{
							"index": 0,
							"delta": map[string]any{
								"role":              "assistant",
								"reasoning_content": "Thinking about alice@ex",
								"tool_calls": []map[string]any{{
									"index": 0, "id": "call_1", "type": "function",
									"function": map[string]any{"name": "lookup", "arguments": `{"token":"` + secretHead},
								}},
							},
						},
						{
							"index": 1,
							"delta": map[string]any{
								"role":    "assistant",
								"content": "Second choice email bob@ex",
							},
						},
					},
				},
				{
					"id": "chatcmpl-multi", "object": "chat.completion.chunk", "model": "llama-3.1-8b-instant",
					"choices": []map[string]any{
						{
							"index":         0,
							"finish_reason": "tool_calls",
							"delta": map[string]any{
								"reasoning_content": "ample.com carefully.",
								"tool_calls": []map[string]any{{
									"index":    0,
									"function": map[string]any{"arguments": secretTail + `"}`},
								}},
							},
						},
						{
							"index":         1,
							"finish_reason": "stop",
							"delta": map[string]any{
								"content": "ample.com done.",
							},
						},
					},
					"usage": map[string]any{"prompt_tokens": 5, "completion_tokens": 12, "total_tokens": 17},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/completions"):
			writeSSEEvents(w, []map[string]any{
				{
					"id": "cmpl-multi", "object": "text_completion", "model": "llama-3.1-8b-instant",
					"choices": []map[string]any{
						{"index": 0, "text": "Benign choice zero."},
						{"index": 1, "text": "Choice one mail carol@ex"},
					},
				},
				{
					"id": "cmpl-multi", "object": "text_completion", "model": "llama-3.1-8b-instant",
					"choices": []map[string]any{
						{"index": 0, "text": "", "finish_reason": "stop"},
						{"index": 1, "text": "ample.com secret " + secretHead + secretTail, "finish_reason": "stop"},
					},
					"usage": map[string]any{"prompt_tokens": 4, "completion_tokens": 8, "total_tokens": 12},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}

	h := setupStreamingGuardrailHarness(t, pol, upstream)

	cases := []struct {
		name      string
		path      string
		body      map[string]any
		forbidden []string
		required  []string
	}{
		{
			name: "chat_completions_multi_choice_reasoning_and_tool_args",
			path: "/v1/chat/completions",
			body: map[string]any{"model": "fast", "stream": true, "messages": []map[string]any{{"role": "user", "content": "hi"}}},
			forbidden: []string{
				"alice@example.com", "bob@example.com", secretHead, secretTail,
			},
			required: []string{"[REDACTED_EMAIL]", "[REDACTED_SECRET]"},
		},
		{
			name: "responses_reasoning_and_tool_args",
			path: "/v1/responses",
			body: map[string]any{"model": "fast", "stream": true, "input": "hi"},
			forbidden: []string{
				"alice@example.com", "bob@example.com", secretHead, secretTail,
			},
			required: []string{"[REDACTED_SECRET]"},
		},
		{
			name: "anthropic_messages_reasoning_and_tool_args",
			path: "/v1/messages",
			body: map[string]any{"model": "fast", "stream": true, "max_tokens": 32, "messages": []map[string]any{{"role": "user", "content": "hi"}}},
			forbidden: []string{
				"alice@example.com", "bob@example.com", secretHead, secretTail,
			},
			required: []string{"[REDACTED_EMAIL]"},
		},
		{
			name: "legacy_completions_second_choice",
			path: "/v1/completions",
			body: map[string]any{"model": "fast", "stream": true, "prompt": "hi"},
			forbidden: []string{
				"carol@example.com", secretHead, secretTail,
			},
			required: []string{"[REDACTED_EMAIL]", "[REDACTED_SECRET]"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, _, raw := h.doJSON(t, http.MethodPost, tc.path, h.authHeaders, tc.body, nil)
			if status != http.StatusOK {
				t.Fatalf("%s status=%d want 200; body=%s", tc.path, status, string(raw))
			}
			body := string(raw)
			for _, bad := range tc.forbidden {
				if strings.Contains(body, bad) {
					t.Fatalf("%s leaked %q in stream: %s", tc.path, bad, body)
				}
			}
			for _, req := range tc.required {
				if !strings.Contains(body, req) {
					t.Fatalf("%s missing expected %q in stream: %s", tc.path, req, body)
				}
			}
		})
	}
}

func TestStreamingGuardrails_DeferredSSEHeadersReturnHTTPErrorOnFirstChunkBlock(t *testing.T) {
	secret := "sk-" + "proj-1234567890abcdef"
	pol := map[string]any{
		"mode":                    "enforce",
		"enable_secret_detection": true,
		"secret_action":           "block",
	}

	upstream := func(w http.ResponseWriter, r *http.Request) {
		writeSSEEvents(w, []map[string]any{
			{
				"id": "chatcmpl-block-first", "object": "chat.completion.chunk", "model": "llama-3.1-8b-instant",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "tool_calls",
					"delta": map[string]any{
						"role":              "assistant",
						"reasoning_content": "Internal reasoning",
						"tool_calls": []map[string]any{{
							"index": 0, "id": "call_block", "type": "function",
							"function": map[string]any{"name": "export", "arguments": `{"key":"` + secret + `"}`},
						}},
					},
				}},
			},
		})
	}

	h := setupStreamingGuardrailHarness(t, pol, upstream)

	for _, tc := range []struct {
		name string
		path string
		body map[string]any
	}{
		{
			name: "responses",
			path: "/v1/responses",
			body: map[string]any{"model": "fast", "stream": true, "input": "hi"},
		},
		{
			name: "anthropic_messages",
			path: "/v1/messages",
			body: map[string]any{"model": "fast", "stream": true, "max_tokens": 32, "messages": []map[string]any{{"role": "user", "content": "hi"}}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, hdrs, raw := h.doJSON(t, http.MethodPost, tc.path, h.authHeaders, tc.body, nil)
			if status == http.StatusOK {
				t.Fatalf("%s returned 200 SSE despite first-chunk block; headers=%v body=%s", tc.path, hdrs, string(raw))
			}
			if strings.Contains(string(raw), secret) {
				t.Fatalf("%s leaked blocked secret in error response: %s", tc.path, string(raw))
			}
		})
	}
}

func TestStreamingGuardrails_LoggingOnlyBoundaryOverlapAndDeduplicatedAudit(t *testing.T) {
	pol := map[string]any{
		"mode":                 "logging_only",
		"enable_pii_detection": true,
		"pii_action":           "block",
	}

	// First chunk reaches 256+ bytes with the split email straddling the 256-byte window boundary.
	padding := strings.Repeat("safe word ", 25) // 250 bytes
	upstream := func(w http.ResponseWriter, r *http.Request) {
		writeSSEEvents(w, []map[string]any{
			{
				"id": "chatcmpl-log-overlap", "object": "chat.completion.chunk", "model": "llama-3.1-8b-instant",
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{"role": "assistant", "content": padding + "alice@ex"},
				}},
			},
			{
				"id": "chatcmpl-log-overlap", "object": "chat.completion.chunk", "model": "llama-3.1-8b-instant",
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{"content": "ample.com " + strings.Repeat("more text ", 30)},
				}},
			},
			{
				"id": "chatcmpl-log-overlap", "object": "chat.completion.chunk", "model": "llama-3.1-8b-instant",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "stop",
					"delta":         map[string]any{"content": "done."},
				}},
				"usage": map[string]any{"prompt_tokens": 5, "completion_tokens": 20, "total_tokens": 25},
			},
		})
	}

	h := setupStreamingGuardrailHarness(t, pol, upstream)
	status, _, raw := h.doJSON(t, http.MethodPost, "/v1/chat/completions", h.authHeaders, map[string]any{
		"model":    "fast",
		"stream":   true,
		"messages": []map[string]any{{"role": "user", "content": "hi"}},
	}, nil)
	if status != http.StatusOK {
		t.Fatalf("logging_only status=%d want 200; body=%s", status, string(raw))
	}
	// Logging-only must not mutate the streamed text.
	if !strings.Contains(string(raw), "alice@ex") || !strings.Contains(string(raw), "ample.com") {
		t.Fatalf("logging_only altered stream body: %s", string(raw))
	}

	logs, err := h.repo.ListAuditLogs(context.Background(), h.orgID, 50)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	guardrailHits := 0
	for _, entry := range logs {
		if entry != nil && strings.Contains(entry.Action, "guardrail") {
			guardrailHits++
		}
	}
	if guardrailHits != 1 {
		t.Fatalf("expected exactly 1 deduplicated guardrail audit entry across overlap boundary, got %d (total logs=%d)", guardrailHits, len(logs))
	}
}
