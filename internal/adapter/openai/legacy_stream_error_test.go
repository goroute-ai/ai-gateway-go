package openai

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/adapter"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
)

func TestOpenAI_LegacyStreamCompletion_TruncatedEOFEmitsErrorChunk(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"id\":\"cmpl-trunc\",\"object\":\"text_completion\",\"model\":\"gpt-3.5-turbo-instruct\",\"choices\":[{\"index\":0,\"text\":\"partial\",\"finish_reason\":null}]}\n\n"))
		// Close without [DONE] or finish_reason.
	}))
	defer srv.Close()

	policy, err := network.NewPolicy(network.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	adp := NewAdapter(srv.Client())
	adp.SetSSRFPolicy(policy)

	dep := &domain.Deployment{
		ID:          "dep-legacy-trunc",
		GlobalModel: &domain.GlobalModel{Provider: domain.ProviderOpenAI, ModelName: "gpt-3.5-turbo-instruct"},
		Credential:  &domain.ProviderCredential{BaseURL: srv.URL, DecryptedAPIKey: strings.Join([]string{"mock", "legacy", "key"}, "-")},
	}

	ch, err := adp.StreamTextCompletion(t.Context(), dep, &domain.CanonicalCompletionRequest{
		Model:  "gpt-3.5-turbo-instruct",
		Prompt: domain.CompletionPrompt{Strings: []string{"hello"}},
	})
	if err != nil {
		t.Fatalf("StreamTextCompletion: %v", err)
	}

	var sawText bool
	var streamErr error
	for chunk := range ch {
		if chunk.Err != nil {
			streamErr = chunk.Err
			continue
		}
		if len(chunk.Choices) > 0 && chunk.Choices[0].Delta.Content == "partial" {
			sawText = true
		}
	}
	if !sawText {
		t.Fatalf("expected partial text chunk before truncation")
	}
	if streamErr == nil {
		t.Fatalf("expected terminal stream error chunk on truncated SSE without [DONE]")
	}
}

func TestOpenAI_LegacyStreamCompletion_RequireStreamDoneToggle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"id\":\"cmpl-fin\",\"object\":\"text_completion\",\"model\":\"gpt-3.5-turbo-instruct\",\"choices\":[{\"index\":0,\"text\":\"done\",\"finish_reason\":\"stop\"}]}\n\n"))
		// Clean EOF after finish_reason without [DONE].
	}))
	defer srv.Close()

	policy, err := network.NewPolicy(network.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	adp := NewAdapter(srv.Client())
	adp.SetSSRFPolicy(policy)
	dep := &domain.Deployment{
		ID:          "dep-legacy-fin",
		GlobalModel: &domain.GlobalModel{Provider: domain.ProviderOpenAI, ModelName: "gpt-3.5-turbo-instruct"},
		Credential:  &domain.ProviderCredential{BaseURL: srv.URL, DecryptedAPIKey: strings.Join([]string{"mock", "legacy", "key"}, "-")},
	}
	req := &domain.CanonicalCompletionRequest{
		Model:  "gpt-3.5-turbo-instruct",
		Prompt: domain.CompletionPrompt{Strings: []string{"hello"}},
	}

	// Default (require_stream_done=false): clean EOF after finish_reason succeeds.
	chDefault, err := adp.StreamTextCompletion(t.Context(), dep, req)
	if err != nil {
		t.Fatalf("StreamTextCompletion default: %v", err)
	}
	for chunk := range chDefault {
		if chunk.Err != nil {
			t.Fatalf("expected clean EOF after finish_reason to succeed by default, got error: %v", chunk.Err)
		}
	}

	// Strict mode (require_stream_done=true): missing [DONE] fails closed.
	strictCtx := adapter.WithRequireStreamDone(t.Context(), true)
	chStrict, err := adp.StreamTextCompletion(strictCtx, dep, req)
	if err != nil {
		t.Fatalf("StreamTextCompletion strict: %v", err)
	}
	var strictErr error
	for chunk := range chStrict {
		if chunk.Err != nil {
			strictErr = chunk.Err
		}
	}
	if strictErr == nil {
		t.Fatal("expected terminal error chunk when require_stream_done=true and [DONE] is absent")
	}
}

type panicStreamRoundTripper struct {
	fn func(*http.Request) (*http.Response, error)
}

func (f panicStreamRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f.fn(r)
}

type panicStreamReadCloser struct {
	prefix    []byte
	panicVal  string
	closed    *atomic.Bool
	closeOnce sync.Once
	closedCh  chan struct{}
}

func (r *panicStreamReadCloser) Read(p []byte) (int, error) {
	if len(r.prefix) > 0 {
		n := copy(p, r.prefix)
		r.prefix = r.prefix[n:]
		return n, nil
	}
	panic(r.panicVal)
}

func (r *panicStreamReadCloser) Close() error {
	r.closed.Store(true)
	if r.closedCh != nil {
		r.closeOnce.Do(func() { close(r.closedCh) })
	}
	return nil
}

func assertOpenAIStreamPanicErr(t *testing.T, gotErr error, rawPanic string) {
	t.Helper()
	var gwErr *domain.GatewayError
	if !errors.As(gotErr, &gwErr) || gwErr.StatusCode != http.StatusInternalServerError || gwErr.Code != "internal_error" || gwErr.Provider != domain.ProviderOpenAI {
		t.Fatalf("expected 500 internal_error GatewayError for OpenAI, got %v", gotErr)
	}
	if strings.Contains(gotErr.Error(), rawPanic) || strings.Contains(gwErr.Message, rawPanic) {
		t.Fatalf("error leaked raw panic text: %v", gotErr)
	}
}

func TestOpenAI_StreamTextCompletion_PanicRecovery(t *testing.T) {
	t.Parallel()

	const rawPanic = "sensitive-openai-stream-panic-sentinel"
	const singleChunkEvent = "data: {\"id\":\"cmpl-1\",\"object\":\"text_completion\",\"model\":\"gpt-3.5-turbo-instruct\",\"choices\":[{\"index\":0,\"text\":\"hello\",\"finish_reason\":null}]}\n\n"

	tests := []struct {
		name               string
		prefix             string
		wantText           string
		waitCloseBeforePop bool
	}{
		{
			name: "panic on first read delivers safe error and closes body and channel",
		},
		{
			name:     "panic after first chunk delivers partial chunk then safe error",
			prefix:   singleChunkEvent,
			wantText: "hello",
		},
		{
			name:               "panic with full 16-slot channel still closes body and channel without deadlock",
			prefix:             strings.Repeat(singleChunkEvent, 16),
			wantText:           strings.Repeat("hello", 16),
			waitCloseBeforePop: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var bodyClosed atomic.Bool
			bodyClosedCh := make(chan struct{})
			client := &http.Client{
				Transport: panicStreamRoundTripper{
					fn: func(_ *http.Request) (*http.Response, error) {
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
							Body: &panicStreamReadCloser{
								prefix:   []byte(tc.prefix),
								panicVal: rawPanic,
								closed:   &bodyClosed,
								closedCh: bodyClosedCh,
							},
						}, nil
					},
				},
			}
			policy, err := network.NewPolicy(network.OutboundSSRFConfig{AllowPrivateNetworks: true, AllowInsecureHTTP: true})
			if err != nil {
				t.Fatal(err)
			}
			adp := NewAdapter(client)
			adp.SetSSRFPolicy(policy)

			dep := &domain.Deployment{
				ID:          "dep-openai-panic",
				GlobalModel: &domain.GlobalModel{Provider: domain.ProviderOpenAI, ModelName: "gpt-3.5-turbo-instruct"},
				Credential:  &domain.ProviderCredential{BaseURL: "http://127.0.0.1:8080/v1", DecryptedAPIKey: strings.Join([]string{"mock", "legacy", "key"}, "-")},
			}

			ch, err := adp.StreamTextCompletion(t.Context(), dep, &domain.CanonicalCompletionRequest{
				Model:  "gpt-3.5-turbo-instruct",
				Prompt: domain.CompletionPrompt{Strings: []string{"hi"}},
			})
			if err != nil {
				t.Fatalf("StreamTextCompletion: %v", err)
			}

			if tc.waitCloseBeforePop {
				select {
				case <-bodyClosedCh:
				case <-time.After(2 * time.Second):
					t.Fatal("timed out waiting for response body close on full channel panic recovery")
				}
			}

			var gotText strings.Builder
			var gotErr error
			for chunk := range ch {
				if chunk.Err != nil {
					gotErr = chunk.Err
					continue
				}
				for _, c := range chunk.Choices {
					gotText.WriteString(c.Delta.Content)
				}
			}

			if !bodyClosed.Load() {
				t.Fatal("expected response body to be closed after panic recovery")
			}
			if gotText.String() != tc.wantText {
				t.Fatalf("text = %q, want %q", gotText.String(), tc.wantText)
			}
			if tc.waitCloseBeforePop {
				return
			}
			assertOpenAIStreamPanicErr(t, gotErr, rawPanic)
		})
	}
}
