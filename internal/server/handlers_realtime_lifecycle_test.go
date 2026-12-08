package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
)

func TestRealtimeSessionLimits_Defaults(t *testing.T) {
	s := &GatewayServer{cfg: &config.Config{}}
	maxSession, idle, write, ping := s.realtimeSessionLimits()
	if maxSession != 30*time.Minute || idle != 5*time.Minute || write != 10*time.Second || ping != 30*time.Second {
		t.Fatalf("unexpected defaults: max=%s idle=%s write=%s ping=%s", maxSession, idle, write, ping)
	}
}

func TestRealtimeSendEvent_CancelsSessionOnWriteFailure(t *testing.T) {
	serverConnCh := make(chan *websocket.Conn, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		serverConnCh <- conn
		<-release
	}))
	defer srv.Close()
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	clientConn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer clientConn.Close(websocket.StatusNormalClosure, "done")

	var serverConn *websocket.Conn
	select {
	case serverConn = <-serverConnCh:
	case <-ctx.Done():
		t.Fatal("server websocket was not accepted")
	}

	canceled := make(chan struct{})
	rs := &realtimeSession{
		server:        &GatewayServer{cfg: defaultTestConfig()},
		conn:          serverConn,
		sessionCtx:    context.Background(),
		sessionCancel: func() { close(canceled) },
	}

	writeCtx, writeCancel := context.WithCancel(context.Background())
	writeCancel()
	if err := rs.sendEvent(writeCtx, map[string]any{"type": "response.created"}); err == nil {
		t.Fatal("expected write failure for a canceled context")
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("session must be canceled immediately after a failed frame write")
	}
}

func TestExecuteRealtimeTurn_DetachedSpendContext(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                 string
		detachedSpendTimeout time.Duration
		cancelAfterChat      bool
		stallRepo            bool
		wantMinDeadline      time.Duration
		wantMaxDeadline      time.Duration
		wantSpendErr         bool
	}{
		{
			name:                 "canceled caller preserves values and finite deadline",
			detachedSpendTimeout: 250 * time.Millisecond,
			cancelAfterChat:      true,
			stallRepo:            false,
			wantMinDeadline:      20 * time.Millisecond,
			wantMaxDeadline:      500 * time.Millisecond,
			wantSpendErr:         false,
		},
		{
			name:                 "stalled repository times out and returns 503 spend_persistence_unavailable",
			detachedSpendTimeout: 50 * time.Millisecond,
			cancelAfterChat:      false,
			stallRepo:            true,
			wantMinDeadline:      time.Millisecond,
			wantMaxDeadline:      250 * time.Millisecond,
			wantSpendErr:         true,
		},
		{
			name:                 "default server timeout arms default detached deadline",
			detachedSpendTimeout: 0,
			cancelAfterChat:      true,
			stallRepo:            false,
			wantMinDeadline:      defaultDetachedSpendRecordTimeout - time.Second,
			wantMaxDeadline:      defaultDetachedSpendRecordTimeout + time.Second,
			wantSpendErr:         false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			callerCtx, callerCancel := context.WithCancel(context.WithValue(t.Context(), spendTestContextKey{}, "realtime-trace-val"))
			defer callerCancel()

			var rec spendEnqueueCapture
			adp := &stubDetachedSpendAdapter{
				onChat: func(_ context.Context) (*domain.CanonicalChatResponse, error) {
					if tc.cancelAfterChat {
						callerCancel()
					}
					return &domain.CanonicalChatResponse{
						ID:       "chat-rt-1",
						Model:    "gpt-4o-mini",
						Provider: domain.ProviderOpenAI,
						Choices: []domain.CanonicalChoice{
							{
								Index:        0,
								Message:      domain.CanonicalMessage{Role: "assistant", Content: "hello"},
								FinishReason: "stop",
							},
						},
						Usage: domain.TokenUsage{PromptTokens: 14, CompletionTokens: 6, TotalTokens: 20},
					}, nil
				},
			}

			env := newDetachedSpendTestEnv(t, adp, rec.recordHook(tc.stallRepo))
			gw := &GatewayServer{
				cfg:                  defaultTestConfig(),
				serverInfra:          serverInfra{repo: env.repo},
				serverRoutingRuntime: serverRoutingRuntime{reliability: env.relMgr},
				serverFinOpsObs: serverFinOpsObs{
					spendWorker:          env.spendWorker,
					detachedSpendTimeout: tc.detachedSpendTimeout,
				},
			}

			idCtx := &domain.IdentityContext{
				OrgID:        env.orgID,
				VirtualKeyID: "vk-realtime-test",
			}
			chatReq := &domain.CanonicalChatRequest{
				RequestID: "rt-turn-req-1",
				Model:     "gpt-4o-mini",
				Messages:  []domain.CanonicalMessage{{Role: "user", Content: "ping"}},
			}

			started := time.Now()
			resp, err := gw.executeRealtimeTurn(
				callerCtx,
				idCtx,
				"sess-realtime-1",
				"gpt-4o-mini",
				"rt-turn-req-1",
				guardrails.PipelineRequestContext{},
				chatReq,
				14,
				14,
				64,
				nil,
			)
			elapsed := time.Since(started)

			assertDetachedSpendCapture(t, &rec, "realtime-trace-val", "/v1/realtime", env.orgID, tc.wantMinDeadline, tc.wantMaxDeadline)
			assertRealtimeTurnSpendResult(t, &rec, resp, err, elapsed, tc.wantSpendErr)
		})
	}
}

func assertRealtimeTurnSpendResult(
	t *testing.T,
	rec *spendEnqueueCapture,
	resp *domain.CanonicalChatResponse,
	err error,
	elapsed time.Duration,
	wantSpendErr bool,
) {
	t.Helper()
	if wantSpendErr {
		if resp != nil {
			t.Fatalf("expected nil response on spend persistence timeout, got %+v", resp)
		}
		var gwErr *domain.GatewayError
		if !errors.As(err, &gwErr) {
			t.Fatalf("expected *domain.GatewayError, got %T: %v", err, err)
		}
		if gwErr.StatusCode != http.StatusServiceUnavailable || gwErr.Code != "spend_persistence_unavailable" {
			t.Fatalf("unexpected gateway error: status=%d code=%q msg=%q", gwErr.StatusCode, gwErr.Code, gwErr.Message)
		}
		assertStalledSpendTimeout(t, rec, elapsed)
		return
	}
	if err != nil {
		t.Fatalf("executeRealtimeTurn returned unexpected error: %v", err)
	}
	if resp == nil || len(resp.Choices) != 1 || resp.Choices[0].Message.Content != "hello" {
		t.Fatalf("unexpected chat response: %+v", resp)
	}
}
