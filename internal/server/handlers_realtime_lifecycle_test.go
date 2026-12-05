package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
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
