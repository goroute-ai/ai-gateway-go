package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/coder/websocket"
)

// RealtimeSession wraps a live `/v1/realtime` WebSocket connection.
// Callers must call Close when finished to terminate the WebSocket connection and release resources.
type RealtimeSession struct {
	conn *websocket.Conn
}

// ConnectRealtime opens a bidirectional WebSocket session to `/v1/realtime`.
func (c *Client) ConnectRealtime(ctx context.Context, model string) (*RealtimeSession, error) {
	return c.ConnectRealtimeWithHints(ctx, model, nil)
}

// ConnectRealtimeWithHints opens a bidirectional WebSocket session to `/v1/realtime`
// with initial upgrade-time routing hints attached via `X-Gateway-*` headers.
func (c *Client) ConnectRealtimeWithHints(ctx context.Context, model string, hints *RoutingHints) (*RealtimeSession, error) {
	wsURL, err := toWebSocketBaseURL(c.baseURL)
	if err != nil {
		return nil, err
	}
	endpoint := wsURL + "/v1/realtime"
	if strings.TrimSpace(model) != "" {
		endpoint += "?model=" + url.QueryEscape(model)
	}

	headers := http.Header{}
	if c.apiKey != "" {
		headers.Set("Authorization", "Bearer "+c.apiKey)
	}
	applyRoutingHintsHeaders(headers, hints)

	conn, resp, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{
		HTTPClient:   c.HTTPClient(),
		HTTPHeader:   headers,
		Subprotocols: []string{"realtime"},
	})
	if resp != nil && resp.Body != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if err != nil {
		return nil, fmt.Errorf("dial realtime websocket: %w", err)
	}
	return &RealtimeSession{conn: conn}, nil
}

func toWebSocketBaseURL(baseURL string) (string, error) {
	if rest, ok := strings.CutPrefix(baseURL, "https://"); ok {
		return "wss://" + rest, nil
	}
	if rest, ok := strings.CutPrefix(baseURL, "http://"); ok {
		return "ws://" + rest, nil
	}
	return "", fmt.Errorf("invalid gateway base URL for websocket dial: %q", baseURL)
}

func applyRoutingHintsHeaders(headers http.Header, hints *RoutingHints) {
	if headers == nil || hints == nil {
		return
	}
	if v := strings.TrimSpace(hints.AllowedRegion); v != "" {
		headers.Set("X-Gateway-Allowed-Region", v)
	}
	if len(hints.Tags) > 0 {
		headers.Set("X-Gateway-Tags", strings.Join(hints.Tags, ","))
	}
	if v := strings.TrimSpace(hints.SessionID); v != "" {
		headers.Set("X-Gateway-Session-Id", v)
	}
	if v := strings.TrimSpace(hints.PreferredDeploymentID); v != "" {
		headers.Set("X-Gateway-Preferred-Deployment-Id", v)
	}
	if hints.Priority != 0 {
		headers.Set("X-Gateway-Priority", strconv.Itoa(hints.Priority))
	}
	if hints.HedgeAfterMs > 0 {
		headers.Set("X-Gateway-Hedge-After-Ms", strconv.Itoa(hints.HedgeAfterMs))
	}
	if v := strings.TrimSpace(hints.RoutingStrategy); v != "" {
		headers.Set("X-Gateway-Routing-Strategy", v)
	}
	if hints.DropUnsupportedParams != nil {
		headers.Set("X-Gateway-Drop-Params", strconv.FormatBool(*hints.DropUnsupportedParams))
	}
}

// SendEvent sends a JSON RealtimeEvent over the open WebSocket session.
func (s *RealtimeSession) SendEvent(ctx context.Context, ev RealtimeEvent) error {
	if s == nil || s.conn == nil {
		return errors.New("realtime session is closed")
	}
	payload, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal realtime event: %w", err)
	}
	return s.conn.Write(ctx, websocket.MessageText, payload)
}

// ReadEvent reads the next JSON RealtimeEvent frame from the WebSocket session.
func (s *RealtimeSession) ReadEvent(ctx context.Context) (*RealtimeEvent, error) {
	if s == nil || s.conn == nil {
		return nil, errors.New("realtime session is closed")
	}
	for {
		msgType, data, err := s.conn.Read(ctx)
		if err != nil {
			return nil, err
		}
		if msgType != websocket.MessageText {
			continue
		}
		var ev RealtimeEvent
		if err := json.Unmarshal(data, &ev); err != nil {
			return nil, fmt.Errorf("decode realtime event: %w", err)
		}
		return &ev, nil
	}
}

// Close terminates the Realtime WebSocket session gracefully.
func (s *RealtimeSession) Close() error {
	if s == nil || s.conn == nil {
		return nil
	}
	return s.conn.Close(websocket.StatusNormalClosure, "client closed")
}
