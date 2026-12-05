package logger

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

type captureSlogHandler struct {
	records []map[string]any
}

func (c *captureSlogHandler) Enabled(context.Context, slog.Level) bool { return true }
func (c *captureSlogHandler) Handle(_ context.Context, r slog.Record) error {
	m := map[string]any{"msg": r.Message, "level": r.Level.String()}
	r.Attrs(func(a slog.Attr) bool {
		m[a.Key] = a.Value.Any()
		return true
	})
	c.records = append(c.records, m)
	return nil
}
func (c *captureSlogHandler) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *captureSlogHandler) WithGroup(string) slog.Handler      { return c }

func TestHTTPMiddlewareIncludesDownstreamTenantIdentityAndOTLPScrubsSecrets(t *testing.T) {
	var buf bytes.Buffer
	otlpCap := &captureSlogHandler{}
	l := NewWithOTLPHandler(Config{Level: "info", Format: "json", Output: &buf}, otlpCap)

	mw := HTTPMiddleware(l)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Simulates downstream auth middleware setting tenant identity on a child context.
		SetRequestIdentity(r.Context(), RequestIdentity{
			OrgID:        "org_acme",
			TeamID:       "team_ai",
			VirtualKeyID: "vk_123",
			KeyPrefix:    "sk-gw-abc123",
		})
		SetInferenceMeta(r.Context(), InferenceMeta{
			Model:      "gpt-4.1",
			Provider:   "openai",
			CostMicros: 500,
		})
		l.InfoContext(r.Context(), "calling upstream with Bearer sk-secret-token-9999",
			slog.String("email", "alice@example.com"),
			slog.String("api_key", "sk-gw-live-supersecret"),
		)
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected >= 2 log lines, got %q", buf.String())
	}

	// Verify final HTTP access log line includes tenant identity resolved by downstream auth MW.
	var accessLog map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &accessLog); err != nil {
		t.Fatalf("unmarshal access log: %v", err)
	}
	if accessLog["org_id"] != "org_acme" || accessLog["team_id"] != "team_ai" || accessLog["virtual_key_id"] != "vk_123" || accessLog["key_prefix"] != "sk-gw-abc123" {
		t.Fatalf("HTTP access log missing tenant identity: %+v", accessLog)
	}
	if accessLog["model"] != "gpt-4.1" || accessLog["provider"] != "openai" {
		t.Fatalf("HTTP access log missing inference meta: %+v", accessLog)
	}

	// Verify OTLP handler received scrubbed records (zero raw secrets or emails!).
	if len(otlpCap.records) < 2 {
		t.Fatalf("expected >= 2 OTLP records, got %d", len(otlpCap.records))
	}
	firstOTLP := otlpCap.records[0]
	if msg, _ := firstOTLP["msg"].(string); strings.Contains(msg, "sk-secret-token-9999") {
		t.Fatalf("secret leaked into OTLP log message: %q", msg)
	}
	if email, _ := firstOTLP["email"].(string); strings.Contains(email, "alice@example.com") {
		t.Fatalf("email leaked into OTLP log attribute: %q", email)
	}
	if apiKey, _ := firstOTLP["api_key"].(string); strings.Contains(apiKey, "supersecret") {
		t.Fatalf("api_key leaked into OTLP log attribute: %q", apiKey)
	}
	accessOTLP := otlpCap.records[len(otlpCap.records)-1]
	if accessOTLP["org_id"] != "org_acme" {
		t.Fatalf("expected org_id on OTLP access log, got %+v", accessOTLP)
	}
}

func TestOTLPFilterBlocksDebugAndHealthProbesAndSamplesInfoOnly(t *testing.T) {
	var buf bytes.Buffer
	otlpCap := &captureSlogHandler{}
	filteredOTLP := NewFilterHandler(otlpCap, slog.LevelInfo, 0.5)
	l := NewWithOTLPHandler(Config{Level: "info", Format: "json", Output: &buf}, filteredOTLP)

	// 1. /healthz probe logs at DEBUG; neither stdout nor OTLP should receive it.
	mw := HTTPMiddleware(l)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "198.51.100.7:54321"
	mw.ServeHTTP(httptest.NewRecorder(), req)
	if buf.Len() != 0 || len(otlpCap.records) != 0 {
		t.Fatalf("expected /healthz DEBUG probe suppressed from stdout and OTLP, stdout=%q otlp=%d", buf.String(), len(otlpCap.records))
	}

	// 2. Direct Debug call must also be suppressed when minLevel is Info.
	l.Debug("debug-only message")
	if len(otlpCap.records) != 0 {
		t.Fatalf("expected DEBUG message suppressed from OTLP, got %+v", otlpCap.records)
	}

	// 3. Sampling at 0.5 keeps ~half of INFO records and 100% of WARN/ERROR records.
	for i := range 20 {
		l.Info("info-sample", slog.Int("i", i))
	}
	infoCount := len(otlpCap.records)
	if infoCount != 10 {
		t.Fatalf("expected deterministic 50%% INFO sampling (10/20), got %d", infoCount)
	}
	for i := range 5 {
		l.Warn("warn-always", slog.Int("i", i))
		l.Error("error-always", slog.Int("i", i))
	}
	if got := len(otlpCap.records) - infoCount; got != 10 {
		t.Fatalf("expected all 10 WARN/ERROR records exported without sampling, got %d", got)
	}

	// 4. WithSkipOTLP writes to stdout while suppressing OTLP fan-out.
	beforeOTLP := len(otlpCap.records)
	buf.Reset()
	l.ErrorContext(WithSkipOTLP(context.Background()), "internal exporter warning")
	if !strings.Contains(buf.String(), "internal exporter warning") {
		t.Fatalf("expected WithSkipOTLP record on stdout, got %q", buf.String())
	}
	if len(otlpCap.records) != beforeOTLP {
		t.Fatalf("expected WithSkipOTLP to skip OTLP fan-out, got %d new records", len(otlpCap.records)-beforeOTLP)
	}
}

func TestContextHandlerPreservesGroupsOnOTLPAndEnrichesUserID(t *testing.T) {
	var buf bytes.Buffer
	otlpCap := &captureSlogHandler{}
	l := NewWithOTLPHandler(Config{Level: "info", Format: "json", Output: &buf}, otlpCap)

	ctx := auth.WithIdentity(context.Background(), &domain.IdentityContext{
		OrgID:        "org_u",
		TeamID:       "team_u",
		VirtualKeyID: "vk_u",
		KeyPrefix:    "sk-gw-u1",
		UserID:       "usr_alice_42",
	})
	l.WithGroup("upstream").InfoContext(ctx, "provider call", slog.String("secret", "sk-live-secret999"), slog.Int("status", 502))

	if len(otlpCap.records) != 1 {
		t.Fatalf("expected 1 OTLP record, got %d", len(otlpCap.records))
	}
	rec := otlpCap.records[0]
	if rec["user_id"] != "usr_alice_42" || rec["org_id"] != "org_u" {
		t.Fatalf("expected user_id and org_id on OTLP record, got %+v", rec)
	}
	groupVal, ok := rec["upstream"].([]slog.Attr)
	if !ok || len(groupVal) != 2 {
		t.Fatalf("expected nested upstream group on OTLP record, got %#v", rec["upstream"])
	}
	if groupVal[0].Value.String() != "sk-[REDACTED]" {
		t.Fatalf("expected grouped secret scrubbed on OTLP record, got %q", groupVal[0].Value.String())
	}

	// Verify OperatorContext.ActorID populates user_id as well.
	opCtx := auth.WithOperator(context.Background(), &domain.OperatorContext{
		OrgID:   "org_ops",
		TeamID:  "team_ops",
		ActorID: "op_actor_7",
	})
	l.InfoContext(opCtx, "operator action")
	opRec := otlpCap.records[1]
	if opRec["user_id"] != "op_actor_7" || opRec["org_id"] != "org_ops" {
		t.Fatalf("expected operator ActorID as user_id, got %+v", opRec)
	}
}

func TestNewWithHandlerScrubsExternalHandlerAndStripsRemotePort(t *testing.T) {
	var buf bytes.Buffer
	rawHandler := slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})
	wrapped := NewWithHandler(rawHandler)

	// Re-wrapping a ContextHandler must not double-wrap.
	wrappedAgain := NewWithHandler(wrapped.Handler())
	if _, ok := wrappedAgain.Handler().(*ContextHandler); !ok {
		t.Fatalf("expected *ContextHandler, got %T", wrappedAgain.Handler())
	}

	groqFixture := "gsk_" + strings.Repeat("m", 24)
	mw := HTTPMiddleware(wrappedAgain)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		SetRequestIdentity(r.Context(), RequestIdentity{
			OrgID:  "org_sdk",
			UserID: "usr_sdk_1",
		})
		wrappedAgain.InfoContext(r.Context(), "sdk event with Bearer "+strings.Repeat("p", 16),
			slog.String("api_key", groqFixture),
			slog.String("email", "bob@example.com"),
		)
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.RemoteAddr = "203.0.113.9:49152"
	mw.ServeHTTP(httptest.NewRecorder(), req)

	out := buf.String()
	for _, forbidden := range []string{strings.Repeat("p", 16), strings.Repeat("m", 24), "bob@example.com"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("NewWithHandler leaked %q into external handler output: %s", forbidden, out)
		}
	}
	if !strings.Contains(out, `"remote_ip":"203.0.113.9"`) || strings.Contains(out, ":49152") {
		t.Fatalf("expected remote_ip without ephemeral port, got: %s", out)
	}
	if !strings.Contains(out, `"user_id":"usr_sdk_1"`) {
		t.Fatalf("expected user_id from RequestIdentity holder, got: %s", out)
	}

	// Verify YAML Environment:"production" triggers JSON format even when GATEWAY_ENV is unset.
	t.Setenv("GATEWAY_ENV", "")
	t.Setenv("ENV", "")
	var prodBuf bytes.Buffer
	prodLogger := New(Config{Level: "info", Environment: "production", Output: &prodBuf})
	prodLogger.Info("prod json auto")
	var parsed map[string]any
	if err := json.Unmarshal(prodBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("expected JSON log when Config.Environment=production, got %q (%v)", prodBuf.String(), err)
	}
}
