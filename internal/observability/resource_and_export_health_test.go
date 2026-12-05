package observability

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestBuildResourceIncludesStandardAttributesAndEnv(t *testing.T) {
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "cloud.region=ap-south-1,service.namespace=edge-gw")
	t.Setenv("POD_NAME", "goroute-pod-abc123")

	res, err := buildResource(context.Background(), config.OTelConfig{
		ServiceName:           "goroute-gateway",
		ServiceVersion:        "0.3.99",
		DeploymentEnvironment: "production",
	}, RuntimeOptions{})
	if err != nil {
		t.Fatalf("buildResource: %v", err)
	}

	attrs := make(map[string]string)
	for _, kv := range res.Attributes() {
		attrs[string(kv.Key)] = kv.Value.AsString()
	}

	checks := map[string]string{
		"service.name":                "goroute-gateway",
		"service.version":             "0.3.99",
		"deployment.environment.name": "production",
		"service.instance.id":         "goroute-pod-abc123",
		"telemetry.sdk.name":          "opentelemetry",
		"telemetry.sdk.language":      "go",
		"cloud.region":                "ap-south-1",
		"service.namespace":           "edge-gw",
	}
	for k, want := range checks {
		if got := attrs[k]; got != want {
			t.Errorf("resource attr %q = %q, want %q", k, got, want)
		}
	}
	if attrs["telemetry.sdk.version"] == "" {
		t.Error("expected non-empty telemetry.sdk.version")
	}
	if attrs["host.name"] == "" {
		t.Error("expected non-empty host.name")
	}
}

func TestExportHealthTrackerRateLimitsAndRedactsAndCollectorSurfacesSnapshot(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	var logCalls atomic.Int64
	var lastLoggedMsg string

	tr := newExportHealthTracker()
	tr.minLogInterval = 30 * time.Second
	tr.now = func() time.Time { return now }
	tr.logFn = func(signal, sanitizedErr string, _ int64) {
		logCalls.Add(1)
		lastLoggedMsg = signal + ":" + sanitizedErr
	}

	// Burst of 3 errors within the rate-limit window emits only 1 log and scrubs secrets.
	tr.recordError("traces", errors.New("POST https://user:secretpass@otel.internal:4318/v1/traces?token=tok_999 failed: Bearer secret_bearer"))
	tr.recordError("traces", errors.New("second transient failure"))
	tr.recordError("traces", errors.New("third transient failure"))
	if logCalls.Load() != 1 {
		t.Fatalf("expected rate-limited error logger to fire once, got %d", logCalls.Load())
	}
	for _, forbidden := range []string{"secretpass", "tok_999", "secret_bearer"} {
		if strings.Contains(lastLoggedMsg, forbidden) {
			t.Fatalf("export error log leaked %q: %q", forbidden, lastLoggedMsg)
		}
	}

	// Advancing clock past minLogInterval permits the next log.
	now = now.Add(31 * time.Second)
	tr.recordError("logs", errors.New("collector 503"))
	if logCalls.Load() != 2 {
		t.Fatalf("expected second log after cooldown, got %d", logCalls.Load())
	}
	tr.recordSuccess("metrics")

	c := NewCollector()
	c.SetOTelExportHealthProvider(tr.snapshot)
	snap := c.Snapshot()
	if snap.OTelExportErrors != 4 {
		t.Fatalf("expected OTelExportErrors=4, got %d", snap.OTelExportErrors)
	}
	if snap.OTelExportLastSuccessAt == "" {
		t.Fatal("expected OTelExportLastSuccessAt to be populated")
	}
	if snap.OTelExportBySignal["traces"].ErrorCount != 3 || snap.OTelExportBySignal["metrics"].SuccessCount != 1 {
		t.Fatalf("unexpected per-signal export health: %+v", snap.OTelExportBySignal)
	}
}

func TestTelemetryRuntimeEnforcesOTLPTimeoutAndLogMinLevelAndTracksExportErrors(t *testing.T) {
	policy, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: true,
		AllowInsecureHTTP:    true,
		AllowedSchemes:       []string{"http", "https"},
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	// 1. Verify newOTLPHTTPClient enforces the configured OTLP timeout directly on the
	// SSRF-protected transport (OTel OTLP/HTTP exporters ignore WithTimeout when WithHTTPClient is set).
	unblock := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case <-unblock:
		case <-time.After(2 * time.Second):
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer func() {
		close(unblock)
		slowSrv.Close()
	}()

	otlpClient := newOTLPHTTPClient(policy, 80*time.Millisecond)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, slowSrv.URL+"/v1/traces", nil)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	start := time.Now()
	resp, doErr := otlpClient.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if doErr == nil {
		t.Fatal("expected OTLP HTTP client to time out against slow collector")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("expected OTLP HTTP client to enforce 80ms timeout promptly, took %v", elapsed)
	}

	// 2. Verify TelemetryRuntime records non-retryable 400 collector errors once per signal
	// (no double-counting under "sdk") and enforces default min_level=info on OTLP logs.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer failSrv.Close()

	disabled := false
	rt, err := NewTelemetryRuntime(context.Background(), config.OTelConfig{
		Enabled:     true,
		Endpoint:    failSrv.URL,
		Timeout:     250 * time.Millisecond,
		Compression: "gzip",
		Metrics:     config.OTelMetricsConfig{Enabled: &disabled},
		Logs:        config.OTelLogsConfig{MinLevel: "info"},
	}, policy, RuntimeOptions{})
	if err != nil {
		t.Fatalf("NewTelemetryRuntime: %v", err)
	}

	if rt.LogHandler() == nil {
		t.Fatal("expected OTLP log handler active by default when otel.enabled=true")
	}
	if rt.LogHandler().Enabled(context.Background(), slog.LevelDebug) {
		t.Fatal("expected OTLP log handler to suppress DEBUG when min_level=info")
	}
	if !rt.LogHandler().Enabled(context.Background(), slog.LevelInfo) {
		t.Fatal("expected OTLP log handler to accept INFO when min_level=info")
	}

	_, span := rt.Tracer().Start(context.Background(), "failing-export-check")
	span.End()

	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = rt.Shutdown(shutCtx)

	health := rt.ExportHealth()
	if health.TotalErrors != 1 || health.BySignal["traces"].ErrorCount != 1 {
		t.Fatalf("expected exactly 1 trace export error (no sdk double-count), got %+v", health)
	}
	if _, dup := health.BySignal["sdk"]; dup {
		t.Fatalf("expected no duplicate sdk error entry, got %+v", health.BySignal)
	}
}

func TestVaultMetricsFollowDotSeparatedOTelNamingConvention(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	inst, err := NewInstruments(mp.Meter("test-naming"))
	if err != nil {
		t.Fatalf("NewInstruments: %v", err)
	}
	inst.RecordVaultDecryptFailure(context.Background())
	inst.RecordVaultLegacyAADFallback(context.Background())

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	seen := make(map[string]bool)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			seen[m.Name] = true
			if strings.HasSuffix(m.Name, "_total") {
				t.Errorf("metric %q violates OTel dot-separated naming convention (ends in _total)", m.Name)
			}
		}
	}
	for _, want := range []string{"gateway.vault.decrypt_failures", "gateway.vault.legacy_aad_fallback"} {
		if !seen[want] {
			t.Errorf("expected dot-separated metric %q in collected metrics: %+v", want, seen)
		}
	}
}
