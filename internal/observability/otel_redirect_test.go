package observability

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
)

func TestOTLPExporters_DoNotFollowRedirects(t *testing.T) {
	var sinkHits atomic.Int64
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sinkHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer sink.Close()

	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sink.URL+"/leak", http.StatusTemporaryRedirect)
	}))
	defer collector.Close()

	pol, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: true,
		AllowInsecureHTTP:    true,
		MaxRedirects:         5,
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	enabled := true
	rt, err := NewTelemetryRuntime(context.Background(), config.OTelConfig{
		Enabled:  true,
		Endpoint: collector.URL,
		Headers:  map[string]string{"Authorization": "Bearer synthetic-otlp-token"},
		Traces:   config.OTelTracesConfig{Enabled: &enabled},
		Metrics:  config.OTelMetricsConfig{Enabled: &enabled, ExportInterval: 10 * time.Second},
		Logs:     config.OTelLogsConfig{Enabled: &enabled},
	}, pol, RuntimeOptions{})
	if err != nil {
		t.Fatalf("NewTelemetryRuntime: %v", err)
	}

	_, span := rt.Tracer().Start(context.Background(), "redirect-check")
	span.End()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = rt.Shutdown(shutdownCtx)

	if sinkHits.Load() != 0 {
		t.Fatalf("expected OTLP HTTP exporters to never follow redirects, got %d sink hits", sinkHits.Load())
	}
}
