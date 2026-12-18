package main

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNewPprofServer_LoopbackValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		addr    string
		wantErr bool
		wantAdr string
	}{
		{name: "empty rejected", addr: "", wantErr: true},
		{name: "whitespace rejected", addr: "   ", wantErr: true},
		{name: "missing host rejected", addr: ":6060", wantErr: true},
		{name: "wildcard ipv4 rejected", addr: "0.0.0.0:6060", wantErr: true},
		{name: "wildcard ipv6 rejected", addr: "[::]:6060", wantErr: true},
		{name: "hostname localhost rejected", addr: "localhost:6060", wantErr: true},
		{name: "external ip rejected", addr: "192.0.2.10:6060", wantErr: true},
		{name: "rfc1918 ip rejected", addr: "10.0.0.5:6060", wantErr: true},
		{name: "empty port rejected", addr: "127.0.0.1:", wantErr: true},
		{name: "out of range port rejected", addr: "127.0.0.1:70000", wantErr: true},
		{name: "ipv4 loopback allowed", addr: "127.0.0.1:6060", wantAdr: "127.0.0.1:6060"},
		{name: "ipv4 loopback ephemeral allowed", addr: "127.0.0.1:0", wantAdr: "127.0.0.1:0"},
		{name: "ipv6 loopback allowed", addr: "[::1]:6060", wantAdr: "[::1]:6060"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv, err := newPprofServer(tc.addr)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("newPprofServer(%q) expected error, got server %+v", tc.addr, srv)
				}
				return
			}
			if err != nil {
				t.Fatalf("newPprofServer(%q) unexpected error: %v", tc.addr, err)
			}
			if srv.Addr != tc.wantAdr {
				t.Fatalf("srv.Addr = %q, want %q", srv.Addr, tc.wantAdr)
			}
			if srv.ReadHeaderTimeout != 10*time.Second {
				t.Fatalf("ReadHeaderTimeout = %v, want 10s", srv.ReadHeaderTimeout)
			}
			if srv.Handler == nil || srv.Handler == http.DefaultServeMux {
				t.Fatal("pprof server must use a dedicated ServeMux, not http.DefaultServeMux")
			}
		})
	}
}

func TestNewPprofServer_DedicatedMuxAndShutdown(t *testing.T) {
	t.Parallel()

	srv, err := newPprofServer("127.0.0.1:0")
	if err != nil {
		t.Fatalf("newPprofServer: %v", err)
	}

	// Verify expected pprof handlers respond on the dedicated mux.
	for _, route := range []string{"/debug/pprof/", "/debug/pprof/cmdline", "/debug/pprof/symbol"} {
		req := httptest.NewRequest(http.MethodGet, route, nil)
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", route, rec.Code)
		}
	}

	// Verify the dedicated mux serves only registered pprof routes and is distinct
	// from http.DefaultServeMux. (Go's stdlib net/http/pprof init() registers on
	// http.DefaultServeMux on import, so servers must always pass an explicit Handler.)
	if srv.Handler == http.DefaultServeMux {
		t.Fatal("pprof server must not reuse http.DefaultServeMux")
	}
	nonPprofReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	nonPprofRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(nonPprofRec, nonPprofReq)
	if nonPprofRec.Code != http.StatusNotFound {
		t.Fatalf("dedicated pprof mux GET /healthz status = %d, want 404", nonPprofRec.Code)
	}

	// Verify live loopback serve and graceful Shutdown.
	lis, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", srv.Addr)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(lis)
	}()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+lis.Addr().String()+"/debug/pprof/", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET live pprof: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("live pprof status = %d, want 200", resp.StatusCode)
	}

	if err := srv.Shutdown(t.Context()); err != nil {
		t.Fatalf("pprof Shutdown: %v", err)
	}
	if serveErr := <-done; !errors.Is(serveErr, http.ErrServerClosed) {
		t.Fatalf("pprof Serve returned %v, want http.ErrServerClosed", serveErr)
	}
}
