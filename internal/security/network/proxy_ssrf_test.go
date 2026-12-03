package network_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
)

func generateTestCert(t *testing.T, dnsNames ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

type recordedProxyTraffic struct {
	mu             sync.Mutex
	connectTargets []string
	proxyAuths     []string
	rawRequestLine string
	rawHostHeader  string
	hits           atomic.Int64
}

func startRecordingProxy(t *testing.T, proxyTLS *tls.Config) (string, *recordedProxyTraffic, func()) {
	t.Helper()
	rec := &recordedProxyTraffic{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	if proxyTLS != nil {
		ln = tls.NewListener(ln, proxyTLS)
	}
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go handleProxyConn(conn, rec)
		}
	}()
	return ln.Addr().String(), rec, func() { _ = ln.Close() }
}

func handleProxyConn(clientConn net.Conn, rec *recordedProxyTraffic) {
	defer clientConn.Close()
	rec.hits.Add(1)
	br := bufio.NewReader(clientConn)
	firstLine, err := br.ReadString('\n')
	if err != nil {
		return
	}
	var headerLines []string
	for {
		line, readErr := br.ReadString('\n')
		if readErr != nil {
			return
		}
		headerLines = append(headerLines, line)
		if line == "\r\n" {
			break
		}
	}
	hostHdr, authHdr := extractProxyHeaders(headerLines)
	if strings.HasPrefix(firstLine, "CONNECT ") {
		parts := strings.Fields(firstLine)
		if len(parts) < 2 {
			return
		}
		target := parts[1]
		rec.mu.Lock()
		rec.connectTargets = append(rec.connectTargets, target)
		rec.proxyAuths = append(rec.proxyAuths, authHdr)
		rec.mu.Unlock()
		tunnelProxyConnection(clientConn, br, target)
		return
	}
	rec.mu.Lock()
	rec.rawRequestLine = firstLine
	rec.rawHostHeader = hostHdr
	rec.proxyAuths = append(rec.proxyAuths, authHdr)
	rec.mu.Unlock()
	_, _ = io.WriteString(clientConn, "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nhttp-ok")
}

func extractProxyHeaders(lines []string) (hostHdr, authHdr string) {
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "host:") {
			hostHdr = strings.TrimSpace(trimmed[len("host:"):])
		}
		if strings.HasPrefix(lower, "proxy-authorization:") {
			authHdr = strings.TrimSpace(trimmed[len("proxy-authorization:"):])
		}
	}
	return hostHdr, authHdr
}

func tunnelProxyConnection(clientConn net.Conn, br *bufio.Reader, target string) {
	upConn, err := net.DialTimeout("tcp", target, 2*time.Second)
	if err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer upConn.Close()
	_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(upConn, br) }()
	go func() { defer wg.Done(); _, _ = io.Copy(clientConn, upConn) }()
	wg.Wait()
}

func TestProxyMode_PinsValidatedIPForHTTPSConnectAndPreservesSNIAndHost(t *testing.T) {
	cert, pool := generateTestCert(t, "pinned.example.test")
	var gotSNI, gotHost string
	var mu sync.Mutex
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotSNI = r.TLS.ServerName
		gotHost = r.Host
		mu.Unlock()
		_, _ = w.Write([]byte("https-ok"))
	}))
	up.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	up.StartTLS()
	defer up.Close()
	_, upPort, _ := net.SplitHostPort(up.Listener.Addr().String())

	proxyAddr, rec, closeProxy := startRecordingProxy(t, nil)
	defer closeProxy()

	pol, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowedPrivateCIDRs: []string{"127.0.0.1/32"},
		EgressProxyURL:      "http://proxyuser:proxypass@" + proxyAddr,
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	opts := network.DefaultHTTPClientOptions()
	opts.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	opts.LookupIP = func(_ context.Context, host string) ([]net.IP, error) {
		if host == "pinned.example.test" {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return nil, errors.New("unexpected host")
	}
	client := network.NewHTTPClientWithOptions(pol, opts, nil)

	resp, err := client.Get("https://pinned.example.test:" + upPort + "/v1/models")
	if err != nil {
		t.Fatalf("GET via pinned HTTPS CONNECT proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "https-ok" {
		t.Fatalf("unexpected body: %q", string(body))
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.connectTargets) != 1 || rec.connectTargets[0] != "127.0.0.1:"+upPort {
		t.Fatalf("expected pinned IP CONNECT target 127.0.0.1:%s, got %v", upPort, rec.connectTargets)
	}
	if len(rec.proxyAuths) != 1 || !strings.HasPrefix(rec.proxyAuths[0], "Basic ") {
		t.Fatalf("expected Basic Proxy-Authorization on CONNECT, got %v", rec.proxyAuths)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotSNI != "pinned.example.test" {
		t.Fatalf("expected TLS SNI pinned.example.test, got %q", gotSNI)
	}
	if gotHost != "pinned.example.test:"+upPort {
		t.Fatalf("expected Host pinned.example.test:%s, got %q", upPort, gotHost)
	}
}

func TestProxyMode_SupportsHTTPSProxyWithPinnedConnect(t *testing.T) {
	upCert, upPool := generateTestCert(t, "upstream.example.test")
	proxyCert, proxyPool := generateTestCert(t, "proxy.example.test")
	combinedPool := x509.NewCertPool()
	if c, err := x509.ParseCertificate(upCert.Certificate[0]); err == nil {
		combinedPool.AddCert(c)
	}
	if c, err := x509.ParseCertificate(proxyCert.Certificate[0]); err == nil {
		combinedPool.AddCert(c)
	}
	_ = upPool
	_ = proxyPool

	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("tls-proxy-ok:" + r.TLS.ServerName))
	}))
	up.TLS = &tls.Config{Certificates: []tls.Certificate{upCert}}
	up.StartTLS()
	defer up.Close()
	_, upPort, _ := net.SplitHostPort(up.Listener.Addr().String())

	proxyAddr, rec, closeProxy := startRecordingProxy(t, &tls.Config{Certificates: []tls.Certificate{proxyCert}})
	defer closeProxy()

	pol, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowedPrivateCIDRs: []string{"127.0.0.1/32"},
		EgressProxyURL:      "https://" + proxyAddr,
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	opts := network.DefaultHTTPClientOptions()
	opts.TLSClientConfig = &tls.Config{RootCAs: combinedPool, MinVersion: tls.VersionTLS12}
	opts.LookupIP = func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	client := network.NewHTTPClientWithOptions(pol, opts, nil)

	resp, err := client.Get("https://upstream.example.test:" + upPort + "/check")
	if err != nil {
		t.Fatalf("GET via HTTPS proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "tls-proxy-ok:upstream.example.test" {
		t.Fatalf("unexpected body: %q", string(body))
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.connectTargets) != 1 || rec.connectTargets[0] != "127.0.0.1:"+upPort {
		t.Fatalf("expected pinned CONNECT target, got %v", rec.connectTargets)
	}
}

func TestProxyMode_PinsHTTPAbsoluteFormAndPreservesHostHeader(t *testing.T) {
	proxyAddr, rec, closeProxy := startRecordingProxy(t, nil)
	defer closeProxy()

	pol, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowInsecureHTTP:   true,
		AllowedPrivateCIDRs: []string{"127.0.0.1/32"},
		EgressProxyURL:      "http://" + proxyAddr,
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	opts := network.DefaultHTTPClientOptions()
	opts.LookupIP = func(_ context.Context, host string) ([]net.IP, error) {
		if host == "plain.example.test" {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return nil, errors.New("unexpected host")
	}
	client := network.NewHTTPClientWithOptions(pol, opts, nil)

	resp, err := client.Get("http://plain.example.test:8080/v1/chat?k=v")
	if err != nil {
		t.Fatalf("HTTP via pinned proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "http-ok" {
		t.Fatalf("unexpected body: %q", string(body))
	}
	if resp.Request.URL.Host != "plain.example.test:8080" {
		t.Fatalf("expected resp.Request.URL restored to original host, got %q", resp.Request.URL.String())
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.rawRequestLine != "GET http://127.0.0.1:8080/v1/chat?k=v HTTP/1.1\r\n" {
		t.Fatalf("expected IP-pinned absolute-form request line, got %q", rec.rawRequestLine)
	}
	if rec.rawHostHeader != "plain.example.test:8080" {
		t.Fatalf("expected preserved Host header plain.example.test:8080, got %q", rec.rawHostHeader)
	}
}

func TestProxyMode_BlocksPrivateAndMetadataDestinationsBeforeContactingProxy(t *testing.T) {
	proxyAddr, rec, closeProxy := startRecordingProxy(t, nil)
	defer closeProxy()

	pol, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: false,
		AllowInsecureHTTP:    false,
		AllowedSchemes:       []string{"https"},
		EgressProxyURL:       "http://" + proxyAddr,
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	for _, tc := range []struct {
		name string
		ip   string
	}{
		{"loopback", "127.0.0.1"},
		{"rfc1918", "10.0.0.5"},
		{"metadata", "169.254.169.254"},
		{"linklocal", "169.254.10.10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := network.DefaultHTTPClientOptions()
			opts.LookupIP = func(_ context.Context, _ string) ([]net.IP, error) {
				return []net.IP{net.ParseIP(tc.ip)}, nil
			}
			client := network.NewHTTPClientWithOptions(pol, opts, nil)
			resp, reqErr := client.Get("https://rebind.attacker.test/secret")
			if resp != nil {
				resp.Body.Close()
			}
			if reqErr == nil {
				t.Fatalf("expected proxy mode to block destination resolving to %s", tc.ip)
			}
		})
	}
	if rec.hits.Load() != 0 {
		t.Fatalf("expected zero connections to egress proxy for blocked destinations, got %d", rec.hits.Load())
	}
}

func TestMalformedEgressProxyURL_FailsClosedInPolicyAndClient(t *testing.T) {
	for _, bad := range []string{
		"socks5://127.0.0.1:1080",
		"http://",
		"proxy.internal:3128",
		"http://proxy.internal:99999",
		"http://169.254.169.254:80",
		"http://metadata.google.internal:80",
	} {
		if _, err := network.NewPolicy(config.OutboundSSRFConfig{EgressProxyURL: bad}); err == nil {
			t.Fatalf("expected NewPolicy to reject malformed egress_proxy_url %q", bad)
		}
	}

	// Even if a caller mutates Policy.EgressProxyURL directly without NewPolicy,
	// NewHTTPClient must fail closed instead of silently falling back to direct dial.
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Fatal("direct dial must not occur when EgressProxyURL is malformed")
	}))
	defer up.Close()

	mutated := &network.Policy{
		AllowPrivateNetworks: true,
		AllowInsecureHTTP:    true,
		EgressProxyURL:       "socks5://127.0.0.1:1080",
	}
	client := network.NewHTTPClient(mutated)
	resp, reqErr := client.Get(up.URL)
	if resp != nil {
		resp.Body.Close()
	}
	if !errors.Is(reqErr, network.ErrInvalidEgressProxy) {
		t.Fatalf("expected ErrInvalidEgressProxy fail-closed error, got %v", reqErr)
	}
}

func TestWrapCheckRedirect_RejectsCrossOriginPostAndAllowlistsGetHeaders(t *testing.T) {
	var seenHeaders http.Header
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/post307" {
			http.Redirect(w, r, targetSrv.URL+"/sink", http.StatusTemporaryRedirect)
			return
		}
		http.Redirect(w, r, targetSrv.URL+"/sink", http.StatusFound)
	}))
	defer originSrv.Close()

	pol, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: true,
		AllowInsecureHTTP:    true,
		MaxRedirects:         3,
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	client := network.NewHTTPClient(pol)

	// 1. Cross-origin 307 POST redirect must be rejected to prevent body/token replay.
	postReq, _ := http.NewRequest(http.MethodPost, originSrv.URL+"/post307", strings.NewReader(`{"secret":"payload"}`))
	postReq.Header.Set("X-Custom-Token", "top-secret")
	postResp, postErr := client.Do(postReq)
	if postResp != nil {
		postResp.Body.Close()
	}
	if !errors.Is(postErr, network.ErrCrossOriginRedirectBlocked) {
		t.Fatalf("expected ErrCrossOriginRedirectBlocked for cross-origin 307 POST, got %v", postErr)
	}

	// 2. Cross-origin 302 GET redirect strips arbitrary custom headers and preserves allowlisted headers only.
	getReq, _ := http.NewRequest(http.MethodGet, originSrv.URL+"/get302", nil)
	getReq.Header.Set("X-Custom-Token", "top-secret")
	getReq.Header.Set("X-Internal-Secret", "do-not-leak")
	getReq.Header.Set("Accept", "application/json")
	getReq.Header.Set("User-Agent", "goroute-test")
	resp, err := client.Do(getReq)
	if err != nil {
		t.Fatalf("cross-origin GET redirect failed: %v", err)
	}
	resp.Body.Close()

	if seenHeaders.Get("X-Custom-Token") != "" || seenHeaders.Get("X-Internal-Secret") != "" {
		t.Fatalf("expected non-allowlisted headers stripped on cross-origin GET redirect, got %v", seenHeaders)
	}
	if seenHeaders.Get("Accept") != "application/json" || seenHeaders.Get("User-Agent") != "goroute-test" {
		t.Fatalf("expected allowlisted Accept/User-Agent headers preserved, got %v", seenHeaders)
	}
}

func TestSafeTransportForPolicy_ReplacesUnsafeCallerDialContextAndProxy(t *testing.T) {
	dialCalled := false
	unsafeTr := &http.Transport{
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			dialCalled = true
			return nil, errors.New("unsafe dialer should never be invoked")
		},
	}
	strictPol, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: false,
		AllowInsecureHTTP:    false,
		AllowedSchemes:       []string{"https"},
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	safeClient := &http.Client{
		Transport: network.SafeTransportForPolicy(strictPol, unsafeTr),
	}
	resp, reqErr := safeClient.Get("https://127.0.0.1:443/secret")
	if resp != nil {
		resp.Body.Close()
	}
	if reqErr == nil {
		t.Fatal("expected SafeTransportForPolicy to reject loopback destination")
	}
	if dialCalled {
		t.Fatal("unsafe caller DialContext must not be invoked by SafeTransportForPolicy")
	}
}
