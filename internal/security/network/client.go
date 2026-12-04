package network

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

// NewHTTPClient returns an *http.Client configured with strict outbound SSRF controls,
// disabled ambient proxying (Proxy: nil), DNS rebinding pinning, and redirect re-validation.
func NewHTTPClient(policy *Policy) *http.Client {
	return NewHTTPClientWithOptions(policy, DefaultHTTPClientOptions(), nil)
}

// HTTPClientOptions controls upstream request timing and idle-pool retention.
// Pool sizes are tunable so production measurements can guide adjustments.
type HTTPClientOptions struct {
	RequestTimeout        time.Duration
	ResponseHeaderTimeout time.Duration
	StreamIdleTimeout     time.Duration
	MaxIdleConns          int
	MaxIdleConnsPerHost   int
	MaxConnsPerHost       int
	TLSClientConfig       *tls.Config
	LookupIP              func(ctx context.Context, host string) ([]net.IP, error)
}

// DefaultHTTPClientOptions returns the baseline timeouts and connection pool limits for upstream HTTP clients.
func DefaultHTTPClientOptions() HTTPClientOptions {
	return HTTPClientOptions{
		RequestTimeout:        2 * time.Minute,
		ResponseHeaderTimeout: 2 * time.Minute,
		StreamIdleTimeout:     2 * time.Minute,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		MaxConnsPerHost:       256,
	}
}

// HTTPClientMetrics exposes low-cardinality upstream transport measurements.
type HTTPClientMetrics struct {
	requests           atomic.Uint64
	dialAttempts       atomic.Uint64
	tlsHandshakes      atomic.Uint64
	freshConnections   atomic.Uint64
	reusedConnections  atomic.Uint64
	http1Responses     atomic.Uint64
	http2Responses     atomic.Uint64
	firstByteWaitNanos atomic.Uint64
	firstByteWaitCount atomic.Uint64
	connWaitNanos      atomic.Uint64
	connWaitCount      atomic.Uint64
	idleTimeouts       atomic.Uint64
}

// HTTPClientMetricsSnapshot is an immutable point-in-time copy of HTTPClientMetrics counters.
type HTTPClientMetricsSnapshot struct {
	Requests           uint64
	DialAttempts       uint64
	TLSHandshakes      uint64
	FreshConnections   uint64
	ReusedConnections  uint64
	HTTP1Responses     uint64
	HTTP2Responses     uint64
	FirstByteWaitNanos uint64
	FirstByteWaitCount uint64
	ConnWaitNanos      uint64
	ConnWaitCount      uint64
	IdleTimeouts       uint64
}

// NewHTTPClientMetrics initializes an atomic HTTPClientMetrics counter set.
func NewHTTPClientMetrics() *HTTPClientMetrics { return &HTTPClientMetrics{} }

// Snapshot returns a consistent copy of the recorded upstream HTTP client metrics.
func (m *HTTPClientMetrics) Snapshot() HTTPClientMetricsSnapshot {
	if m == nil {
		return HTTPClientMetricsSnapshot{}
	}
	return HTTPClientMetricsSnapshot{
		Requests:           m.requests.Load(),
		DialAttempts:       m.dialAttempts.Load(),
		TLSHandshakes:      m.tlsHandshakes.Load(),
		FreshConnections:   m.freshConnections.Load(),
		ReusedConnections:  m.reusedConnections.Load(),
		HTTP1Responses:     m.http1Responses.Load(),
		HTTP2Responses:     m.http2Responses.Load(),
		FirstByteWaitNanos: m.firstByteWaitNanos.Load(),
		FirstByteWaitCount: m.firstByteWaitCount.Load(),
		ConnWaitNanos:      m.connWaitNanos.Load(),
		ConnWaitCount:      m.connWaitCount.Load(),
		IdleTimeouts:       m.idleTimeouts.Load(),
	}
}

// NewHTTPClientWithStats constructs the same SSRF-restricted client as
// NewHTTPClient and optionally records protocol, connection-reuse, and
// response-header timing counters.
func NewHTTPClientWithStats(policy *Policy, stats *HTTPClientMetrics) *http.Client {
	return NewHTTPClientWithOptions(policy, DefaultHTTPClientOptions(), stats)
}

// WithStreamingRequest marks a request as a long-lived stream. Streaming calls
// retain the body idle timeout but do not receive a total request deadline.
func WithStreamingRequest(ctx context.Context) context.Context {
	return context.WithValue(ctx, streamingRequestContextKey{}, true)
}

// IsStreamingRequest reports whether ctx has been marked as a streaming request.
func IsStreamingRequest(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(streamingRequestContextKey{}).(bool)
	return v
}

// WithFirstByteTimeout bounds the response-header / first-byte wait for a single
// streaming request without imposing a total stream duration cap.
func WithFirstByteTimeout(ctx context.Context, d time.Duration) context.Context {
	if d <= 0 {
		return ctx
	}
	return context.WithValue(ctx, firstByteTimeoutContextKey{}, d)
}

// WithStreamIdleTimeout overrides the per-chunk body idle timeout for a single request.
func WithStreamIdleTimeout(ctx context.Context, d time.Duration) context.Context {
	if d <= 0 {
		return ctx
	}
	return context.WithValue(ctx, streamIdleTimeoutContextKey{}, d)
}

type streamingRequestContextKey struct{}
type firstByteTimeoutContextKey struct{}
type streamIdleTimeoutContextKey struct{}

func firstByteTimeoutFromContext(ctx context.Context) time.Duration {
	if ctx == nil {
		return 0
	}
	v, _ := ctx.Value(firstByteTimeoutContextKey{}).(time.Duration)
	return v
}

func streamIdleTimeoutFromContext(ctx context.Context) time.Duration {
	if ctx == nil {
		return 0
	}
	v, _ := ctx.Value(streamIdleTimeoutContextKey{}).(time.Duration)
	return v
}

type requireLoopbackDialContextKey struct{}

type allowedLoopbackPortContextKey struct{}

func withRequireLoopbackDial(ctx context.Context) context.Context {
	return context.WithValue(ctx, requireLoopbackDialContextKey{}, true)
}

func requiresLoopbackDial(ctx context.Context) bool {
	v, _ := ctx.Value(requireLoopbackDialContextKey{}).(bool)
	return v
}

func withAllowedLoopbackPort(ctx context.Context, port string) context.Context {
	return context.WithValue(ctx, allowedLoopbackPortContextKey{}, port)
}

func allowedLoopbackPort(ctx context.Context) string {
	v, _ := ctx.Value(allowedLoopbackPortContextKey{}).(string)
	return v
}

// NewHTTPClientWithTimeouts constructs the SSRF-restricted client with separate
// total request, response-header, and response-body idle timeouts. A total
// timeout applies only to non-streaming requests.
func NewHTTPClientWithTimeouts(policy *Policy, requestTimeout, responseHeaderTimeout, streamIdleTimeout time.Duration, stats *HTTPClientMetrics) *http.Client {
	options := DefaultHTTPClientOptions()
	options.RequestTimeout = requestTimeout
	options.ResponseHeaderTimeout = responseHeaderTimeout
	options.StreamIdleTimeout = streamIdleTimeout
	return NewHTTPClientWithOptions(policy, options, stats)
}

// NewHTTPClientWithOptions constructs the SSRF-restricted client with an
// explicit timeout and connection-pool configuration.
func NewHTTPClientWithOptions(policy *Policy, options HTTPClientOptions, stats *HTTPClientMetrics) *http.Client {
	options = normalizeHTTPClientOptions(options)
	if policy == nil {
		policy, _ = NewPolicy(config.OutboundSSRFConfig{})
	}

	proxyURL, proxyErr := policy.EgressProxyParsedURL()
	if proxyErr != nil {
		return &http.Client{
			Transport:     failingRoundTripper{err: proxyErr},
			Timeout:       0,
			CheckRedirect: WrapCheckRedirect(policy, nil),
		}
	}

	resolver := NewSafeResolver(policy)
	resolver.LookupIP = options.LookupIP

	var transport *http.Transport
	if proxyURL != nil {
		transport = buildProxyTransport(policy, resolver, proxyURL, options, stats)
	} else {
		transport = buildDirectTransport(policy, resolver, options, stats)
	}

	return &http.Client{
		// A client-wide timeout includes response-body reads and truncates healthy
		// model streams. Bound connect/TLS/response-header waits on the transport;
		// the body wrapper below enforces an idle timeout while allowing a stream
		// to run for as long as it continues to make progress.
		Transport: idleTimeoutRoundTripper{
			base:           transport,
			policy:         policy,
			resolver:       resolver,
			proxyURL:       proxyURL,
			requestTimeout: options.RequestTimeout,
			idleTimeout:    options.StreamIdleTimeout,
			stats:          stats,
		},
		Timeout:       0,
		CheckRedirect: WrapCheckRedirect(policy, nil),
	}
}

func normalizeHTTPClientOptions(options HTTPClientOptions) HTTPClientOptions {
	defaults := DefaultHTTPClientOptions()
	if options.RequestTimeout <= 0 {
		options.RequestTimeout = defaults.RequestTimeout
	}
	if options.ResponseHeaderTimeout <= 0 {
		options.ResponseHeaderTimeout = defaults.ResponseHeaderTimeout
	}
	if options.StreamIdleTimeout <= 0 {
		options.StreamIdleTimeout = defaults.StreamIdleTimeout
	}
	if options.MaxIdleConns <= 0 {
		options.MaxIdleConns = defaults.MaxIdleConns
	}
	if options.MaxIdleConnsPerHost <= 0 {
		options.MaxIdleConnsPerHost = defaults.MaxIdleConnsPerHost
	}
	if options.MaxConnsPerHost <= 0 {
		options.MaxConnsPerHost = defaults.MaxConnsPerHost
	}
	return options
}

type failingRoundTripper struct {
	err error
}

func (f failingRoundTripper) RoundTrip(_ *http.Request) (*http.Response, error) {
	return nil, f.err
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func resolveAndFilterDestinationIPs(ctx context.Context, resolver *SafeResolver, host, port string) ([]net.IP, error) {
	if pinnedPort := allowedLoopbackPort(ctx); pinnedPort != "" && port != pinnedPort {
		return nil, fmt.Errorf("%w: target port %q does not match allowlisted loopback target port %q", ErrPrivateNetworkBlocked, port, pinnedPort)
	}
	validIPs, err := resolver.LookupAndValidateAddress(ctx, host, port)
	if err != nil {
		return nil, err
	}
	if !requiresLoopbackDial(ctx) {
		return validIPs, nil
	}
	filtered := validIPs[:0]
	for _, ip := range validIPs {
		cleanIP := ip
		if v4 := ip.To4(); v4 != nil {
			cleanIP = v4
		}
		if cleanIP.IsLoopback() {
			filtered = append(filtered, ip)
		}
	}
	if len(filtered) == 0 {
		return nil, fmt.Errorf("%w: http loopback policy requires resolved loopback IP for %q", ErrInsecureHTTPBlocked, host)
	}
	return filtered, nil
}

func buildDirectTransport(policy *Policy, resolver *SafeResolver, options HTTPClientOptions, stats *HTTPClientMetrics) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   policy.DialTimeout,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				host = address
				port = ""
			}
			if ip := net.ParseIP(host); ip != nil {
				return policy.ValidateIPPort(ip, port)
			}
			return nil
		},
	}

	var tlsCfg *tls.Config
	if options.TLSClientConfig != nil {
		tlsCfg = options.TLSClientConfig.Clone()
	}

	return &http.Transport{
		// Ambient proxies (HTTP_PROXY, HTTPS_PROXY) are disabled to prevent proxy-based SSRF bypass.
		Proxy: nil,
		DialContext: func(ctx context.Context, netw, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("network: split addr %q: %w", addr, err)
			}
			validIPs, err := resolveAndFilterDestinationIPs(ctx, resolver, host, port)
			if err != nil {
				return nil, err
			}
			// Connect to the first validated IP to prevent DNS rebinding races.
			var lastErr error
			for _, ip := range validIPs {
				targetAddr := net.JoinHostPort(ip.String(), port)
				if stats != nil {
					stats.dialAttempts.Add(1)
				}
				conn, dialErr := dialer.DialContext(ctx, netw, targetAddr)
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, fmt.Errorf("network: dial failed: %w", lastErr)
		},
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          options.MaxIdleConns,
		MaxIdleConnsPerHost:   options.MaxIdleConnsPerHost,
		MaxConnsPerHost:       options.MaxConnsPerHost,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: options.ResponseHeaderTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

func proxyHostPort(proxyURL *url.URL) string {
	host := proxyURL.Hostname()
	port := proxyURL.Port()
	if port == "" {
		if strings.EqualFold(proxyURL.Scheme, schemeHTTPS) {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

func newProxyDialer(policy *Policy) *net.Dialer {
	return &net.Dialer{
		Timeout:   policy.DialTimeout,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				host = address
			}
			if ip := net.ParseIP(host); ip != nil {
				return policy.ValidateProxyIP(ip)
			}
			return nil
		},
	}
}

func resolveProxyIPs(ctx context.Context, policy *Policy, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if err := policy.ValidateProxyIP(ip); err != nil {
			return nil, err
		}
		return []net.IP{ip}, nil
	}
	resolved, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("network: resolve egress proxy %q: %w", host, err)
	}
	var ips []net.IP
	var lastErr error
	for _, ip := range resolved {
		if err := policy.ValidateProxyIP(ip); err != nil {
			lastErr = err
			continue
		}
		ips = append(ips, ip)
	}
	if len(ips) > 0 {
		return ips, nil
	}
	if lastErr != nil {
		return nil, fmt.Errorf("network: no permitted proxy IP for %q: %w", host, lastErr)
	}
	return nil, fmt.Errorf("network: no permitted proxy IP for %q", host)
}

func dialProxyTCP(ctx context.Context, dialer *net.Dialer, policy *Policy, netw string, proxyURL *url.URL) (net.Conn, error) {
	host := proxyURL.Hostname()
	port := proxyURL.Port()
	if port == "" {
		if strings.EqualFold(proxyURL.Scheme, schemeHTTPS) {
			port = "443"
		} else {
			port = "80"
		}
	}
	ips, err := resolveProxyIPs(ctx, policy, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ip := range ips {
		conn, dialErr := dialer.DialContext(ctx, netw, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, fmt.Errorf("network: dial egress proxy failed: %w", lastErr)
}

func dialProxyConn(ctx context.Context, dialer *net.Dialer, policy *Policy, baseTLS *tls.Config, netw string, proxyURL *url.URL) (net.Conn, error) {
	conn, err := dialProxyTCP(ctx, dialer, policy, netw, proxyURL)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(proxyURL.Scheme, schemeHTTPS) {
		return conn, nil
	}
	proxyTLSCfg := cloneClientTLSConfig(baseTLS, proxyURL.Hostname(), false)
	tlsConn := tls.Client(conn, proxyTLSCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("network: egress proxy TLS handshake failed: %w", err)
	}
	return tlsConn, nil
}

func cloneClientTLSConfig(base *tls.Config, serverName string, allowH2 bool) *tls.Config {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}
	cfg.ServerName = serverName
	if allowH2 && len(cfg.NextProtos) == 0 {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
	return cfg
}

func tunnelProxyCONNECT(ctx context.Context, conn net.Conn, proxyURL *url.URL, pinnedAddr string, timeout time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", pinnedAddr, pinnedAddr)
	if proxyURL.User != nil {
		pw, _ := proxyURL.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.Username() + ":" + pw))
		fmt.Fprintf(&sb, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	sb.WriteString("\r\n")
	if _, err := io.WriteString(conn, sb.String()); err != nil {
		return nil, fmt.Errorf("network: proxy CONNECT write failed: %w", err)
	}
	br := bufio.NewReader(conn)
	connectReq := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: pinnedAddr}, Host: pinnedAddr}
	resp, err := http.ReadResponse(br, connectReq)
	if err != nil {
		return nil, fmt.Errorf("network: proxy CONNECT response failed: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("network: proxy CONNECT rejected target with HTTP %d", resp.StatusCode)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func buildProxyTransport(policy *Policy, resolver *SafeResolver, proxyURL *url.URL, options HTTPClientOptions, stats *HTTPClientMetrics) *http.Transport {
	proxyDialer := newProxyDialer(policy)
	expectedProxyAddr := proxyHostPort(proxyURL)
	var baseTLS *tls.Config
	if options.TLSClientConfig != nil {
		baseTLS = options.TLSClientConfig.Clone()
	}

	return &http.Transport{
		Proxy: func(r *http.Request) (*url.URL, error) {
			if r == nil || r.URL == nil {
				return nil, errors.New("network: nil request URL")
			}
			if strings.EqualFold(r.URL.Scheme, schemeHTTPS) {
				// HTTPS requests tunnel through DialTLSContext using IP-pinned CONNECT so
				// proxy-side DNS cannot bypass SSRF validation while preserving SNI and Host.
				return nil, nil
			}
			if strings.EqualFold(r.URL.Scheme, schemeHTTP) {
				return proxyURL, nil
			}
			return nil, fmt.Errorf("%w: scheme %q is unsupported in proxy mode", ErrUnsupportedProxyTarget, r.URL.Scheme)
		},
		DialContext: func(ctx context.Context, netw, addr string) (net.Conn, error) {
			if !strings.EqualFold(addr, expectedProxyAddr) {
				return nil, fmt.Errorf("%w: unexpected non-proxy dial target %q in proxy mode", ErrUnsupportedProxyTarget, addr)
			}
			if stats != nil {
				stats.dialAttempts.Add(1)
			}
			return dialProxyTCP(ctx, proxyDialer, policy, netw, proxyURL)
		},
		DialTLSContext: func(ctx context.Context, netw, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("network: split addr %q: %w", addr, err)
			}
			validIPs, err := resolveAndFilterDestinationIPs(ctx, resolver, host, port)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range validIPs {
				if stats != nil {
					stats.dialAttempts.Add(1)
				}
				pConn, dialErr := dialProxyConn(ctx, proxyDialer, policy, baseTLS, netw, proxyURL)
				if dialErr != nil {
					lastErr = dialErr
					continue
				}
				pinnedAddr := net.JoinHostPort(ip.String(), port)
				tunnelConn, connectErr := tunnelProxyCONNECT(ctx, pConn, proxyURL, pinnedAddr, policy.DialTimeout)
				if connectErr != nil {
					_ = pConn.Close()
					lastErr = connectErr
					continue
				}
				tlsCfg := cloneClientTLSConfig(baseTLS, host, true)
				tlsConn := tls.Client(tunnelConn, tlsCfg)
				if hsErr := tlsConn.HandshakeContext(ctx); hsErr != nil {
					_ = tlsConn.Close()
					lastErr = hsErr
					continue
				}
				return tlsConn, nil
			}
			return nil, fmt.Errorf("network: proxied TLS dial failed: %w", lastErr)
		},
		TLSClientConfig:       baseTLS,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          options.MaxIdleConns,
		MaxIdleConnsPerHost:   options.MaxIdleConnsPerHost,
		MaxConnsPerHost:       options.MaxConnsPerHost,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: options.ResponseHeaderTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

// NoRedirectCheckRedirect disables HTTP redirects entirely (suitable for non-interactive
// webhooks, outbox push notifications, SIEM sinks, and token exchange clients).
func NoRedirectCheckRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

// NewNoRedirectHTTPClient returns an SSRF-protected HTTP client that rejects all 3xx redirects.
// Use for non-interactive server-to-server calls (webhooks, SIEM sinks, OAuth2 token exchange,
// external authorizers) where redirect-following could leak credentials or bypass endpoint policy.
func NewNoRedirectHTTPClient(policy *Policy) *http.Client {
	c := NewHTTPClient(policy)
	c.CheckRedirect = NoRedirectCheckRedirect
	return c
}

var allowedCrossOriginRedirectHeaders = map[string]bool{
	"Accept":            true,
	"Accept-Encoding":   true,
	"Accept-Language":   true,
	"User-Agent":        true,
	"Range":             true,
	"If-None-Match":     true,
	"If-Modified-Since": true,
}

// WrapCheckRedirect returns an http.Client CheckRedirect callback that enforces
// policy.MaxRedirects, policy.ValidateURL on every redirect hop, cross-origin method
// restrictions and header allowlisting, and any caller-provided next redirect hook.
func WrapCheckRedirect(policy *Policy, next func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	if policy == nil {
		policy, _ = NewPolicy(config.OutboundSSRFConfig{})
	}
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= policy.MaxRedirects {
			return ErrTooManyRedirects
		}
		if err := policy.ValidateURL(req.URL); err != nil {
			return fmt.Errorf("network: redirect target forbidden: %w", err)
		}
		if len(via) > 0 && (!sameOrigin(via[len(via)-1].URL, req.URL) || !sameOrigin(via[0].URL, req.URL)) {
			method := req.Method
			if method == "" {
				method = http.MethodGet
			}
			if method != http.MethodGet && method != http.MethodHead {
				return fmt.Errorf("%w: %s", ErrCrossOriginRedirectBlocked, method)
			}
			for key := range req.Header {
				if !allowedCrossOriginRedirectHeaders[http.CanonicalHeaderKey(key)] {
					delete(req.Header, key)
				}
			}
		}
		if next != nil {
			return next(req, via)
		}
		return nil
	}
}

type policyValidatingRoundTripper struct {
	policy   *Policy
	resolver *SafeResolver
	base     http.RoundTripper
}

func (rt policyValidatingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.policy != nil {
		if err := rt.policy.ValidateURL(req.URL); err != nil {
			return nil, err
		}
		if rt.resolver != nil && req != nil && req.URL != nil {
			host := req.URL.Hostname()
			port := defaultPortForURL(req.URL)
			ctx := applyLoopbackPolicyContext(req.Context(), rt.policy, req.URL)
			if _, err := resolveAndFilterDestinationIPs(ctx, rt.resolver, host, port); err != nil {
				return nil, err
			}
		}
	}
	return rt.base.RoundTrip(req)
}

// SafeTransportForPolicy returns an SSRF-enforcing, DNS/IP-pinned RoundTripper
// governed strictly by policy. If base is already an SSRF-safe transport created
// for the exact same policy, it is reused; if base is an *http.Transport, only its
// TLSClientConfig is copied onto a fresh policy-enforcing transport so caller
// DialContext and Proxy hooks can never bypass SSRF controls.
func SafeTransportForPolicy(policy *Policy, base http.RoundTripper) http.RoundTripper {
	if policy == nil {
		policy, _ = NewPolicy(config.OutboundSSRFConfig{})
	}
	if rt, ok := base.(idleTimeoutRoundTripper); ok && rt.policy == policy {
		return base
	}
	var baseTLS *tls.Config
	if tr, ok := base.(*http.Transport); ok && tr != nil && tr.TLSClientConfig != nil {
		baseTLS = tr.TLSClientConfig.Clone()
	}
	opts := DefaultHTTPClientOptions()
	opts.TLSClientConfig = baseTLS
	return NewHTTPClientWithOptions(policy, opts, nil).Transport
}

// WrapTransport ensures outbound calls through base enforce policy URL and DNS/IP
// validation on every RoundTrip. When base is nil or a raw *http.Transport, it is
// replaced with a DNS/IP-pinned SSRF-safe transport for policy.
func WrapTransport(policy *Policy, base http.RoundTripper) http.RoundTripper {
	if policy == nil {
		policy, _ = NewPolicy(config.OutboundSSRFConfig{})
	}
	if base == nil {
		return NewHTTPClient(policy).Transport
	}
	if rt, ok := base.(idleTimeoutRoundTripper); ok && rt.policy == policy {
		return base
	}
	if _, isStdTransport := base.(*http.Transport); isStdTransport {
		return SafeTransportForPolicy(policy, base)
	}
	return policyValidatingRoundTripper{
		policy:   policy,
		resolver: NewSafeResolver(policy),
		base:     base,
	}
}

// idleTimeoutRoundTripper applies total deadlines to ordinary calls and bounds
// periods with no upstream body progress for all calls, including streams.
type idleTimeoutRoundTripper struct {
	base           http.RoundTripper
	policy         *Policy
	resolver       *SafeResolver
	proxyURL       *url.URL
	requestTimeout time.Duration
	idleTimeout    time.Duration
	stats          *HTTPClientMetrics
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func defaultPortForURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	if port := u.Port(); port != "" {
		return port
	}
	if strings.EqualFold(u.Scheme, schemeHTTPS) {
		return "443"
	}
	if strings.EqualFold(u.Scheme, schemeHTTP) {
		return "80"
	}
	return ""
}

func applyLoopbackPolicyContext(ctx context.Context, policy *Policy, u *url.URL) context.Context {
	if policy == nil || u == nil {
		return ctx
	}
	if policy.RequiresLoopbackDial(u) {
		ctx = withRequireLoopbackDial(ctx)
	}
	if pinnedPort, ok := policy.AllowedLoopbackTargetPort(u); ok {
		ctx = withAllowedLoopbackPort(ctx, pinnedPort)
	}
	return ctx
}

func (rt idleTimeoutRoundTripper) prepareProxiedRequest(ctx context.Context, cloned *http.Request) (*url.URL, error) {
	if rt.proxyURL == nil {
		return nil, nil
	}
	if strings.EqualFold(cloned.URL.Scheme, schemeHTTPS) {
		return nil, nil
	}
	if !strings.EqualFold(cloned.URL.Scheme, schemeHTTP) {
		return nil, fmt.Errorf("%w: scheme %q is unsupported in proxy mode", ErrUnsupportedProxyTarget, cloned.URL.Scheme)
	}
	origURL := *cloned.URL
	host := cloned.URL.Hostname()
	port := defaultPortForURL(cloned.URL)
	validIPs, err := resolveAndFilterDestinationIPs(ctx, rt.resolver, host, port)
	if err != nil {
		return nil, err
	}
	pinnedAddr := net.JoinHostPort(validIPs[0].String(), port)
	if cloned.Host == "" {
		cloned.Host = origURL.Host
	}
	escapedPath := origURL.EscapedPath()
	if escapedPath == "" {
		escapedPath = "/"
	}
	cloned.URL = &url.URL{
		Scheme:   schemeHTTP,
		Host:     pinnedAddr,
		Opaque:   schemeHTTP + "://" + pinnedAddr + escapedPath,
		RawQuery: origURL.RawQuery,
	}
	return &origURL, nil
}

func (rt idleTimeoutRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.policy != nil {
		if err := rt.policy.ValidateURL(req.URL); err != nil {
			return nil, err
		}
	}
	streaming, _ := req.Context().Value(streamingRequestContextKey{}).(bool)
	streaming = streaming || strings.Contains(strings.ToLower(req.Header.Get("Accept")), "text/event-stream")
	ctx := applyLoopbackPolicyContext(req.Context(), rt.policy, req.URL)
	var cancel context.CancelFunc
	if !streaming && rt.requestTimeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, rt.requestTimeout)
	} else {
		ctx, cancel = context.WithCancel(ctx)
	}
	started := time.Now()
	if rt.stats != nil {
		rt.stats.requests.Add(1)
		trace := &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				if info.Reused {
					rt.stats.reusedConnections.Add(1)
				} else {
					rt.stats.freshConnections.Add(1)
				}
				if wait := time.Since(started); wait > 0 {
					rt.stats.connWaitNanos.Add(uint64(wait))
					rt.stats.connWaitCount.Add(1)
				}
			},
			GotFirstResponseByte: func() {
				rt.stats.firstByteWaitNanos.Add(uint64(time.Since(started)))
				rt.stats.firstByteWaitCount.Add(1)
			},
			TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
				rt.stats.tlsHandshakes.Add(1)
			},
		}
		ctx = httptrace.WithClientTrace(ctx, trace)
	}
	cloned := req.Clone(ctx)
	origURL, err := rt.prepareProxiedRequest(ctx, cloned)
	if err != nil {
		cancel()
		return nil, err
	}
	var firstByteTimer *time.Timer
	if streaming {
		if fb := firstByteTimeoutFromContext(ctx); fb > 0 {
			firstByteTimer = time.AfterFunc(fb, cancel)
		}
	}
	resp, err := rt.base.RoundTrip(cloned)
	if firstByteTimer != nil {
		firstByteTimer.Stop()
	}
	if err != nil {
		cancel()
		return nil, err
	}
	if origURL != nil && resp != nil && resp.Request != nil {
		resp.Request.URL = origURL
	}
	if resp == nil || resp.Body == nil {
		cancel()
		return resp, nil
	}
	if rt.stats != nil {
		if resp.ProtoMajor == 2 {
			rt.stats.http2Responses.Add(1)
		} else {
			rt.stats.http1Responses.Add(1)
		}
	}
	idleTimeout := rt.idleTimeout
	if override := streamIdleTimeoutFromContext(ctx); override > 0 {
		idleTimeout = override
	}
	resp.Body = newIdleTimeoutBody(resp.Body, cancel, idleTimeout, rt.stats)
	return resp, nil
}

// idleTimeoutBody is intentionally kept separate from the request/response
// transport logic so its cancellation behavior can be exercised with a reader
// that stalls between chunks.
type idleTimeoutBody struct {
	body    io.ReadCloser
	cancel  context.CancelFunc
	reset   chan struct{}
	done    chan struct{}
	once    sync.Once
	timeout time.Duration
	stats   *HTTPClientMetrics
}

func newIdleTimeoutBody(body io.ReadCloser, cancel context.CancelFunc, timeout time.Duration, stats *HTTPClientMetrics) *idleTimeoutBody {
	b := &idleTimeoutBody{body: body, cancel: cancel, reset: make(chan struct{}, 1), done: make(chan struct{}), timeout: timeout, stats: stats}
	go b.watch()
	return b
}

func (b *idleTimeoutBody) watch() {
	timer := time.NewTimer(b.timeout)
	defer timer.Stop()
	for {
		select {
		case <-b.done:
			return
		case <-b.reset:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(b.timeout)
		case <-timer.C:
			if b.stats != nil {
				b.stats.idleTimeouts.Add(1)
			}
			b.cancel()
			return
		}
	}
}

func (b *idleTimeoutBody) Read(p []byte) (int, error) {
	n, err := b.body.Read(p)
	if n > 0 {
		select {
		case b.reset <- struct{}{}:
		default:
		}
	}
	return n, err
}

func (b *idleTimeoutBody) Close() error {
	var err error
	b.once.Do(func() {
		close(b.done)
		b.cancel()
		err = b.body.Close()
	})
	return err
}
