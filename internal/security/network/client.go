package network

import (
	"context"
	"crypto/tls"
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
}

// DefaultHTTPClientOptions returns the baseline timeouts and connection pool limits for upstream HTTP clients.
func DefaultHTTPClientOptions() HTTPClientOptions {
	return HTTPClientOptions{
		RequestTimeout:        2 * time.Minute,
		ResponseHeaderTimeout: 2 * time.Minute,
		StreamIdleTimeout:     2 * time.Minute,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   16,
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

type streamingRequestContextKey struct{}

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
	if policy == nil {
		policy, _ = NewPolicy(config.OutboundSSRFConfig{})
	}

	resolver := NewSafeResolver(policy)

	dialer := &net.Dialer{
		Timeout:   policy.DialTimeout,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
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

	var proxyFunc func(*http.Request) (*url.URL, error)
	if policy.EgressProxyURL != "" {
		if proxyURL, err := url.Parse(policy.EgressProxyURL); err == nil {
			proxyFunc = http.ProxyURL(proxyURL)
		}
	}

	transport := &http.Transport{
		// Ambient proxies (HTTP_PROXY, HTTPS_PROXY) are disabled to prevent proxy-based SSRF bypass;
		// explicit egress proxy can be configured via policy.EgressProxyURL
		Proxy: proxyFunc,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("network: split addr %q: %w", addr, err)
			}
			if pinnedPort := allowedLoopbackPort(ctx); pinnedPort != "" && port != pinnedPort {
				return nil, fmt.Errorf("%w: target port %q does not match allowlisted loopback target port %q", ErrPrivateNetworkBlocked, port, pinnedPort)
			}

			validIPs, err := resolver.LookupAndValidateAddress(ctx, host, port)
			if err != nil {
				return nil, err
			}
			if requiresLoopbackDial(ctx) {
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
				validIPs = filtered
			}

			// Connect to the first validated IP to prevent DNS rebinding races
			var lastErr error
			for _, ip := range validIPs {
				targetAddr := net.JoinHostPort(ip.String(), port)
				if stats != nil {
					stats.dialAttempts.Add(1)
				}
				conn, err := dialer.DialContext(ctx, network, targetAddr)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, fmt.Errorf("network: dial failed: %w", lastErr)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          options.MaxIdleConns,
		MaxIdleConnsPerHost:   options.MaxIdleConnsPerHost,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: options.ResponseHeaderTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}

	client := &http.Client{
		// A client-wide timeout includes response-body reads and truncates healthy
		// model streams. Bound connect/TLS/response-header waits on the transport;
		// the body wrapper below enforces an idle timeout while allowing a stream
		// to run for as long as it continues to make progress.
		Transport:     idleTimeoutRoundTripper{base: transport, policy: policy, requestTimeout: options.RequestTimeout, idleTimeout: options.StreamIdleTimeout, stats: stats},
		Timeout:       0,
		CheckRedirect: WrapCheckRedirect(policy, nil),
	}

	return client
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

// WrapCheckRedirect returns an http.Client CheckRedirect callback that enforces
// policy.MaxRedirects, policy.ValidateURL on every redirect hop, cross-origin credential
// header stripping, and any caller-provided next redirect hook.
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
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			req.Header.Del("Proxy-Authorization")
			req.Header.Del("X-Api-Key")
			req.Header.Del("Api-Key")
			req.Header.Del("X-Goog-Api-Key")
			req.Header.Del("X-Auth-Token")
			req.Header.Del("X-Vault-Token")
			req.Header.Del("X-GoRoute-Signature-256")
			req.Header.Del("OpenAI-Organization")
			req.Header.Del("OpenAI-Project")
		}
		if next != nil {
			return next(req, via)
		}
		return nil
	}
}

type policyValidatingRoundTripper struct {
	policy *Policy
	base   http.RoundTripper
}

func (rt policyValidatingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.policy != nil {
		if err := rt.policy.ValidateURL(req.URL); err != nil {
			return nil, err
		}
	}
	return rt.base.RoundTrip(req)
}

// WrapTransport ensures base enforces policy.ValidateURL on every RoundTrip and
// defaults to an SSRF-safe transport from NewHTTPClient when base is nil.
func WrapTransport(policy *Policy, base http.RoundTripper) http.RoundTripper {
	if policy == nil {
		policy, _ = NewPolicy(config.OutboundSSRFConfig{})
	}
	if base == nil {
		return NewHTTPClient(policy).Transport
	}
	return policyValidatingRoundTripper{policy: policy, base: base}
}

// idleTimeoutRoundTripper applies total deadlines to ordinary calls and bounds
// periods with no upstream body progress for all calls, including streams.
type idleTimeoutRoundTripper struct {
	base           http.RoundTripper
	policy         *Policy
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

func (rt idleTimeoutRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.policy != nil {
		if err := rt.policy.ValidateURL(req.URL); err != nil {
			return nil, err
		}
	}
	streaming, _ := req.Context().Value(streamingRequestContextKey{}).(bool)
	streaming = streaming || strings.Contains(strings.ToLower(req.Header.Get("Accept")), "text/event-stream")
	ctx := req.Context()
	if rt.policy != nil && rt.policy.RequiresLoopbackDial(req.URL) {
		ctx = withRequireLoopbackDial(ctx)
	}
	if rt.policy != nil {
		if pinnedPort, ok := rt.policy.AllowedLoopbackTargetPort(req.URL); ok {
			ctx = withAllowedLoopbackPort(ctx, pinnedPort)
		}
	}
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
	resp, err := rt.base.RoundTrip(req.Clone(ctx))
	if err != nil {
		cancel()
		return nil, err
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
	resp.Body = newIdleTimeoutBody(resp.Body, cancel, rt.idleTimeout, rt.stats)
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
