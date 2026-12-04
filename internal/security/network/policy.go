package network

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

// Sentinel errors returned by outbound network policy checks and transports.
var (
	ErrBlockedScheme              = errors.New("network: scheme is forbidden by outbound policy")
	ErrInsecureHTTPBlocked        = errors.New("network: insecure HTTP scheme is forbidden (allow_insecure_http is false)")
	ErrPrivateNetworkBlocked      = errors.New("network: private/local network address is forbidden by SSRF policy")
	ErrCloudMetadataBlocked       = errors.New("network: cloud metadata service address is strictly forbidden")
	ErrBlockedIP                  = errors.New("network: destination IP is in the forbidden list")
	ErrTooManyRedirects           = errors.New("network: maximum allowed redirect limit exceeded")
	ErrInvalidEgressProxy         = errors.New("network: invalid egress proxy URL")
	ErrCrossOriginRedirectBlocked = errors.New("network: cross-origin redirect is forbidden for non-GET/HEAD requests")
	ErrUnsupportedProxyTarget     = errors.New("network: destination cannot be safely routed through egress proxy")
	ErrURLUserinfoBlocked         = errors.New("network: URL must not contain embedded userinfo credentials")
)

// IsPreDispatchPolicyError reports whether err is a local outbound network policy
// rejection that prevented the request from being transmitted to the upstream host.
func IsPreDispatchPolicyError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrBlockedScheme) ||
		errors.Is(err, ErrInsecureHTTPBlocked) ||
		errors.Is(err, ErrPrivateNetworkBlocked) ||
		errors.Is(err, ErrCloudMetadataBlocked) ||
		errors.Is(err, ErrBlockedIP) ||
		errors.Is(err, ErrInvalidEgressProxy) ||
		errors.Is(err, ErrUnsupportedProxyTarget) ||
		errors.Is(err, ErrURLUserinfoBlocked)
}

var (
	// Default blocked cloud metadata IPs
	metadataIPv4        = net.ParseIP("169.254.169.254")
	metadataIPv6        = net.ParseIP("fd00:ec2::254")
	ecsIPv4A            = net.ParseIP("169.254.170.2")
	ecsIPv4B            = net.ParseIP("169.254.170.23")
	alibabaMetadataIPv4 = net.ParseIP("100.100.100.200")

	// IPv6 special/transition prefixes that embed or translate IPv4 destinations.
	ipv4CompatiblePrefix = netip.MustParsePrefix("::/96")           // Deprecated IPv4-compatible IPv6
	ipv4TranslatedPrefix = netip.MustParsePrefix("::ffff:0:0:0/96") // SIIT IPv4-translated
	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")    // RFC 6052 well-known NAT64
	nat64LocalUsePrefix  = netip.MustParsePrefix("64:ff9b:1::/48")  // RFC 8215 local-use NAT64
	sixToFourPrefix      = netip.MustParsePrefix("2002::/16")       // 6to4
	teredoPrefix         = netip.MustParsePrefix("2001::/32")       // Teredo

	// Standard private/local IP CIDR ranges
	privateCIDRs []*net.IPNet
)

func init() {
	ranges := []string{
		"127.0.0.0/8",     // Loopback IPv4
		"::1/128",         // Loopback IPv6
		"10.0.0.0/8",      // RFC 1918
		"172.16.0.0/12",   // RFC 1918
		"192.168.0.0/16",  // RFC 1918
		"169.254.0.0/16",  // Link-local IPv4
		"fe80::/10",       // Link-local IPv6
		"fc00::/7",        // Unique local IPv6 (ULA)
		"100.64.0.0/10",   // Carrier-grade NAT
		"0.0.0.0/8",       // Current network
		"::/128",          // Unspecified IPv6
		"::/96",           // IPv4-compatible IPv6 (::a.b.c.d)
		"::ffff:0:0:0/96", // SIIT IPv4-translated
		"64:ff9b::/96",    // NAT64 well-known prefix
		"64:ff9b:1::/48",  // RFC 8215 local-use NAT64
		"2002::/16",       // 6to4
		"2001::/32",       // Teredo
		"100::/64",        // RFC 6666 discard-only
	}
	for _, r := range ranges {
		_, ipNet, err := net.ParseCIDR(r)
		if err == nil {
			privateCIDRs = append(privateCIDRs, ipNet)
		}
	}
}

// Policy specifies rules for outbound HTTP network requests to prevent SSRF and protocol smuggling.
type Policy struct {
	AllowPrivateNetworks bool
	AllowedPrivateCIDRs  []*net.IPNet
	AllowInsecureHTTP    bool
	AllowLoopbackHTTP    bool
	AllowedSchemes       map[string]bool
	BlockedIPs           []net.IP
	DialTimeout          time.Duration
	MaxRedirects         int
	EgressProxyURL       string

	allowedLoopbackOrigins map[string]struct{}
	allowedLoopbackPorts   map[string]struct{}
	egressProxyURL         *url.URL
	customNAT64Prefixes    []netip.Prefix

	// allowCloudMetadata is unexported and may ONLY be enabled via NewAmbientIAMPolicy
	// when the caller has explicitly opted into AllowAmbientCloudIAM == true.
	allowCloudMetadata bool
}

// NewPolicy constructs an active network security policy from configuration.
func NewPolicy(cfg config.OutboundSSRFConfig) (*Policy, error) {
	proxyURL, err := config.ValidateEgressProxyURL(cfg.EgressProxyURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidEgressProxy, err)
	}
	p := &Policy{
		AllowPrivateNetworks: cfg.AllowPrivateNetworks,
		AllowInsecureHTTP:    cfg.AllowInsecureHTTP,
		AllowLoopbackHTTP:    cfg.AllowLoopbackHTTP,
		AllowedSchemes:       make(map[string]bool),
		DialTimeout:          cfg.DialTimeout,
		MaxRedirects:         cfg.MaxRedirects,
		EgressProxyURL:       strings.TrimSpace(cfg.EgressProxyURL),
		egressProxyURL:       proxyURL,
	}

	if p.DialTimeout <= 0 {
		p.DialTimeout = 10 * time.Second
	}
	if p.MaxRedirects <= 0 {
		p.MaxRedirects = 3
	}

	schemes := cfg.AllowedSchemes
	if len(schemes) == 0 {
		schemes = []string{"https", "http"}
	}
	for _, s := range schemes {
		p.AllowedSchemes[strings.ToLower(strings.TrimSpace(s))] = true
	}

	for _, cidr := range cfg.AllowedPrivateCIDRs {
		_, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
		if err != nil {
			return nil, fmt.Errorf("parse allowed private cidr %q: %w", cidr, err)
		}
		p.AllowedPrivateCIDRs = append(p.AllowedPrivateCIDRs, ipNet)
	}

	for _, ipStr := range cfg.BlockedIPs {
		ip := net.ParseIP(strings.TrimSpace(ipStr))
		if ip != nil {
			p.BlockedIPs = append(p.BlockedIPs, ip)
		}
	}

	for _, rawPrefix := range cfg.NAT64Prefixes {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(rawPrefix))
		if err != nil {
			return nil, fmt.Errorf("parse nat64 prefix %q: %w", rawPrefix, err)
		}
		p.customNAT64Prefixes = append(p.customNAT64Prefixes, prefix.Masked())
	}

	if len(cfg.AllowedLoopbackTargets) > 0 {
		p.allowedLoopbackOrigins = make(map[string]struct{}, len(cfg.AllowedLoopbackTargets))
		p.allowedLoopbackPorts = make(map[string]struct{}, len(cfg.AllowedLoopbackTargets))
		for _, rawTarget := range cfg.AllowedLoopbackTargets {
			origin, port, err := normalizeLoopbackTarget(rawTarget)
			if err != nil {
				return nil, fmt.Errorf("parse allowed loopback target %q: %w", rawTarget, err)
			}
			p.allowedLoopbackOrigins[origin] = struct{}{}
			p.allowedLoopbackPorts[port] = struct{}{}
		}
	}

	return p, nil
}

func normalizeLoopbackTarget(raw string) (origin string, port string, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil {
		return "", "", errors.New("invalid URL")
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return "", "", fmt.Errorf("unsupported scheme %q (must be http or https)", u.Scheme)
	}
	hostname := strings.TrimRight(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if hostname == "" || !isLoopbackHostnameOrIP(hostname) {
		return "", "", fmt.Errorf("host %q is not a loopback address", u.Hostname())
	}
	port = strings.TrimSpace(u.Port())
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return scheme + "://" + net.JoinHostPort(hostname, port), port, nil
}

func canonicalURLOriginPort(u *url.URL) (origin string, port string, ok bool) {
	if u == nil {
		return "", "", false
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	hostname := strings.TrimRight(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if scheme == "" || hostname == "" {
		return "", "", false
	}
	port = strings.TrimSpace(u.Port())
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		default:
			return "", "", false
		}
	}
	return scheme + "://" + net.JoinHostPort(hostname, port), port, true
}

func (p *Policy) isAllowedLoopbackTargetURL(u *url.URL) (string, bool) {
	if p == nil || len(p.allowedLoopbackOrigins) == 0 || u == nil {
		return "", false
	}
	origin, port, ok := canonicalURLOriginPort(u)
	if !ok {
		return "", false
	}
	if _, exists := p.allowedLoopbackOrigins[origin]; exists {
		return port, true
	}
	return "", false
}

// AllowedLoopbackTargetPort returns the explicitly allowlisted loopback TCP port
// for u when u is authorized solely via AllowedLoopbackTargets.
func (p *Policy) AllowedLoopbackTargetPort(u *url.URL) (string, bool) {
	if p == nil || p.AllowPrivateNetworks || p.AllowLoopbackHTTP {
		return "", false
	}
	return p.isAllowedLoopbackTargetURL(u)
}

// ValidateURL checks URL scheme, host, and port invariants.
func (p *Policy) ValidateURL(u *url.URL) error {
	if u == nil {
		return errors.New("network: nil URL")
	}
	if u.User != nil {
		return ErrURLUserinfoBlocked
	}
	hostname := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
	if hostname == "" {
		return errors.New("network: missing hostname in URL")
	}

	isLoopbackHost := isLoopbackHostnameOrIP(hostname)
	allowedLoopbackPort, isAllowedLoopbackTarget := p.isAllowedLoopbackTargetURL(u)
	scheme := strings.ToLower(u.Scheme)
	allowLoopbackScheme := isAllowedLoopbackTarget || (p.AllowLoopbackHTTP && scheme == "http" && isLoopbackHost)
	if len(p.AllowedSchemes) > 0 {
		if !p.AllowedSchemes[scheme] && !allowLoopbackScheme {
			return fmt.Errorf("%w: scheme %q not allowed", ErrBlockedScheme, scheme)
		}
	} else if scheme != "https" && scheme != "http" {
		return fmt.Errorf("%w: scheme %q not allowed", ErrBlockedScheme, scheme)
	}
	allowLoopbackPlainHTTP := isAllowedLoopbackTarget || (p.AllowLoopbackHTTP && isLoopbackHost)
	if scheme == "http" && !p.AllowInsecureHTTP && !allowLoopbackPlainHTTP {
		return ErrInsecureHTTPBlocked
	}

	// Strictly block known cloud metadata hostnames unless explicitly opted into ambient cloud IAM
	if !p.allowCloudMetadata {
		if hostname == "metadata.google.internal" || hostname == "metadata" || hostname == "instance-data" || hostname == "metadata.azure.internal" {
			return ErrCloudMetadataBlocked
		}
	}

	// If hostname is an IP literal, validate immediately
	if ip := net.ParseIP(hostname); ip != nil {
		if isAllowedLoopbackTarget {
			return p.ValidateIPPort(ip, allowedLoopbackPort)
		}
		return p.ValidateIP(ip)
	}

	if !p.AllowPrivateNetworks && len(p.AllowedPrivateCIDRs) == 0 {
		if (p.allowCloudMetadata || p.AllowLoopbackHTTP || isAllowedLoopbackTarget) && (hostname == "localhost" || strings.HasSuffix(hostname, ".localhost")) {
			return nil
		}
		if hostname == "localhost" || strings.HasSuffix(hostname, ".localhost") || strings.HasSuffix(hostname, ".local") {
			return fmt.Errorf("%w: local hostname %q is forbidden by SSRF policy", ErrPrivateNetworkBlocked, hostname)
		}
	}

	return nil
}

// RequiresLoopbackDial reports whether u was permitted over plaintext HTTP solely
// because AllowLoopbackHTTP or AllowedLoopbackTargets is enabled (AllowInsecureHTTP is false).
// Callers must verify that every resolved dial target IP is strictly loopback to prevent
// DNS-based plaintext HTTP downgrades (e.g. evil.localhost resolving to a public IP).
func (p *Policy) RequiresLoopbackDial(u *url.URL) bool {
	if p == nil || u == nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "http") || p.AllowInsecureHTTP {
		return false
	}
	if p.AllowLoopbackHTTP {
		return true
	}
	_, allowedTarget := p.isAllowedLoopbackTargetURL(u)
	return allowedTarget
}

func isLoopbackHostnameOrIP(hostname string) bool {
	if hostname == "localhost" || strings.HasSuffix(hostname, ".localhost") {
		return true
	}
	if ip := net.ParseIP(hostname); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// ValidateResolvedIP tests whether an IP address resolved for hostname is permitted
// under the policy. When AllowLoopbackHTTP is enabled without AllowPrivateNetworks,
// loopback IPs are only permitted when hostname itself is a loopback host/IP, preventing
// arbitrary external domains from DNS-resolving to 127.0.0.1/::1.
func (p *Policy) ValidateResolvedIP(hostname string, ip net.IP) error {
	if ip == nil {
		return errors.New("network: nil IP")
	}
	cleanIP := ip
	if unmapped := ip.To4(); unmapped != nil {
		cleanIP = unmapped
	}
	normHost := strings.TrimRight(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if p.AllowLoopbackHTTP && !p.allowCloudMetadata && !p.AllowPrivateNetworks && cleanIP.IsLoopback() {
		if !isLoopbackHostnameOrIP(normHost) && !p.isAllowedPrivateCIDR(cleanIP) {
			return fmt.Errorf("%w: non-loopback hostname %q resolved to loopback address %s", ErrPrivateNetworkBlocked, hostname, cleanIP.String())
		}
	}
	return p.ValidateIP(ip)
}

func (p *Policy) isAllowedPrivateCIDR(cleanIP net.IP) bool {
	for _, allowedCIDR := range p.AllowedPrivateCIDRs {
		if allowedCIDR.Contains(cleanIP) {
			return true
		}
	}
	return false
}

func isCloudMetadataIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ip.Equal(metadataIPv4) ||
		ip.Equal(metadataIPv6) ||
		ip.Equal(ecsIPv4A) ||
		ip.Equal(ecsIPv4B) ||
		ip.Equal(alibabaMetadataIPv4)
}

// embeddedIPv4s extracts every IPv4 address reachable through an IPv6
// transition, translation, or NAT64 form so metadata protection cannot be
// bypassed by re-encoding a forbidden destination.
func (p *Policy) embeddedIPv4s(ip net.IP) []netip.Addr {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return nil
	}
	var customNAT64 []netip.Prefix
	if p != nil {
		customNAT64 = p.customNAT64Prefixes
	}
	return extractEmbeddedIPv4s(addr, customNAT64)
}

func extractEmbeddedIPv4s(addr netip.Addr, customNAT64 []netip.Prefix) []netip.Addr {
	if !addr.IsValid() {
		return nil
	}
	var out []netip.Addr
	seen := make(map[netip.Addr]struct{}, 4)
	add := func(v4 netip.Addr) {
		if !v4.IsValid() || !v4.Is4() {
			return
		}
		if _, exists := seen[v4]; exists {
			return
		}
		seen[v4] = struct{}{}
		out = append(out, v4)
	}
	if addr.Is4In6() {
		add(addr.Unmap())
		return out
	}
	if !addr.Is6() {
		return nil
	}
	bytes16 := addr.As16()

	if ipv4CompatiblePrefix.Contains(addr) && addr != netip.IPv6Unspecified() && addr != netip.IPv6Loopback() {
		add(addrFrom4Bytes(bytes16[12:16]))
	}
	if ipv4TranslatedPrefix.Contains(addr) {
		add(addrFrom4Bytes(bytes16[12:16]))
	}
	if nat64WellKnownPrefix.Contains(addr) {
		add(addrFrom4Bytes(bytes16[12:16]))
	}
	if nat64LocalUsePrefix.Contains(addr) {
		if embedded, ok := rfc6052EmbeddedIPv4(addr, nat64LocalUsePrefix); ok {
			add(embedded)
		}
		add(addrFrom4Bytes(bytes16[12:16]))
	}
	for _, prefix := range customNAT64 {
		if !prefix.Contains(addr) {
			continue
		}
		if embedded, ok := rfc6052EmbeddedIPv4(addr, prefix); ok {
			add(embedded)
		}
		if prefix.Bits() == 96 {
			add(addrFrom4Bytes(bytes16[12:16]))
		}
	}
	if sixToFourPrefix.Contains(addr) {
		add(addrFrom4Bytes(bytes16[2:6]))
	}
	if teredoPrefix.Contains(addr) {
		var client [4]byte
		for i := 0; i < 4; i++ {
			client[i] = bytes16[12+i] ^ 0xff
		}
		add(netip.AddrFrom4(client))
	}
	return out
}

func rfc6052EmbeddedIPv4(addr netip.Addr, prefix netip.Prefix) (netip.Addr, bool) {
	if !prefix.IsValid() || !prefix.Contains(addr) {
		return netip.Addr{}, false
	}
	prefixBits := prefix.Bits()
	bytes16 := addr.As16()
	if prefixBits == 96 {
		return addrFrom4Bytes(bytes16[12:16]), true
	}
	switch prefixBits {
	case 32, 40, 48, 56, 64:
	default:
		return netip.Addr{}, false
	}
	first := (64 - prefixBits) / 8
	last := (prefixBits - 32) / 8
	var v4 [4]byte
	copy(v4[:first], bytes16[prefixBits/8:prefixBits/8+first])
	copy(v4[first:], bytes16[9:9+last])
	return netip.AddrFrom4(v4), true
}

func addrFrom4Bytes(b []byte) netip.Addr {
	return netip.AddrFrom4([4]byte(b[0:4]))
}

// ValidateResolvedHostPort verifies whether an IP address resolved for hostname and port
// is permitted under the policy, enforcing loopback hostname binding for scoped loopback targets.
func (p *Policy) ValidateResolvedHostPort(hostname, port string, ip net.IP) error {
	if ip == nil {
		return errors.New("network: nil IP")
	}
	cleanIP := ip
	if unmapped := ip.To4(); unmapped != nil {
		cleanIP = unmapped
	}
	normHost := strings.TrimRight(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if (p.AllowLoopbackHTTP || len(p.allowedLoopbackPorts) > 0) && !p.allowCloudMetadata && !p.AllowPrivateNetworks && cleanIP.IsLoopback() {
		if !isLoopbackHostnameOrIP(normHost) && !p.isAllowedPrivateCIDR(cleanIP) {
			return fmt.Errorf("%w: non-loopback hostname %q resolved to loopback address %s", ErrPrivateNetworkBlocked, hostname, cleanIP.String())
		}
	}
	return p.ValidateIPPort(ip, port)
}

// ValidateIPPort tests whether an IP address and optional TCP port are permitted under the policy.
func (p *Policy) ValidateIPPort(ip net.IP, port string) error {
	if ip == nil {
		return errors.New("network: nil IP")
	}
	cleanIP := ip
	if unmapped := ip.To4(); unmapped != nil {
		cleanIP = unmapped
	}
	if port != "" && cleanIP.IsLoopback() && len(p.allowedLoopbackPorts) > 0 {
		if _, ok := p.allowedLoopbackPorts[strings.TrimSpace(port)]; ok {
			for _, blocked := range p.BlockedIPs {
				target := blocked
				if unmapped := blocked.To4(); unmapped != nil {
					target = unmapped
				}
				if cleanIP.Equal(target) {
					return ErrBlockedIP
				}
			}
			return nil
		}
	}
	return p.ValidateIP(ip)
}

// ValidateIP tests whether an IP address is permitted under the policy.
func (p *Policy) ValidateIP(ip net.IP) error {
	if ip == nil {
		return errors.New("network: nil IP")
	}

	// Normalize IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 -> 127.0.0.1)
	cleanIP := ip
	if unmapped := ip.To4(); unmapped != nil {
		cleanIP = unmapped
	}
	embedded := p.embeddedIPv4s(ip)

	// Cloud metadata check is absolute and non-bypassable unless explicitly opted into ambient cloud IAM.
	if isCloudMetadataIP(cleanIP) || isCloudMetadataIP(ip) {
		if p.allowCloudMetadata {
			return nil
		}
		return ErrCloudMetadataBlocked
	}
	if !p.allowCloudMetadata {
		for _, v4 := range embedded {
			if isCloudMetadataIP(net.IP(v4.AsSlice())) {
				return ErrCloudMetadataBlocked
			}
		}
	}
	if p.allowCloudMetadata && cleanIP.IsLoopback() {
		return nil
	}
	if p.AllowLoopbackHTTP && cleanIP.IsLoopback() {
		// Still ensure explicit BlockedIPs check runs before returning.
		for _, blocked := range p.BlockedIPs {
			target := blocked
			if unmapped := blocked.To4(); unmapped != nil {
				target = unmapped
			}
			if cleanIP.Equal(target) {
				return ErrBlockedIP
			}
		}
		return nil
	}

	// Multicast and unspecified addresses are never valid upstream targets.
	if cleanIP.IsMulticast() || cleanIP.IsUnspecified() {
		return fmt.Errorf("%w: %s is multicast or unspecified", ErrPrivateNetworkBlocked, cleanIP.String())
	}

	// Blocked IPs check
	for _, blocked := range p.BlockedIPs {
		target := blocked
		if unmapped := blocked.To4(); unmapped != nil {
			target = unmapped
		}
		if cleanIP.Equal(target) {
			return ErrBlockedIP
		}
	}

	// Check non-global-unicast, private, link-local, loopback, and standard private/NAT64 CIDR ranges.
	if isPrivateOrSpecialIP(cleanIP) && !p.AllowPrivateNetworks && !p.isAllowedPrivateCIDR(cleanIP) {
		return fmt.Errorf("%w: %s is in private IP space", ErrPrivateNetworkBlocked, cleanIP.String())
	}

	// Apply the same private/loopback/link-local checks to IPv4 addresses embedded
	// in transition or NAT64 encodings when private networks are not allowed.
	if !p.AllowPrivateNetworks {
		for _, v4 := range embedded {
			embeddedIP := net.IP(v4.AsSlice())
			if isCloudMetadataIP(embeddedIP) {
				return ErrCloudMetadataBlocked
			}
			if isPrivateOrSpecialIP(embeddedIP) && !p.isAllowedPrivateCIDR(embeddedIP) {
				return fmt.Errorf("%w: embedded IPv4 %s is in private IP space", ErrPrivateNetworkBlocked, embeddedIP.String())
			}
		}
	}

	return nil
}

func isPrivateOrSpecialIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLoopback() {
		return true
	}
	for _, ipNet := range privateCIDRs {
		if ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

// EgressProxyParsedURL validates and returns the parsed egress proxy URL configured on p.
// Returns (nil, nil) when direct dialing is configured (no egress proxy).
func (p *Policy) EgressProxyParsedURL() (*url.URL, error) {
	if p == nil || strings.TrimSpace(p.EgressProxyURL) == "" {
		return nil, nil
	}
	if p.egressProxyURL != nil && strings.TrimSpace(p.EgressProxyURL) == p.egressProxyURL.String() {
		u := *p.egressProxyURL
		return &u, nil
	}
	u, err := config.ValidateEgressProxyURL(p.EgressProxyURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidEgressProxy, err)
	}
	return u, nil
}

// ValidateProxyIP checks whether a resolved egress proxy IP is safe to dial.
// Explicitly configured corporate/loopback proxies are permitted, while cloud metadata,
// multicast, unspecified, and explicitly blocked IPs remain strictly forbidden.
func (p *Policy) ValidateProxyIP(ip net.IP) error {
	if ip == nil {
		return errors.New("network: nil proxy IP")
	}
	cleanIP := ip
	if unmapped := ip.To4(); unmapped != nil {
		cleanIP = unmapped
	}
	if isCloudMetadataIP(cleanIP) || isCloudMetadataIP(ip) {
		return ErrCloudMetadataBlocked
	}
	for _, v4 := range p.embeddedIPv4s(ip) {
		if isCloudMetadataIP(net.IP(v4.AsSlice())) {
			return ErrCloudMetadataBlocked
		}
	}
	if cleanIP.IsMulticast() || cleanIP.IsUnspecified() {
		return fmt.Errorf("%w: proxy IP %s is multicast or unspecified", ErrPrivateNetworkBlocked, cleanIP.String())
	}
	for _, blocked := range p.BlockedIPs {
		target := blocked
		if unmapped := blocked.To4(); unmapped != nil {
			target = unmapped
		}
		if cleanIP.Equal(target) {
			return ErrBlockedIP
		}
	}
	return nil
}
