package network

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// OutboundSSRFConfig defines egress SSRF prevention policies.
type OutboundSSRFConfig struct {
	AllowPrivateNetworks   bool          `yaml:"allow_private_networks"`   // default false (or true in local test/dev)
	AllowedPrivateCIDRs    []string      `yaml:"allowed_private_cidrs"`    // e.g. ["10.0.0.0/8"]
	AllowInsecureHTTP      bool          `yaml:"allow_insecure_http"`      // default false (forces https:// upstream unless true)
	AllowLoopbackHTTP      bool          `yaml:"allow_loopback_http"`      // default false (permits http:// strictly to 127.0.0.0/8, ::1, localhost)
	AllowedLoopbackTargets []string      `yaml:"allowed_loopback_targets"` // optional exact loopback origins (e.g. ["http://127.0.0.1:11434"])
	AllowedSchemes         []string      `yaml:"allowed_schemes"`          // e.g. ["https", "http"]
	BlockedIPs             []string      `yaml:"blocked_ips"`              // e.g. ["169.254.169.254"]
	NAT64Prefixes          []string      `yaml:"nat64_prefixes"`           // operator NAT64 prefixes for embedded-IPv4 metadata checks
	DialTimeout            time.Duration `yaml:"dial_timeout"`
	MaxRedirects           int           `yaml:"max_redirects"`
	EgressProxyURL         string        `yaml:"egress_proxy_url" json:"egress_proxy_url" redact:"url"`
}

// ValidateEgressProxyURL parses and validates an optional outbound HTTP/HTTPS egress proxy URL.
// An empty input returns (nil, nil) to indicate direct dialing without a proxy.
func ValidateEgressProxyURL(raw string) (*url.URL, error) {
	if strings.ContainsAny(raw, "\r\n\x00\\") {
		return nil, errors.New("egress proxy URL must not contain control characters or backslashes")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return nil, errors.New("egress proxy URL must not contain control characters or backslashes")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil {
		return nil, fmt.Errorf("malformed URL: %w", err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != schemeHTTP && scheme != schemeHTTPS {
		return nil, fmt.Errorf("unsupported scheme %q (must be http or https)", u.Scheme)
	}
	host := strings.TrimRight(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if host == "" {
		return nil, errors.New("proxy URL must include a non-empty host")
	}
	if err := validateProxyHostPort(u); err != nil {
		return nil, err
	}
	if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("proxy URL must not contain a path, query, or fragment")
	}
	if isForbiddenProxyMetadataHost(host) {
		return nil, fmt.Errorf("proxy host %q targets a forbidden cloud metadata address", host)
	}
	return u, nil
}

func validateProxyHostPort(u *url.URL) error {
	rawHost := u.Host
	if strings.HasSuffix(rawHost, ":") {
		return errors.New("proxy URL contains an empty port")
	}
	portStr := u.Port()
	if portStr == "" {
		return nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %q (must be 1-65535)", portStr)
	}
	return nil
}

func isForbiddenProxyMetadataHost(host string) bool {
	switch host {
	case "metadata.google.internal", "metadata", "instance-data", "metadata.azure.internal":
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, blocked := range []string{"169.254.169.254", "fd00:ec2::254", "169.254.170.2", "169.254.170.23", "100.100.100.200"} {
		if ip.Equal(net.ParseIP(blocked)) {
			return true
		}
	}
	return false
}
