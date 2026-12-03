package config

import (
	"strings"
	"testing"
)

func TestValidateEgressProxyURL_AcceptsValidHTTPAndHTTPS(t *testing.T) {
	for _, valid := range []string{
		"",
		"   ",
		"http://proxy.corp.internal:3128",
		"https://proxy.corp.internal:8443",
		"http://proxyuser:secret@proxy.corp.internal:3128/",
		"http://10.0.0.10:3128",
		"http://[::1]:3128",
	} {
		if _, err := ValidateEgressProxyURL(valid); err != nil {
			t.Fatalf("expected valid egress proxy URL %q, got error: %v", valid, err)
		}
	}
}

func TestValidateEgressProxyURL_RejectsMalformedAndUnsafeValues(t *testing.T) {
	for _, bad := range []string{
		"socks5://proxy.corp.internal:1080",
		"ftp://proxy.corp.internal:21",
		"proxy.corp.internal:3128",
		"http://",
		"http://:3128",
		"http://proxy.corp.internal:",
		"http://proxy.corp.internal:0",
		"http://proxy.corp.internal:70000",
		"http://proxy.corp.internal:abc",
		"http://proxy.corp.internal:3128/path",
		"http://proxy.corp.internal:3128?foo=bar",
		"http://proxy.corp.internal:3128#frag",
		"http://proxy.corp.internal:3128\r\n",
		"http://169.254.169.254:80",
		"http://[fd00:ec2::254]:80",
		"http://metadata.google.internal:80",
		"http://metadata.azure.internal:80",
	} {
		if _, err := ValidateEgressProxyURL(bad); err == nil {
			t.Fatalf("expected ValidateEgressProxyURL to reject %q", bad)
		}
	}
}

func TestConfigValidate_RejectsMalformedEgressProxyURL(t *testing.T) {
	cfg := Default()
	cfg.Server.Environment = "development"
	cfg.Security.Network.OutboundSSRF.EgressProxyURL = "socks5://127.0.0.1:1080"

	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "egress_proxy_url") {
		t.Fatalf("expected Config.Validate() to reject malformed egress_proxy_url, got: %v", err)
	}
}
