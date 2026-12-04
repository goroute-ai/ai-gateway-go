package network_test

import (
	"errors"
	"net"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
)

func TestIPv6MetadataEncodingsBlockedByValidateIPAndValidateProxyIP(t *testing.T) {
	customNAT64 := "2001:db8:64::/96"
	encodings := []string{
		"::169.254.169.254",                       // IPv4-compatible
		"::ffff:169.254.169.254",                  // IPv4-mapped
		"::ffff:0:169.254.169.254",                // SIIT IPv4-translated
		"64:ff9b::169.254.169.254",                // RFC 6052 well-known NAT64
		"64:ff9b:1::169.254.169.254",              // RFC 8215 local-use NAT64
		"2002:a9fe:a9fe::1",                       // 6to4
		"2001:0000:4136:e378:8000:63bf:5601:5601", // Teredo (client IPv4 XOR 0xff)
		"2001:db8:64::169.254.169.254",            // operator custom NAT64 /96
	}

	for _, allowPrivate := range []bool{false, true} {
		policy, err := network.NewPolicy(config.OutboundSSRFConfig{
			AllowPrivateNetworks: allowPrivate,
			NAT64Prefixes:        []string{customNAT64},
			AllowedSchemes:       []string{"https"},
		})
		if err != nil {
			t.Fatalf("NewPolicy(allowPrivate=%v): %v", allowPrivate, err)
		}
		for _, raw := range encodings {
			ip := net.ParseIP(raw)
			if ip == nil {
				t.Fatalf("invalid test IP %q", raw)
			}
			if err := policy.ValidateIP(ip); !errors.Is(err, network.ErrCloudMetadataBlocked) {
				t.Errorf("ValidateIP(%q) allowPrivate=%v = %v, want ErrCloudMetadataBlocked", raw, allowPrivate, err)
			}
			if err := policy.ValidateProxyIP(ip); !errors.Is(err, network.ErrCloudMetadataBlocked) {
				t.Errorf("ValidateProxyIP(%q) allowPrivate=%v = %v, want ErrCloudMetadataBlocked", raw, allowPrivate, err)
			}
		}
	}
}

func TestIPv4CompatibleLoopbackAndTransitionPrefixesRespectPrivatePolicy(t *testing.T) {
	blocked, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: false,
		AllowedSchemes:       []string{"https"},
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	allowed, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: true,
		AllowedSchemes:       []string{"https"},
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	// ::127.0.0.1 embeds the IPv4 loopback address and must be treated as private.
	loopbackCompatible := net.ParseIP("::127.0.0.1")
	if got := blocked.ValidateIP(loopbackCompatible); !errors.Is(got, network.ErrPrivateNetworkBlocked) {
		t.Fatalf("ValidateIP(::127.0.0.1) = %v, want ErrPrivateNetworkBlocked", got)
	}
	if err := allowed.ValidateIP(loopbackCompatible); err != nil {
		t.Fatalf("ValidateIP(::127.0.0.1) with AllowPrivateNetworks = %v, want nil", err)
	}

	for _, raw := range []string{"2002::1", "2001::1", "64:ff9b:1::1", "100::1", "::192.0.2.1"} {
		ip := net.ParseIP(raw)
		if ip == nil {
			t.Fatalf("invalid test IP %q", raw)
		}
		if got := blocked.ValidateIP(ip); !errors.Is(got, network.ErrPrivateNetworkBlocked) {
			t.Errorf("ValidateIP(%q) = %v, want ErrPrivateNetworkBlocked", raw, got)
		}
		if err := allowed.ValidateIP(ip); err != nil {
			t.Errorf("ValidateIP(%q) with AllowPrivateNetworks = %v, want nil", raw, err)
		}
	}
}

func TestIPv6MetadataEncodingsWithExpandedPrivateAllowlist(t *testing.T) {
	policy, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: false,
		AllowedPrivateCIDRs:  []string{"0.0.0.0/0", "::/0"},
		AllowedSchemes:       []string{"https"},
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	for _, raw := range []string{
		"::169.254.169.254",
		"2002:a9fe:a9fe::1",
		"64:ff9b:1::169.254.169.254",
	} {
		if got := policy.ValidateIP(net.ParseIP(raw)); !errors.Is(got, network.ErrCloudMetadataBlocked) {
			t.Errorf("ValidateIP(%q) with broad AllowedPrivateCIDRs = %v, want ErrCloudMetadataBlocked", raw, got)
		}
	}
}
