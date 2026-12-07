package network

import (
	"context"
	"errors"
	"fmt"
	"net"
)

// ErrNoValidIPFound is returned when DNS resolution produces no IP addresses permitted by the network policy.
var (
	ErrNoValidIPFound = errors.New("network: no permitted IP addresses found for host")
)

// SafeResolver wraps net.Resolver with outbound SSRF security policy enforcement.
type SafeResolver struct {
	Policy   *Policy
	Resolver *net.Resolver
	// LookupIP optionally overrides DNS IP resolution (primarily for deterministic tests).
	LookupIP func(ctx context.Context, host string) ([]net.IP, error)
}

// NewSafeResolver creates a new SafeResolver backed by the given security policy.
func NewSafeResolver(policy *Policy) *SafeResolver {
	return &SafeResolver{
		Policy:   policy,
		Resolver: net.DefaultResolver,
	}
}

// LookupAndValidate resolves a hostname and returns only permitted IP addresses.
func (r *SafeResolver) LookupAndValidate(ctx context.Context, host string) ([]net.IP, error) {
	return r.LookupAndValidateAddress(ctx, host, "")
}

// LookupAndValidateAddress resolves a hostname for a target TCP port and returns
// only IP addresses permitted by the outbound security policy.
func (r *SafeResolver) LookupAndValidateAddress(ctx context.Context, host, port string) ([]net.IP, error) {
	// If host is already an IP literal
	if ip := net.ParseIP(host); ip != nil {
		if err := r.Policy.ValidateIPPort(ip, port); err != nil {
			return nil, err
		}
		return []net.IP{ip}, nil
	}

	var (
		addrs []net.IP
		err   error
	)
	if r.LookupIP != nil {
		addrs, err = r.LookupIP(ctx, host)
	} else {
		resolver := r.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		addrs, err = resolver.LookupIP(ctx, "ip", host)
	}
	if err != nil {
		return nil, fmt.Errorf("network: resolve host %q: %w", host, err)
	}

	var validIPs []net.IP
	var lastErr error
	for _, ip := range addrs {
		if err := r.Policy.ValidateResolvedHostPort(host, port, ip); err != nil {
			lastErr = err
			continue
		}
		validIPs = append(validIPs, ip)
	}

	if len(validIPs) == 0 {
		if lastErr != nil {
			return nil, fmt.Errorf("%w for %s: %w", ErrNoValidIPFound, host, lastErr)
		}
		return nil, fmt.Errorf("%w for %s", ErrNoValidIPFound, host)
	}

	return validIPs, nil
}
