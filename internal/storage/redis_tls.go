package storage

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
)

// BuildRedisTLSConfig constructs a verified TLS configuration for Redis with a
// TLS 1.2 minimum, optional custom root CAs, and optional client certificate mTLS.
func BuildRedisTLSConfig(caFile, certFile, keyFile, serverName string) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: strings.TrimSpace(serverName),
	}
	if trimmedCA := strings.TrimSpace(caFile); trimmedCA != "" {
		caPEM, err := os.ReadFile(trimmedCA)
		if err != nil {
			return nil, fmt.Errorf("read redis TLS CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("redis TLS CA file %s contained no valid certificates", trimmedCA)
		}
		cfg.RootCAs = pool
	}
	cert := strings.TrimSpace(certFile)
	key := strings.TrimSpace(keyFile)
	if (cert == "") != (key == "") {
		return nil, fmt.Errorf("redis TLS client certificate and key must both be configured")
	}
	if cert != "" {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return nil, fmt.Errorf("load redis TLS client certificate: %w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg, nil
}
