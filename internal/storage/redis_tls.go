package storage

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"

	"github.com/redis/go-redis/v9"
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

// BuildRedisUniversalOptions constructs go-redis UniversalOptions honoring
// redis:// and rediss:// URLs, fallback passwords, and verified TLS 1.2+ config.
func BuildRedisUniversalOptions(addrs []string, masterName, password string, db int, tlsEnabled bool, customTLS *tls.Config) (*redis.UniversalOptions, error) {
	cleaned := cleanRedisAddrs(addrs)
	if len(cleaned) == 0 {
		return nil, nil
	}

	opts := &redis.UniversalOptions{
		Addrs:      make([]string, 0, len(cleaned)),
		MasterName: strings.TrimSpace(masterName),
		Password:   password,
		DB:         db,
		TLSConfig:  resolveRedisTLSConfig(customTLS, tlsEnabled),
	}

	var parsedTLS *tls.Config
	for _, raw := range cleaned {
		parsed, ok, err := parseRedisURLAddress(raw)
		if err != nil {
			return nil, err
		}
		if !ok {
			opts.Addrs = append(opts.Addrs, raw)
			continue
		}
		opts.Addrs = append(opts.Addrs, parsed.Addr)
		mergeParsedRedisURL(opts, parsed, &parsedTLS)
	}
	if opts.TLSConfig == nil && parsedTLS != nil {
		if parsedTLS.MinVersion < tls.VersionTLS12 {
			parsedTLS.MinVersion = tls.VersionTLS12
		}
		opts.TLSConfig = parsedTLS
	}
	return opts, nil
}

func cleanRedisAddrs(addrs []string) []string {
	cleaned := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if trimmed := strings.TrimSpace(a); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	return cleaned
}

func resolveRedisTLSConfig(customTLS *tls.Config, tlsEnabled bool) *tls.Config {
	if customTLS != nil {
		return customTLS
	}
	if tlsEnabled {
		return &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return nil
}

func parseRedisURLAddress(raw string) (*redis.Options, bool, error) {
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "redis://") && !strings.HasPrefix(lower, "rediss://") {
		return nil, false, nil
	}
	parsed, err := redis.ParseURL(raw)
	if err != nil {
		return nil, true, fmt.Errorf("parse Redis URL: %w", err)
	}
	return parsed, true, nil
}

func mergeParsedRedisURL(opts *redis.UniversalOptions, parsed *redis.Options, parsedTLS **tls.Config) {
	if opts.Username == "" && parsed.Username != "" {
		opts.Username = parsed.Username
	}
	if parsed.Password != "" {
		opts.Password = parsed.Password
	}
	if parsed.DB != 0 {
		opts.DB = parsed.DB
	}
	if *parsedTLS == nil && parsed.TLSConfig != nil {
		*parsedTLS = parsed.TLSConfig
	}
}
