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
	cleaned := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if trimmed := strings.TrimSpace(a); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	if len(cleaned) == 0 {
		return nil, nil
	}

	tlsCfg := customTLS
	if tlsCfg == nil && tlsEnabled {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	if len(cleaned) == 1 {
		lower := strings.ToLower(cleaned[0])
		if strings.HasPrefix(lower, "redis://") || strings.HasPrefix(lower, "rediss://") {
			parsed, err := redis.ParseURL(cleaned[0])
			if err != nil {
				return nil, fmt.Errorf("parse Redis URL: %w", err)
			}
			if parsed.Password == "" && password != "" {
				parsed.Password = password
			}
			if tlsCfg != nil {
				parsed.TLSConfig = tlsCfg
			} else if parsed.TLSConfig != nil && parsed.TLSConfig.MinVersion < tls.VersionTLS12 {
				parsed.TLSConfig.MinVersion = tls.VersionTLS12
			}
			return &redis.UniversalOptions{
				Addrs:      []string{parsed.Addr},
				Username:   parsed.Username,
				Password:   parsed.Password,
				DB:         parsed.DB,
				TLSConfig:  parsed.TLSConfig,
				MasterName: strings.TrimSpace(masterName),
			}, nil
		}
	}

	normalizedAddrs := make([]string, 0, len(cleaned))
	username := ""
	effectivePass := password
	effectiveDB := db
	anyRediss := false
	for _, raw := range cleaned {
		lower := strings.ToLower(raw)
		if strings.HasPrefix(lower, "redis://") || strings.HasPrefix(lower, "rediss://") {
			parsed, err := redis.ParseURL(raw)
			if err != nil {
				return nil, fmt.Errorf("parse Redis URL: %w", err)
			}
			normalizedAddrs = append(normalizedAddrs, parsed.Addr)
			if username == "" && parsed.Username != "" {
				username = parsed.Username
			}
			if parsed.Password != "" {
				effectivePass = parsed.Password
			}
			if parsed.DB != 0 {
				effectiveDB = parsed.DB
			}
			if strings.HasPrefix(lower, "rediss://") {
				anyRediss = true
			}
			continue
		}
		normalizedAddrs = append(normalizedAddrs, raw)
	}
	if tlsCfg == nil && anyRediss {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	return &redis.UniversalOptions{
		Addrs:      normalizedAddrs,
		MasterName: strings.TrimSpace(masterName),
		Username:   username,
		Password:   effectivePass,
		DB:         effectiveDB,
		TLSConfig:  tlsCfg,
	}, nil
}
