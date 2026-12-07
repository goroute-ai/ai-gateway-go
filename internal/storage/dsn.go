package storage

import (
	"crypto/tls"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	errInvalidPostgresDSN  = errors.New("invalid storage.postgres_dsn: check PostgreSQL connection parameters and TLS files")
	errPostgresTLSRequired = errors.New("storage.postgres_dsn requires verified PostgreSQL TLS (sslmode=verify-full or verify-ca); set storage.allow_insecure_postgres_tls only for temporary compatibility")
)

// ValidatePostgresDSN parses dsn with pgxpool.ParseConfig (verifying driver parameters,
// multi-host fallbacks, and referenced TLS certificate files) and, when requireVerifiedTLS
// is true, ensures every connection target verifies the PostgreSQL server certificate.
func ValidatePostgresDSN(dsn string, requireVerifiedTLS bool) error {
	if strings.TrimSpace(dsn) == "" {
		return errors.New("storage.mode=postgres requires storage.postgres_dsn")
	}
	poolConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return errInvalidPostgresDSN
	}
	if !requireVerifiedTLS {
		return nil
	}
	if !postgresTLSVerifiesCertificate(poolConfig.ConnConfig.TLSConfig) {
		return errPostgresTLSRequired
	}
	for _, fallback := range poolConfig.ConnConfig.Fallbacks {
		if !postgresTLSVerifiesCertificate(fallback.TLSConfig) {
			return errPostgresTLSRequired
		}
	}
	return nil
}

// postgresTLSVerifiesCertificate reports whether cfg enforces server certificate chain verification.
// pgx implements verify-ca with its own VerifyPeerCertificate verifier even when InsecureSkipVerify is true.
func postgresTLSVerifiesCertificate(cfg *tls.Config) bool {
	return cfg != nil && (!cfg.InsecureSkipVerify || cfg.VerifyPeerCertificate != nil)
}
