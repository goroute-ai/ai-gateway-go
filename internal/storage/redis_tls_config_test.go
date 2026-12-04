package storage

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTestCertificate(t *testing.T, dir string) (caFile, certFile, keyFile string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "redis.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"redis.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	caFile = filepath.Join(dir, "ca.pem")
	certFile = filepath.Join(dir, "client.pem")
	keyFile = filepath.Join(dir, "client-key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return caFile, certFile, keyFile
}

func TestBuildRedisTLSConfig(t *testing.T) {
	dir := t.TempDir()
	caFile, certFile, keyFile := writeTestCertificate(t, dir)

	cfg, err := BuildRedisTLSConfig(caFile, certFile, keyFile, "redis.test")
	if err != nil {
		t.Fatalf("BuildRedisTLSConfig: %v", err)
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected TLS 1.2 minimum, got %d", cfg.MinVersion)
	}
	if cfg.RootCAs == nil {
		t.Fatal("expected custom root CAs to be loaded")
	}
	if len(cfg.Certificates) != 1 {
		t.Fatalf("expected one client certificate, got %d", len(cfg.Certificates))
	}
	if cfg.ServerName != "redis.test" {
		t.Fatalf("expected server name redis.test, got %q", cfg.ServerName)
	}
}

func TestBuildRedisTLSConfigRejectsIncompleteClientPair(t *testing.T) {
	if _, err := BuildRedisTLSConfig("", "/tmp/only-cert.pem", "", ""); err == nil {
		t.Fatal("expected incomplete client certificate pair to fail")
	}
}

func TestMigrationChecksumIsStable(t *testing.T) {
	first := migrationChecksum([]byte("SELECT 1;\n"))
	second := migrationChecksum([]byte("SELECT 1;\n"))
	if first != second {
		t.Fatal("expected migration checksum to be deterministic")
	}
	if len(first) != 64 {
		t.Fatalf("expected 64-character SHA-256 hex checksum, got %d", len(first))
	}
	if first == migrationChecksum([]byte("SELECT 2;\n")) {
		t.Fatal("expected different SQL to produce a different checksum")
	}
}
