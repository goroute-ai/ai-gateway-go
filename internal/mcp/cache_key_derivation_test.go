package mcp

import (
	"bytes"
	"strings"
	"testing"
)

func TestDeriveCacheKeySecret_DomainSeparation(t *testing.T) {
	masterKey := strings.Repeat("ab", 32)
	derived1, err := DeriveCacheKeySecret("", masterKey)
	if err != nil {
		t.Fatalf("DeriveCacheKeySecret: %v", err)
	}
	derived2, err := DeriveCacheKeySecret("", masterKey)
	if err != nil {
		t.Fatalf("DeriveCacheKeySecret second call: %v", err)
	}
	if len(derived1) != 32 {
		t.Fatalf("derived length = %d, want 32", len(derived1))
	}
	if !bytes.Equal(derived1, derived2) {
		t.Fatal("expected deterministic HKDF derivation across pods")
	}
	if bytes.Equal(derived1, []byte(masterKey)) {
		t.Fatal("derived MCP cache HMAC secret must not equal raw master encryption key")
	}

	explicit := "explicit-mcp-cache-hmac-secret"
	gotExplicit, err := DeriveCacheKeySecret(explicit, masterKey)
	if err != nil {
		t.Fatalf("DeriveCacheKeySecret explicit: %v", err)
	}
	if string(gotExplicit) != explicit {
		t.Fatalf("explicit secret = %q, want %q", string(gotExplicit), explicit)
	}
}
