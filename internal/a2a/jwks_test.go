package a2a

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseJWK_ECDSAValidation(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	raw, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("encode public key: %v", err)
	}
	coordSize := (len(raw) - 1) / 2
	xBytes := raw[1 : 1+coordSize]
	yBytes := raw[1+coordSize:]

	t.Run("valid P-256 point", func(t *testing.T) {
		got, err := parseJWK(jwkKey{
			Kty: "EC",
			Kid: "ec-valid",
			Crv: "P-256",
			X:   base64.RawURLEncoding.EncodeToString(xBytes),
			Y:   base64.RawURLEncoding.EncodeToString(yBytes),
		})
		if err != nil {
			t.Fatalf("expected valid P-256 JWK, got error: %v", err)
		}
		pub, ok := got.(*ecdsa.PublicKey)
		if !ok || !pub.Equal(&priv.PublicKey) {
			t.Fatalf("parsed public key does not equal original key")
		}
	})

	t.Run("rejects off-curve point", func(t *testing.T) {
		badY := append([]byte(nil), yBytes...)
		badY[len(badY)-1] ^= 0x01
		_, err := parseJWK(jwkKey{
			Kty: "EC",
			Kid: "ec-off-curve",
			Crv: "P-256",
			X:   base64.RawURLEncoding.EncodeToString(xBytes),
			Y:   base64.RawURLEncoding.EncodeToString(badY),
		})
		if err == nil || !strings.Contains(err.Error(), "not on P-256") {
			t.Fatalf("expected off-curve error, got: %v", err)
		}
	})

	t.Run("rejects oversized coordinate", func(t *testing.T) {
		tooLong := make([]byte, coordSize+1)
		tooLong[0] = 1
		_, err := parseJWK(jwkKey{
			Kty: "EC",
			Kid: "ec-too-long",
			Crv: "P-256",
			X:   base64.RawURLEncoding.EncodeToString(tooLong),
			Y:   base64.RawURLEncoding.EncodeToString(yBytes),
		})
		if err == nil || !strings.Contains(err.Error(), "coordinate length") {
			t.Fatalf("expected coordinate length error, got: %v", err)
		}
	})
}
