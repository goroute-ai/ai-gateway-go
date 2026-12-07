package a2a

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"
)

const maxJWKSBodyBytes = 1 << 20

type jwksDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// FetchTrustedJWKS loads JWKS documents for the configured a2a.trusted_card_jwks
// slug -> URL map and returns a kid -> public key map suitable for
// UpstreamCardVerifier. The supplied HTTP client must enforce network policy
// (SSRF) restrictions. Every configured URL must be reachable and yield at
// least one usable asymmetric key.
func FetchTrustedJWKS(ctx context.Context, client *http.Client, urls map[string]string) (map[string]any, error) {
	if len(urls) == 0 {
		return map[string]any{}, nil
	}
	if client == nil {
		return nil, fmt.Errorf("a2a: trusted card JWKS fetch requires an HTTP client")
	}
	keys := make(map[string]any)
	loaded := make(map[string]struct{}, len(urls))
	for slug, rawURL := range urls {
		target := strings.TrimSpace(rawURL)
		if target == "" {
			continue
		}
		if _, ok := loaded[target]; ok {
			continue
		}
		fetched, err := fetchJWKS(ctx, client, target)
		if err != nil {
			return nil, fmt.Errorf("a2a: load trusted card JWKS for %q: %w", slug, err)
		}
		if len(fetched) == 0 {
			return nil, fmt.Errorf("a2a: trusted card JWKS for %q (%s) contained no usable asymmetric keys", slug, target)
		}
		for kid, key := range fetched {
			keys[kid] = key
		}
		loaded[target] = struct{}{}
	}
	return keys, nil
}

func fetchJWKS(ctx context.Context, client *http.Client, target string) (map[string]any, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBodyBytes))
	if err != nil {
		return nil, err
	}
	var doc jwksDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode JWKS document: %w", err)
	}
	out := make(map[string]any)
	for _, key := range doc.Keys {
		kid := strings.TrimSpace(key.Kid)
		if kid == "" {
			continue
		}
		pub, err := parseJWK(key)
		if err != nil {
			return nil, err
		}
		if pub == nil {
			continue
		}
		out[kid] = pub
	}
	return out, nil
}

func parseJWK(key jwkKey) (any, error) {
	switch strings.ToUpper(strings.TrimSpace(key.Kty)) {
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(key.N))
		if err != nil {
			return nil, fmt.Errorf("a2a: invalid RSA JWK modulus for kid %q: %w", key.Kid, err)
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(key.E))
		if err != nil {
			return nil, fmt.Errorf("a2a: invalid RSA JWK exponent for kid %q: %w", key.Kid, err)
		}
		if len(nBytes) == 0 || len(eBytes) == 0 || len(eBytes) > 4 {
			return nil, fmt.Errorf("a2a: invalid RSA JWK values for kid %q", key.Kid)
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: int(new(big.Int).SetBytes(eBytes).Int64())}, nil
	case "EC":
		if !strings.EqualFold(strings.TrimSpace(key.Crv), "P-256") {
			return nil, fmt.Errorf("a2a: unsupported EC JWK curve %q for kid %q (only P-256 is supported)", key.Crv, key.Kid)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(key.X))
		if err != nil {
			return nil, fmt.Errorf("a2a: invalid EC JWK x coordinate for kid %q: %w", key.Kid, err)
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(key.Y))
		if err != nil {
			return nil, fmt.Errorf("a2a: invalid EC JWK y coordinate for kid %q: %w", key.Kid, err)
		}
		curve := elliptic.P256()
		coordSize := (curve.Params().BitSize + 7) / 8
		if len(xBytes) == 0 || len(yBytes) == 0 || len(xBytes) > coordSize || len(yBytes) > coordSize {
			return nil, fmt.Errorf("a2a: invalid EC JWK coordinate length for kid %q", key.Kid)
		}
		uncompressed := make([]byte, 1+2*coordSize)
		uncompressed[0] = 0x04
		copy(uncompressed[1+coordSize-len(xBytes):1+coordSize], xBytes)
		copy(uncompressed[1+2*coordSize-len(yBytes):], yBytes)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
		if err != nil {
			return nil, fmt.Errorf("a2a: EC JWK point is not on P-256 for kid %q: %w", key.Kid, err)
		}
		return pub, nil
	case "OKP":
		if !strings.EqualFold(strings.TrimSpace(key.Crv), "Ed25519") {
			return nil, fmt.Errorf("a2a: unsupported OKP JWK curve %q for kid %q (only Ed25519 is supported)", key.Crv, key.Kid)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(key.X))
		if err != nil {
			return nil, fmt.Errorf("a2a: invalid Ed25519 JWK public key for kid %q: %w", key.Kid, err)
		}
		if len(xBytes) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("a2a: invalid Ed25519 JWK public key length for kid %q", key.Kid)
		}
		return ed25519.PublicKey(xBytes), nil
	default:
		return nil, nil
	}
}
