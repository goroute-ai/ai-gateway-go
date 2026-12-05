package mcp

import (
	"errors"
	"fmt"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
)

// StaticHeaderVaultAAD returns the canonical Vault AAD binding an encrypted MCP
// static header value to its organization, server ID, and normalized header name.
func StaticHeaderVaultAAD(orgID, serverID, headerName string) []byte {
	field := "static_headers:" + strings.ToLower(strings.TrimSpace(headerName))
	return auth.BuildVaultAAD("mcp_servers", field, orgID, serverID)
}

// EncryptStaticHeaders encrypts every non-empty static header value using Vault
// AES-256-GCM envelope encryption ("vault:<cipherHex>:<dekHex>") bound to canonical AAD.
func EncryptStaticHeaders(v *auth.Vault, orgID, serverID string, headers map[string]string) (map[string]string, error) {
	if len(headers) == 0 {
		if headers == nil {
			return nil, nil
		}
		return map[string]string{}, nil
	}
	if v == nil {
		return nil, errors.New("vault is required to encrypt MCP static headers")
	}
	encrypted := make(map[string]string, len(headers))
	for k, val := range headers {
		if val == "" {
			encrypted[k] = ""
			continue
		}
		tok, err := v.EncryptVaultTokenWithAAD(val, StaticHeaderVaultAAD(orgID, serverID, k))
		if err != nil {
			return nil, fmt.Errorf("encrypt MCP static header %q: %w", k, err)
		}
		encrypted[k] = tok
	}
	return encrypted, nil
}

// DecryptStaticHeaders decrypts any Vault-encrypted ("vault:...") values in headers
// bound to canonical AAD. Legacy plaintext values created prior to header encryption
// are passed through for zero-downtime rolling upgrades; malformed or unreadable
// Vault envelopes fail closed.
func DecryptStaticHeaders(v *auth.Vault, orgID, serverID string, headers map[string]string) (map[string]string, error) {
	if len(headers) == 0 {
		return map[string]string{}, nil
	}
	decrypted := make(map[string]string, len(headers))
	for k, val := range headers {
		if !strings.HasPrefix(strings.TrimSpace(val), "vault:") {
			decrypted[k] = val
			continue
		}
		if v == nil {
			return nil, fmt.Errorf("vault is required to decrypt MCP static header %q", k)
		}
		plain, err := v.DecryptVaultTokenWithAAD(val, StaticHeaderVaultAAD(orgID, serverID, k))
		if err != nil {
			return nil, fmt.Errorf("decrypt MCP static header %q: %w", k, err)
		}
		decrypted[k] = plain
	}
	return decrypted, nil
}

// ReWrapStaticHeaders re-wraps every Vault-encrypted static header under newVault's KEK
// and upgrades any legacy plaintext static header values to AAD-bound Vault envelopes.
func ReWrapStaticHeaders(oldVault, newVault *auth.Vault, orgID, serverID string, headers map[string]string) (map[string]string, bool, error) {
	if len(headers) == 0 {
		return headers, false, nil
	}
	if oldVault == nil || newVault == nil {
		return nil, false, errors.New("oldVault and newVault are required to re-wrap MCP static headers")
	}
	out := make(map[string]string, len(headers))
	changed := false
	for k, val := range headers {
		if val == "" {
			out[k] = ""
			continue
		}
		aad := StaticHeaderVaultAAD(orgID, serverID, k)
		if strings.HasPrefix(strings.TrimSpace(val), "vault:") {
			rewrapped, err := oldVault.ReWrapVaultTokenWithAAD(val, aad, newVault)
			if err != nil {
				return nil, false, fmt.Errorf("re-wrap MCP static header %q: %w", k, err)
			}
			out[k] = rewrapped
			changed = true
			continue
		}
		encrypted, err := newVault.EncryptVaultTokenWithAAD(val, aad)
		if err != nil {
			return nil, false, fmt.Errorf("encrypt legacy MCP static header %q during KEK rotation: %w", k, err)
		}
		out[k] = encrypted
		changed = true
	}
	return out, changed, nil
}
