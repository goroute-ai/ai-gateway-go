package a2a

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a/pb"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

type pushAuthEnvelope struct {
	Scheme      string `json:"scheme,omitempty"`
	Credentials string `json:"credentials,omitempty"`
	Token       string `json:"token,omitempty"`
}

// ValidateAgentAuthConfig validates an A2A agent's auth_type and auth_secret pair.
// It returns the normalized auth_type string or an error when auth_type is unsupported
// or missing a required secret.
func ValidateAgentAuthConfig(authType, authSecret string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(authType))
	secret := strings.TrimSpace(authSecret)
	switch norm {
	case "", "none":
		return norm, nil
	case "bearer", "api_key", "apikey", "basic":
		if secret == "" {
			return "", fmt.Errorf("auth_secret is required when auth_type is %q", norm)
		}
		if containsCRLF(secret) {
			return "", errors.New("auth_secret must not contain CR or LF characters")
		}
		if norm == "apikey" {
			return "api_key", nil
		}
		return norm, nil
	case "header":
		if secret == "" {
			return "", errors.New("auth_secret is required when auth_type is \"header\" (expected \"Header-Name: value\")")
		}
		if containsCRLF(secret) {
			return "", errors.New("auth_secret must not contain CR or LF characters")
		}
		k, v, ok := strings.Cut(secret, ":")
		if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" || strings.ContainsAny(strings.TrimSpace(k), " \t") {
			return "", errors.New("auth_secret for auth_type \"header\" must be formatted as \"Header-Name: value\"")
		}
		return "header", nil
	default:
		return "", fmt.Errorf("unsupported a2a agent auth_type %q (supported: none, bearer, api_key, basic, header)", authType)
	}
}

func containsCRLF(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

// SameURLOrigin reports whether two URLs share scheme, host, and effective port.
func SameURLOrigin(aRaw, bRaw string) bool {
	return sameURLOrigin(aRaw, bRaw)
}

// ExtractAgentCardStreamURLs parses rawCardJSON and returns every non-empty
// streamUrl or stream_url value (matching keys case-insensitively in sorted key order).
func ExtractAgentCardStreamURLs(rawCardJSON string) ([]string, error) {
	trimmed := strings.TrimSpace(rawCardJSON)
	if trimmed == "" {
		return nil, nil
	}
	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &rawObj); err != nil {
		return nil, fmt.Errorf("agent_card_json must be a valid JSON object: %w", err)
	}
	keys := make([]string, 0, len(rawObj))
	for k := range rawObj {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "streamurl" || lk == "stream_url" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	urls := make([]string, 0, len(keys))
	for _, k := range keys {
		rawVal := bytes.TrimSpace(rawObj[k])
		if len(rawVal) == 0 || bytes.Equal(rawVal, []byte("null")) {
			continue
		}
		var s string
		if err := json.Unmarshal(rawVal, &s); err != nil {
			return nil, fmt.Errorf("agent_card_json.%s must be a JSON string", k)
		}
		if u := strings.TrimSpace(s); u != "" {
			urls = append(urls, u)
		}
	}
	return urls, nil
}

func validateUpstreamTargetURL(endpointURL, targetURL string) error {
	trimmed := strings.TrimSpace(targetURL)
	if trimmed == "" {
		return errors.New("a2a: upstream target URL is empty")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed == nil || parsed.Hostname() == "" {
		return fmt.Errorf("a2a: invalid upstream target URL %q", targetURL)
	}
	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("a2a: unsupported upstream target URL scheme %q", parsed.Scheme)
	}
	if parsed.User != nil {
		return errors.New("a2a: upstream target URL must not include embedded userinfo")
	}
	if !sameURLOrigin(endpointURL, trimmed) {
		return fmt.Errorf("a2a: refusing upstream agent request to cross-origin URL %q", targetURL)
	}
	return nil
}

func sameURLOrigin(aRaw, bRaw string) bool {
	a, errA := url.Parse(strings.TrimSpace(aRaw))
	b, errB := url.Parse(strings.TrimSpace(bRaw))
	if errA != nil || errB != nil || a == nil || b == nil {
		return false
	}
	aScheme := strings.ToLower(strings.TrimSpace(a.Scheme))
	bScheme := strings.ToLower(strings.TrimSpace(b.Scheme))
	aHost := strings.TrimRight(strings.ToLower(strings.TrimSpace(a.Hostname())), ".")
	bHost := strings.TrimRight(strings.ToLower(strings.TrimSpace(b.Hostname())), ".")
	if aScheme == "" || bScheme == "" || aHost == "" || bHost == "" {
		return false
	}
	if aScheme != bScheme || aHost != bHost {
		return false
	}
	return effectiveOriginPort(aScheme, a.Port()) == effectiveOriginPort(bScheme, b.Port())
}

func effectiveOriginPort(scheme, port string) string {
	if port != "" {
		return port
	}
	if scheme == "https" {
		return "443"
	}
	if scheme == "http" {
		return "80"
	}
	return ""
}

func (s *RouterService) applyUpstreamAgentAuth(agent *domain.A2AAgent, targetURL string, req *http.Request) error {
	if agent == nil || req == nil {
		return nil
	}
	if strings.TrimSpace(targetURL) != "" {
		if err := validateUpstreamTargetURL(agent.EndpointURL, targetURL); err != nil {
			return err
		}
	}
	authType := strings.ToLower(strings.TrimSpace(agent.AuthType))
	if authType == "" || authType == "none" {
		return nil
	}
	secret, err := s.decryptAgentSecret(agent, authType)
	if err != nil {
		return err
	}
	return setUpstreamAgentAuthHeader(agent, authType, secret, req)
}

func (s *RouterService) decryptAgentSecret(agent *domain.A2AAgent, authType string) (string, error) {
	if agent.EncryptedAuthSecret == "" || agent.EncryptedAuthDEK == "" {
		return "", fmt.Errorf("a2a: agent %q requires credentials for auth_type %q but none are configured", agent.Slug, authType)
	}
	if s.vault == nil {
		return "", fmt.Errorf("a2a: vault is required to decrypt credentials for agent %q", agent.Slug)
	}
	secret, err := s.vault.DecryptStringWithAAD(agent.EncryptedAuthSecret, agent.EncryptedAuthDEK, auth.BuildVaultAAD("a2a_agents", "encrypted_auth_secret", agent.OrgID, agent.ID))
	if err != nil {
		return "", fmt.Errorf("a2a: decrypt credentials for agent %q: %w", agent.Slug, err)
	}
	secret = strings.TrimSpace(secret)
	if secret == "" || containsCRLF(secret) {
		return "", fmt.Errorf("a2a: invalid decrypted credentials for agent %q", agent.Slug)
	}
	return secret, nil
}

func setUpstreamAgentAuthHeader(agent *domain.A2AAgent, authType, secret string, req *http.Request) error {
	switch authType {
	case "bearer":
		req.Header.Set("Authorization", "Bearer "+secret)
	case "api_key", "apikey":
		req.Header.Set("X-Api-Key", secret)
	case "basic":
		encoded := secret
		if strings.Contains(secret, ":") {
			encoded = base64.StdEncoding.EncodeToString([]byte(secret))
		}
		req.Header.Set("Authorization", "Basic "+encoded)
	case "header":
		k, v, ok := strings.Cut(secret, ":")
		if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
			return fmt.Errorf("a2a: malformed header credential for agent %q", agent.Slug)
		}
		req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
	default:
		return fmt.Errorf("a2a: unsupported auth_type %q for agent %q", agent.AuthType, agent.Slug)
	}
	return nil
}

// PushNotificationAuthAAD returns the canonical Vault AAD binding a push notification auth token to its task.
func PushNotificationAuthAAD(taskID string) []byte {
	return auth.BuildVaultAAD("a2a_push_notification_configs", "auth_token", "", taskID)
}

// EncryptPushAuth encrypts optional gRPC push notification credentials/token using vault
// in the canonical "vault:<cipher>:<dek>" format without task AAD binding.
func EncryptPushAuth(vault *auth.Vault, token string, authInfo *pb.AuthenticationInfo) (string, error) {
	return encryptPushAuthWithAAD(vault, nil, token, authInfo)
}

// EncryptPushAuthWithAAD encrypts optional gRPC push notification credentials/token bound to taskID via Vault AAD.
func EncryptPushAuthWithAAD(vault *auth.Vault, taskID, token string, authInfo *pb.AuthenticationInfo) (string, error) {
	return encryptPushAuthWithAAD(vault, PushNotificationAuthAAD(taskID), token, authInfo)
}

func encryptPushAuthWithAAD(vault *auth.Vault, aad []byte, token string, authInfo *pb.AuthenticationInfo) (string, error) {
	trimmedToken := strings.TrimSpace(token)
	var scheme, creds string
	if authInfo != nil {
		scheme = strings.TrimSpace(authInfo.Scheme)
		creds = strings.TrimSpace(authInfo.Credentials)
	}
	if trimmedToken == "" && creds == "" {
		return "", nil
	}
	if containsCRLF(trimmedToken) || containsCRLF(scheme) || containsCRLF(creds) {
		return "", errors.New("push notification authentication fields must not contain CR or LF characters")
	}
	if vault == nil {
		return "", errors.New("vault is required to encrypt push notification credentials")
	}

	plaintext := trimmedToken
	if creds != "" {
		if scheme == "" {
			scheme = "Bearer"
		}
		if strings.ContainsAny(scheme, " \t") {
			return "", errors.New("push notification authentication scheme must not contain whitespace")
		}
		b, err := json.Marshal(pushAuthEnvelope{
			Scheme:      scheme,
			Credentials: creds,
			Token:       trimmedToken,
		})
		if err != nil {
			return "", err
		}
		plaintext = string(b)
	}
	cipher, dek, err := vault.EncryptStringWithAAD(plaintext, aad)
	if err != nil {
		return "", fmt.Errorf("encrypt push notification credentials: %w", err)
	}
	return "vault:" + cipher + ":" + dek, nil
}

// ApplyPushAuth decrypts a stored push notification auth_token at delivery time without task AAD binding.
func ApplyPushAuth(vault *auth.Vault, storedAuthToken string, req *http.Request) error {
	return applyPushAuthWithAAD(vault, nil, storedAuthToken, req)
}

// ApplyPushAuthWithAAD decrypts a stored push notification auth_token bound to taskID via Vault AAD
// and attaches the appropriate Authorization / X-A2A-Notification-Token headers to req.
func ApplyPushAuthWithAAD(vault *auth.Vault, taskID, storedAuthToken string, req *http.Request) error {
	return applyPushAuthWithAAD(vault, PushNotificationAuthAAD(taskID), storedAuthToken, req)
}

func applyPushAuthWithAAD(vault *auth.Vault, aad []byte, storedAuthToken string, req *http.Request) error {
	raw := strings.TrimSpace(storedAuthToken)
	if raw == "" || req == nil {
		return nil
	}
	plaintext := raw
	if strings.HasPrefix(raw, "vault:") {
		parts := strings.SplitN(raw, ":", 3)
		if len(parts) != 3 || parts[1] == "" || parts[2] == "" {
			return errors.New("a2a: malformed vault-encrypted push auth_token")
		}
		if vault == nil {
			return errors.New("a2a: vault is required to decrypt push auth_token")
		}
		decrypted, err := vault.DecryptStringWithAAD(parts[1], parts[2], aad)
		if err != nil {
			return fmt.Errorf("a2a: decrypt push auth_token: %w", err)
		}
		plaintext = strings.TrimSpace(decrypted)
	}
	if plaintext == "" || containsCRLF(plaintext) {
		return errors.New("a2a: invalid push notification auth_token")
	}
	if strings.HasPrefix(plaintext, "{") {
		var env pushAuthEnvelope
		if err := json.Unmarshal([]byte(plaintext), &env); err == nil && env.Credentials != "" {
			scheme := strings.TrimSpace(env.Scheme)
			if scheme == "" {
				scheme = "Bearer"
			}
			req.Header.Set("Authorization", scheme+" "+env.Credentials)
			if env.Token != "" {
				req.Header.Set("X-A2A-Notification-Token", env.Token)
			}
			return nil
		}
	}
	req.Header.Set("Authorization", "Bearer "+plaintext)
	req.Header.Set("X-A2A-Notification-Token", plaintext)
	return nil
}
