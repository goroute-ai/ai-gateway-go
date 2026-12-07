package session

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/auth/vault"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
)

const (
	// Audience is the required JWT audience claim for Control Plane operator sessions.
	Audience = "goroute-control-plane-session"
	// Issuer is the issuer claim for Control Plane operator session JWTs.
	Issuer = "goroute-control-plane"
	// CookieName is the HTTP cookie name used to carry Control Plane session JWTs.
	CookieName = "goroute_session"
	// CSRFHeaderName is the HTTP header required on mutating cookie-authenticated requests.
	CSRFHeaderName = "X-CSRF-Token"
	// DefaultTTL is the default lifetime for Control Plane operator sessions.
	DefaultTTL = 24 * time.Hour
	// ScopeCLIApproval restricts a short-lived SSO session solely to CLI login approval endpoints.
	ScopeCLIApproval = "cli_approval"
	// DefaultCLIApprovalTTL is the short lifetime for developer CLI-approval-only sessions.
	DefaultCLIApprovalTTL = 5 * time.Minute
)

// AudienceClaim supports RFC 7519 `aud` values encoded as either a single string or a string array.
type AudienceClaim []string

// UnmarshalJSON decodes a string or []string JSON value into AudienceClaim.
func (a *AudienceClaim) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		if single != "" {
			*a = AudienceClaim{single}
		}
		return nil
	}
	var multi []string
	if err := json.Unmarshal(data, &multi); err != nil {
		return err
	}
	*a = AudienceClaim(multi)
	return nil
}

// Contains returns true if the audience list contains target.
func (a AudienceClaim) Contains(target string) bool {
	return slices.Contains(a, target)
}

// Claims represents the signed payload of a Control Plane operator session JWT.
type Claims struct {
	Subject    string        `json:"sub"`
	Issuer     string        `json:"iss,omitempty"`
	Audience   AudienceClaim `json:"aud,omitempty"`
	JTI        string        `json:"jti"`
	OrgID      string        `json:"org_id,omitempty"`
	TeamID     string        `json:"team_id,omitempty"`
	ProviderID string        `json:"prv,omitempty"`
	Role       string        `json:"role"`
	Scope      string        `json:"scp,omitempty"`
	CSRFToken  string        `json:"csrf_token,omitempty"`
	IssuedAt   int64         `json:"iat"`
	ExpiresAt  int64         `json:"exp"`
}

// Issued holds the signed session token, CSRF token, expiration, and session metadata.
type Issued struct {
	Token     string                  `json:"token"`
	CSRFToken string                  `json:"csrf_token"`
	ExpiresAt time.Time               `json:"expires_at"`
	Session   *domain.OperatorSession `json:"session"`
}

// Manager issues, validates, and revokes HS256-signed Control Plane operator sessions
// backed by OperatorSessionRepository and Redis revocation caches.
type Manager struct {
	repo   storage.OperatorSessionRepository
	redis  *storage.RedisFabric
	vault  *vault.Vault
	secret []byte
	ttl    time.Duration
	now    func() time.Time

	mu              sync.RWMutex
	localSessions   map[string]*domain.OperatorSession
	revokedSessions map[string]time.Time // jti -> expiration timestamp for bounded pruning
}

// SetVault attaches an envelope encryption Vault used to encrypt OIDC id_token_hint values at rest.
func (m *Manager) SetVault(v *vault.Vault) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.vault = v
	m.mu.Unlock()
}

func operatorSessionIDTokenAAD(orgID, sessionID string) []byte {
	return vault.BuildVaultAAD("operator_sessions", "encrypted_id_token", orgID, sessionID)
}

// ReWrapLocalSessions re-wraps encrypted OIDC id_token_hint envelopes held in the
// fallback localSessions map so in-memory sessions survive master KEK rotation
// and upgrade legacy nil-AAD ciphertexts to canonical AAD.
func (m *Manager) ReWrapLocalSessions(oldVault, newVault *vault.Vault) (int, error) {
	if m == nil || oldVault == nil || newVault == nil {
		return 0, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.localSessions) == 0 {
		return 0, nil
	}
	type rotatedPair struct {
		cipher string
		dek    string
	}
	updated := make(map[string]rotatedPair, len(m.localSessions))
	for id, sess := range m.localSessions {
		if sess == nil || strings.TrimSpace(sess.EncryptedIDTokenDEK) == "" {
			continue
		}
		aad := operatorSessionIDTokenAAD(sess.OrgID, sess.ID)
		newCipher, newDEK, err := oldVault.ReWrapStringWithAAD(sess.EncryptedIDToken, sess.EncryptedIDTokenDEK, aad, newVault)
		if err != nil {
			return 0, fmt.Errorf("re-wrap local operator session %s DEK: %w", id, err)
		}
		updated[id] = rotatedPair{cipher: newCipher, dek: newDEK}
	}
	for id, pair := range updated {
		m.localSessions[id].EncryptedIDToken = pair.cipher
		m.localSessions[id].EncryptedIDTokenDEK = pair.dek
	}
	return len(updated), nil
}

// HandleInvalidation processes cross-replica session revocation events from Redis Pub/Sub.
func (m *Manager) HandleInvalidation(ev storage.InvalidationEvent) {
	if m == nil {
		return
	}
	if (ev.Type == storage.InvalidationEventTypeSessionRevoked || ev.Type == storage.InvalidationEventTypeSession) && strings.TrimSpace(ev.EntityID) != "" {
		now := m.currentTime()
		m.mu.Lock()
		m.pruneRevokedLocked(now)
		m.revokedSessions[ev.EntityID] = now.Add(m.TTL())
		if local, ok := m.localSessions[ev.EntityID]; ok && local != nil {
			t := now
			local.RevokedAt = &t
		}
		m.mu.Unlock()
	}
}

func (m *Manager) pruneRevokedLocked(now time.Time) {
	for jti, exp := range m.revokedSessions {
		if !now.Before(exp) {
			delete(m.revokedSessions, jti)
		}
	}
}

// DeriveSecret derives a 32-byte HMAC-SHA256 signing key from the configured session secret
// or falls back to domain-separated derivation from master secrets so raw master keys are never reused directly.
func DeriveSecret(sessionSecret, masterEncryptionKey, masterAdminKey string) []byte {
	if trimmed := strings.TrimSpace(sessionSecret); trimmed != "" {
		return []byte(trimmed)
	}
	seed := strings.TrimSpace(masterEncryptionKey)
	if seed == "" {
		seed = strings.TrimSpace(masterAdminKey)
	}
	if seed == "" {
		randomSeed := make([]byte, 32)
		_, _ = rand.Read(randomSeed)
		return randomSeed
	}
	sum := sha256.Sum256([]byte("goroute-control-plane-session-key:" + seed))
	return sum[:]
}

// NewManager constructs a Manager for Control Plane operator sessions.
func NewManager(repo storage.OperatorSessionRepository, redisFabric *storage.RedisFabric, secret []byte, ttl time.Duration) *Manager {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	key := make([]byte, len(secret))
	copy(key, secret)
	if len(key) == 0 {
		key = DeriveSecret("", "", "")
	}
	return &Manager{
		repo:            repo,
		redis:           redisFabric,
		secret:          key,
		ttl:             ttl,
		now:             time.Now,
		localSessions:   make(map[string]*domain.OperatorSession),
		revokedSessions: make(map[string]time.Time),
	}
}

// SetNowFunc overrides the clock function for deterministic session expiration and revocation tests.
func (m *Manager) SetNowFunc(fn func() time.Time) {
	if m == nil || fn == nil {
		return
	}
	m.mu.Lock()
	m.now = fn
	m.mu.Unlock()
}

func (m *Manager) currentTime() time.Time {
	m.mu.RLock()
	fn := m.now
	m.mu.RUnlock()
	if fn == nil {
		return time.Now().UTC()
	}
	return fn().UTC()
}

// TTL returns the configured session lifetime.
func (m *Manager) TTL() time.Duration {
	if m == nil || m.ttl <= 0 {
		return DefaultTTL
	}
	return m.ttl
}

func sessionRevokedRedisKey(jti string) string {
	return "gw:auth:session:revoked:" + jti
}

func sessionActiveRedisKey(jti string) string {
	return "gw:auth:session:active:" + jti
}

// IssueSession creates a new persisted operator session and returns an HS256-signed JWT + CSRF token.
func (m *Manager) IssueSession(ctx context.Context, userID, orgID, teamID string, role domain.OperatorRole) (*Issued, error) {
	return m.IssueSessionWithProvider(ctx, userID, orgID, teamID, "", role)
}

// IssueSessionWithProvider creates a new persisted operator session associated with an OIDC SSO provider ID.
func (m *Manager) IssueSessionWithProvider(ctx context.Context, userID, orgID, teamID, providerID string, role domain.OperatorRole) (*Issued, error) {
	return m.IssueSessionWithOIDC(ctx, userID, orgID, teamID, providerID, "", role)
}

// IssueSessionWithOIDC creates a persisted operator session associated with an OIDC SSO provider ID
// and optionally stores a Vault-encrypted OIDC ID token for seamless RP-Initiated Logout (`id_token_hint`).
func (m *Manager) IssueSessionWithOIDC(ctx context.Context, userID, orgID, teamID, providerID, rawIDToken string, role domain.OperatorRole) (*Issued, error) {
	if role == "" {
		role = domain.OperatorRoleOrgViewer
	}
	return m.issueSessionInternal(ctx, userID, orgID, teamID, providerID, rawIDToken, string(role), "", m.TTL())
}

// IssueCLIApprovalSession creates a short-lived scoped session allowing non-operator users (such as
// developers) to complete a pending CLI login with CSRF and user_code verification without granting
// general Control Plane (/admin/v1/*) access.
func (m *Manager) IssueCLIApprovalSession(ctx context.Context, userID, orgID, teamID, providerID, rawIDToken string, userRole domain.Role) (*Issued, error) {
	ttl := DefaultCLIApprovalTTL
	if configured := m.TTL(); configured > 0 && configured < ttl {
		ttl = configured
	}
	return m.issueSessionInternal(ctx, userID, orgID, teamID, providerID, rawIDToken, string(userRole), ScopeCLIApproval, ttl)
}

func (m *Manager) issueSessionInternal(ctx context.Context, userID, orgID, teamID, providerID, rawIDToken, role, scope string, ttl time.Duration) (*Issued, error) {
	if m == nil {
		return nil, errors.New("session manager is nil")
	}
	userID = strings.TrimSpace(userID)
	orgID = strings.TrimSpace(orgID)
	teamID = strings.TrimSpace(teamID)
	providerID = strings.TrimSpace(providerID)
	rawIDToken = strings.TrimSpace(rawIDToken)
	if userID == "" {
		return nil, errors.New("user_id is required to issue session")
	}

	now := m.currentTime()
	expiresAt := now.Add(ttl)
	jti := uuid.NewString()

	csrfBytes := make([]byte, 32)
	if _, err := rand.Read(csrfBytes); err != nil {
		return nil, fmt.Errorf("generate csrf token: %w", err)
	}
	csrfToken := hex.EncodeToString(csrfBytes)

	encIDToken, encIDTokenDEK := m.encryptSessionIDToken(orgID, jti, rawIDToken)
	sess := &domain.OperatorSession{
		ID:                  jti,
		UserID:              userID,
		OrgID:               orgID,
		Role:                role,
		ProviderID:          providerID,
		CSRFToken:           csrfToken,
		EncryptedIDToken:    encIDToken,
		EncryptedIDTokenDEK: encIDTokenDEK,
		ExpiresAt:           expiresAt,
		CreatedAt:           now,
	}

	if err := m.persistSession(ctx, sess, ttl); err != nil {
		return nil, err
	}

	claims := Claims{
		Subject:    userID,
		Issuer:     Issuer,
		Audience:   AudienceClaim{Audience},
		JTI:        jti,
		OrgID:      orgID,
		TeamID:     teamID,
		ProviderID: providerID,
		Role:       role,
		Scope:      scope,
		CSRFToken:  csrfToken,
		IssuedAt:   now.Unix(),
		ExpiresAt:  expiresAt.Unix(),
	}

	token, err := m.signJWT(claims)
	if err != nil {
		return nil, err
	}

	return &Issued{
		Token:     token,
		CSRFToken: csrfToken,
		ExpiresAt: expiresAt,
		Session:   sess,
	}, nil
}

func (m *Manager) encryptSessionIDToken(orgID, jti, rawIDToken string) (string, string) {
	if rawIDToken == "" {
		return "", ""
	}
	m.mu.RLock()
	v := m.vault
	m.mu.RUnlock()
	if v == nil {
		return "", ""
	}
	if ct, dek, encErr := v.EncryptStringWithAAD(rawIDToken, operatorSessionIDTokenAAD(orgID, jti)); encErr == nil {
		return ct, dek
	}
	return "", ""
}

func (m *Manager) persistSession(ctx context.Context, sess *domain.OperatorSession, ttl time.Duration) error {
	if m.repo != nil {
		if err := m.repo.CreateOperatorSession(ctx, sess); err != nil {
			return fmt.Errorf("persist operator session: %w", err)
		}
	} else {
		m.mu.Lock()
		m.localSessions[sess.ID] = cloneSession(sess)
		m.mu.Unlock()
	}

	if m.redis != nil {
		if b, err := json.Marshal(sess); err == nil {
			_, _ = m.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
				return rdb.Set(ctx, sessionActiveRedisKey(sess.ID), b, ttl).Result()
			})
		}
	}
	return nil
}

type sessionJWTHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ,omitempty"`
}

func parseSessionJWTEnvelope(rawToken string) (parts []string, hdr sessionJWTHeader, payloadBytes []byte, sigBytes []byte, err error) {
	parts = strings.Split(strings.TrimSpace(rawToken), ".")
	if len(parts) != 3 {
		return nil, sessionJWTHeader{}, nil, nil, errors.New("invalid jwt format")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, sessionJWTHeader{}, nil, nil, fmt.Errorf("decode jwt header: %w", err)
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, sessionJWTHeader{}, nil, nil, fmt.Errorf("parse jwt header: %w", err)
	}
	if hdr.Alg == "" || strings.EqualFold(hdr.Alg, "none") {
		return nil, sessionJWTHeader{}, nil, nil, errors.New("jwt algorithm is missing or none")
	}
	normTyp := strings.ToLower(strings.TrimSpace(hdr.Typ))
	if normTyp == "oauth-id-jag+jwt" || normTyp == "application/oauth-id-jag+jwt" {
		return nil, sessionJWTHeader{}, nil, nil, errors.New("oauth-id-jag+jwt tokens cannot be used directly as bearer tokens")
	}
	payloadBytes, err = base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, sessionJWTHeader{}, nil, nil, fmt.Errorf("decode jwt payload: %w", err)
	}
	sigBytes, err = base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, sessionJWTHeader{}, nil, nil, fmt.Errorf("decode jwt signature: %w", err)
	}
	return parts, hdr, payloadBytes, sigBytes, nil
}

func (m *Manager) signJWT(claims Claims) (string, error) {
	hdrBytes, err := json.Marshal(sessionJWTHeader{
		Alg: "HS256",
		Typ: "JWT",
	})
	if err != nil {
		return "", fmt.Errorf("marshal session jwt header: %w", err)
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal session jwt claims: %w", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte(signingInput))
	sig := mac.Sum(nil)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// IsTokenAudience checks if a 3-part JWT carries Audience without trusting its signature yet.
func IsTokenAudience(rawToken string) bool {
	parts := strings.Split(strings.TrimSpace(rawToken), ".")
	if len(parts) != 3 {
		return false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var peek struct {
		Audience AudienceClaim `json:"aud"`
	}
	if err := json.Unmarshal(payloadBytes, &peek); err != nil {
		return false
	}
	return peek.Audience.Contains(Audience)
}

// VerifySession validates an HS256-signed session JWT, checks revocation in Redis + DB,
// and ensures the session has not expired.
func (m *Manager) VerifySession(ctx context.Context, rawToken string) (*Claims, *domain.OperatorSession, error) {
	if m == nil {
		return nil, nil, sessionUnauthorized("session_unavailable", "Operator session manager is not configured")
	}
	now := m.currentTime()
	claims, err := m.parseAndValidateSessionToken(rawToken, now)
	if err != nil {
		return nil, nil, err
	}
	if err := m.checkSessionRevocationCaches(ctx, claims.JTI, now); err != nil {
		return nil, nil, err
	}
	sess, err := m.loadSessionRecord(ctx, claims.JTI)
	if err != nil {
		return nil, nil, err
	}
	if sess == nil {
		return nil, nil, sessionUnauthorized(errCodeSessionRevoked, "Operator session not found or revoked")
	}
	if sess.RevokedAt != nil {
		return nil, nil, sessionUnauthorized(errCodeSessionRevoked, "Operator session has been revoked")
	}
	if !now.Before(sess.ExpiresAt) {
		return nil, nil, sessionUnauthorized("session_expired", "Operator session has expired")
	}
	if claims.CSRFToken == "" {
		claims.CSRFToken = sess.CSRFToken
	}
	return &claims, sess, nil
}

const (
	errCodeInvalidSession = "invalid_session"
	errCodeSessionRevoked = "session_revoked"
)

func (m *Manager) parseAndValidateSessionToken(rawToken string, now time.Time) (Claims, error) {
	parts, hdr, payloadBytes, sigBytes, err := parseSessionJWTEnvelope(rawToken)
	if err != nil {
		return Claims{}, sessionUnauthorized(errCodeInvalidSession, "Invalid session token format")
	}
	if hdr.Alg != "HS256" {
		return Claims{}, sessionUnauthorized(errCodeInvalidSession, "Unsupported session token algorithm")
	}
	signingInput := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte(signingInput))
	expectedSig := mac.Sum(nil)
	if !hmac.Equal(sigBytes, expectedSig) {
		return Claims{}, sessionUnauthorized(errCodeInvalidSession, "Invalid session token signature")
	}
	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return Claims{}, sessionUnauthorized(errCodeInvalidSession, "Invalid session token claims")
	}
	if !claims.Audience.Contains(Audience) {
		return Claims{}, sessionUnauthorized(errCodeInvalidSession, "Invalid session token audience")
	}
	if claims.Issuer != Issuer {
		return Claims{}, sessionUnauthorized(errCodeInvalidSession, "Invalid session token issuer")
	}
	if strings.TrimSpace(claims.Subject) == "" || strings.TrimSpace(claims.JTI) == "" {
		return Claims{}, sessionUnauthorized(errCodeInvalidSession, "Session token missing subject or jti")
	}
	if claims.ExpiresAt <= 0 || now.Unix() >= claims.ExpiresAt {
		return Claims{}, sessionUnauthorized("session_expired", "Operator session has expired")
	}
	return claims, nil
}

func (m *Manager) checkSessionRevocationCaches(ctx context.Context, jti string, now time.Time) error {
	m.mu.RLock()
	revExp, locallyRevoked := m.revokedSessions[jti]
	m.mu.RUnlock()
	if locallyRevoked && now.Before(revExp) {
		return sessionUnauthorized(errCodeSessionRevoked, "Operator session has been revoked")
	}
	if m.redis == nil {
		return nil
	}
	res, err := m.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
		return rdb.Exists(ctx, sessionRevokedRedisKey(jti)).Result()
	})
	if err == nil {
		if cnt, ok := res.(int64); ok && cnt > 0 {
			return sessionUnauthorized(errCodeSessionRevoked, "Operator session has been revoked")
		}
	}
	return nil
}

func (m *Manager) loadSessionRecord(ctx context.Context, jti string) (*domain.OperatorSession, error) {
	if m.repo != nil {
		dbSess, err := m.repo.GetOperatorSession(ctx, jti)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return nil, sessionUnauthorized(errCodeSessionRevoked, "Operator session not found or revoked")
			}
			return nil, &domain.GatewayError{
				StatusCode: http.StatusServiceUnavailable,
				Type:       domain.ErrorTypeServer,
				Code:       "session_store_unavailable",
				Message:    "Unable to verify operator session state",
				Retryable:  true,
			}
		}
		if dbSess != nil {
			return dbSess, nil
		}
	}
	m.mu.RLock()
	if local, ok := m.localSessions[jti]; ok && local != nil {
		sess := cloneSession(local)
		m.mu.RUnlock()
		return sess, nil
	}
	m.mu.RUnlock()

	if m.redis == nil {
		return nil, nil
	}
	res, err := m.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
		return rdb.Get(ctx, sessionActiveRedisKey(jti)).Result()
	})
	if err != nil {
		return nil, nil //nolint:nilerr // best-effort Redis cache lookup; missing or errored cache falls through to fail-closed nil check in VerifySession
	}
	if raw, ok := res.(string); ok && raw != "" {
		var cached domain.OperatorSession
		if json.Unmarshal([]byte(raw), &cached) == nil && cached.ID == jti {
			return &cached, nil
		}
	}
	return nil, nil
}

// DecryptIDTokenHint decrypts the Vault-protected OIDC id_token stored on sess for RP-Initiated Logout.
// Returns "" if unavailable or decryption fails (degrading safely without leaking errors).
func (m *Manager) DecryptIDTokenHint(sess *domain.OperatorSession) string {
	if m == nil || sess == nil || sess.EncryptedIDToken == "" || sess.EncryptedIDTokenDEK == "" {
		return ""
	}
	m.mu.RLock()
	v := m.vault
	m.mu.RUnlock()
	if v == nil {
		return ""
	}
	raw, err := v.DecryptStringWithAAD(sess.EncryptedIDToken, sess.EncryptedIDTokenDEK, operatorSessionIDTokenAAD(sess.OrgID, sess.ID))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(raw)
}

// RevokeSession immediately revokes a session by jti in DB, Redis, and local cache.
func (m *Manager) RevokeSession(ctx context.Context, jti string, expiresAt time.Time) error {
	if m == nil {
		return nil
	}
	jti = strings.TrimSpace(jti)
	if jti == "" {
		return errors.New("session jti is required")
	}
	now := m.currentTime()

	ttl := expiresAt.Sub(now)
	if ttl <= 0 {
		ttl = m.TTL()
	}
	revExp := now.Add(ttl)

	m.mu.Lock()
	m.pruneRevokedLocked(now)
	m.revokedSessions[jti] = revExp
	if local, ok := m.localSessions[jti]; ok && local != nil {
		t := now
		local.RevokedAt = &t
		local.EncryptedIDToken = ""
		local.EncryptedIDTokenDEK = ""
	}
	m.mu.Unlock()

	if m.redis != nil {
		_, _ = m.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
			if err := rdb.Set(ctx, sessionRevokedRedisKey(jti), "1", ttl).Err(); err != nil {
				return nil, err
			}
			return rdb.Del(ctx, sessionActiveRedisKey(jti)).Result()
		})
		m.redis.PublishInvalidation(ctx, storage.InvalidationEvent{
			Type:     errCodeSessionRevoked,
			EntityID: jti,
		})
	}

	if m.repo != nil {
		if err := m.repo.RevokeOperatorSession(ctx, jti, now); err != nil && !errors.Is(err, storage.ErrNotFound) {
			return err
		}
	}
	return nil
}

// RevokeAllUserSessions revokes every active session belonging to userID across DB, Redis, Pub/Sub, and local cache.
func (m *Manager) RevokeAllUserSessions(ctx context.Context, userID string) error {
	if m == nil {
		return nil
	}
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return errors.New("user_id is required")
	}
	now := m.currentTime()
	revExp := now.Add(m.TTL())

	revokedSet, err := m.revokeUserSessionsInRepo(ctx, userID, now)
	if err != nil {
		return err
	}

	m.mu.Lock()
	m.pruneRevokedLocked(now)
	for jti, local := range m.localSessions {
		if local != nil && local.UserID == userID && local.RevokedAt == nil {
			t := now
			local.RevokedAt = &t
			local.EncryptedIDToken = ""
			local.EncryptedIDTokenDEK = ""
			revokedSet[jti] = struct{}{}
		}
	}
	for jti := range revokedSet {
		m.revokedSessions[jti] = revExp
	}
	m.mu.Unlock()

	m.broadcastSessionRevocations(ctx, revokedSet)
	return nil
}

func (m *Manager) revokeUserSessionsInRepo(ctx context.Context, userID string, now time.Time) (map[string]struct{}, error) {
	revokedSet := make(map[string]struct{})
	if listRepo, ok := m.repo.(storage.OperatorSessionRevocationListRepository); ok && listRepo != nil {
		dbJTIs, err := listRepo.RevokeAllUserSessionsReturningIDs(ctx, userID, now)
		if err != nil {
			return nil, err
		}
		for _, jti := range dbJTIs {
			if jti != "" {
				revokedSet[jti] = struct{}{}
			}
		}
		return revokedSet, nil
	}
	if m.repo != nil {
		if err := m.repo.RevokeAllUserSessions(ctx, userID, now); err != nil {
			return nil, err
		}
	}
	return revokedSet, nil
}

func (m *Manager) broadcastSessionRevocations(ctx context.Context, revokedSet map[string]struct{}) {
	if m.redis == nil || len(revokedSet) == 0 {
		return
	}
	for jti := range revokedSet {
		_, _ = m.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
			if err := rdb.Set(ctx, sessionRevokedRedisKey(jti), "1", m.TTL()).Err(); err != nil {
				return nil, err
			}
			return rdb.Del(ctx, sessionActiveRedisKey(jti)).Result()
		})
		m.redis.PublishInvalidation(ctx, storage.InvalidationEvent{
			Type:     errCodeSessionRevoked,
			EntityID: jti,
		})
	}
}

// SetCookie writes the HttpOnly; Secure; SameSite=Lax Control Plane session cookie.
func SetCookie(w http.ResponseWriter, token string, expiresAt time.Time) {
	if w == nil {
		return
	}
	maxAge := max(int(time.Until(expiresAt).Seconds()), 0)
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    token,
		Path:     "/",
		Expires:  expiresAt.UTC(),
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearCookie expires and clears the Control Plane session cookie.
func ClearCookie(w http.ResponseWriter) {
	if w == nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0).UTC(),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

// IsMutatingHTTPMethod reports whether method is a state-changing HTTP method subject to CSRF enforcement.
func IsMutatingHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

// ValidateCSRF checks the X-CSRF-Token header against the session's bound CSRF token.
func ValidateCSRF(r *http.Request, op *domain.OperatorContext) error {
	if r == nil || op == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "invalid_csrf_token",
			Message:    "Missing or invalid X-CSRF-Token header",
		}
	}
	headerToken := strings.TrimSpace(r.Header.Get(CSRFHeaderName))
	if headerToken == "" || op.CSRFToken == "" ||
		subtle.ConstantTimeCompare([]byte(headerToken), []byte(op.CSRFToken)) != 1 {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "invalid_csrf_token",
			Message:    "Missing or invalid X-CSRF-Token header for cookie-authenticated request",
		}
	}
	return nil
}

func cloneSession(s *domain.OperatorSession) *domain.OperatorSession {
	if s == nil {
		return nil
	}
	cp := *s
	if s.RevokedAt != nil {
		t := *s.RevokedAt
		cp.RevokedAt = &t
	}
	return &cp
}

func sessionUnauthorized(code, msg string) *domain.GatewayError {
	return &domain.GatewayError{
		StatusCode: http.StatusUnauthorized,
		Type:       domain.ErrorTypeAuthentication,
		Code:       code,
		Message:    msg,
	}
}
