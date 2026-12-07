package auth

import (
	"context"
	"net/http"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth/rotation"
	"github.com/goroute-ai/ai-gateway-go/internal/auth/session"
	"github.com/goroute-ai/ai-gateway-go/internal/auth/vault"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// Vault subpackage aliases and forwarding constructors.
type (
	// Vault implements AES-256-GCM envelope encryption for Boundary 2 upstream provider credentials.
	Vault = vault.Vault
	// KEKProvider abstracts local environment or external KMS key sources for Vault operations.
	KEKProvider = vault.KEKProvider
	// KEKReplicaHeartbeat records a replica's non-secret KEK fingerprints in Redis.
	KEKReplicaHeartbeat = vault.KEKReplicaHeartbeat
	// KEKStagingReport summarizes whether all live replicas have staged a candidate KEK.
	KEKStagingReport = vault.KEKStagingReport
	// KEKCoordinator coordinates multi-replica Vault KEK staging and promotion.
	KEKCoordinator = vault.KEKCoordinator
)

// BuildVaultAAD constructs canonical AES-256-GCM Additional Authenticated Data.
func BuildVaultAAD(table, column, orgID, recordID string) []byte {
	return vault.BuildVaultAAD(table, column, orgID, recordID)
}

// NewVault creates an AES-256-GCM encryption Vault derived from masterKey.
func NewVault(masterKey string) (*Vault, error) {
	return vault.NewVault(masterKey)
}

// NewVaultWithPreviousKeys initializes a Vault with a primary KEK and optional fallback KEKs.
func NewVaultWithPreviousKeys(masterKey string, previousKeys []string) (*Vault, error) {
	return vault.NewVaultWithPreviousKeys(masterKey, previousKeys)
}

// KeyFingerprint returns a non-secret 16-byte hex SHA-256 prefix identifying a derived KEK.
func KeyFingerprint(kek []byte) string {
	return vault.KeyFingerprint(kek)
}

// NewKEKCoordinator constructs a multi-replica KEK coordinator for v.
func NewKEKCoordinator(replicaID string, v KEKProvider, repo storage.KEKStateRepository, redisFabric *storage.RedisFabric) *KEKCoordinator {
	return vault.NewKEKCoordinator(replicaID, v, repo, redisFabric)
}

// RecordAuthoritativeKEKState persists the newly active KEK fingerprint in storage when supported.
func RecordAuthoritativeKEKState(ctx context.Context, ksRepo storage.KEKStateRepository, activeFP, rotatedBy string) (*domain.KEKState, error) {
	return vault.RecordAuthoritativeKEKState(ctx, ksRepo, activeFP, rotatedBy)
}

// Session subpackage constants, type aliases, and forwarding helpers.
const (
	// SESSION_AUDIENCE is the required JWT audience claim for Control Plane operator sessions.
	SESSION_AUDIENCE = session.Audience //nolint:revive // preserved legacy exported constant name
	// SessionAudience aliases SESSION_AUDIENCE.
	SessionAudience = session.Audience
	// SessionIssuer is the issuer claim for Control Plane operator session JWTs.
	SessionIssuer = session.Issuer
	// SessionCookieName is the HTTP cookie name used to carry Control Plane session JWTs.
	SessionCookieName = session.CookieName
	// CSRFHeaderName is the HTTP header required on mutating cookie-authenticated requests.
	CSRFHeaderName = session.CSRFHeaderName
	// DefaultSessionTTL is the default lifetime for Control Plane operator sessions.
	DefaultSessionTTL = session.DefaultTTL
	// SessionScopeCLIApproval restricts a short-lived SSO session solely to CLI login approval endpoints.
	SessionScopeCLIApproval = session.ScopeCLIApproval
	// DefaultCLIApprovalSessionTTL is the short lifetime for developer CLI-approval-only sessions.
	DefaultCLIApprovalSessionTTL = session.DefaultCLIApprovalTTL
)

type (
	// AudienceClaim supports RFC 7519 `aud` values encoded as either a single string or a string array.
	AudienceClaim = session.AudienceClaim
	// SessionClaims represents the signed payload of a Control Plane operator session JWT.
	SessionClaims = session.Claims
	// IssuedSession holds the signed session token, CSRF token, expiration, and session metadata.
	IssuedSession = session.Issued
	// SessionManager issues, validates, and revokes HS256-signed Control Plane operator sessions.
	SessionManager = session.Manager
)

// DeriveSessionSecret derives a 32-byte HMAC-SHA256 signing key for Control Plane sessions.
func DeriveSessionSecret(sessionSecret, masterEncryptionKey, masterAdminKey string) []byte {
	return session.DeriveSecret(sessionSecret, masterEncryptionKey, masterAdminKey)
}

// NewSessionManager constructs a SessionManager for Control Plane operator sessions.
func NewSessionManager(repo storage.OperatorSessionRepository, redisFabric *storage.RedisFabric, secret []byte, ttl time.Duration) *SessionManager {
	return session.NewManager(repo, redisFabric, secret, ttl)
}

// IsSessionTokenAudience checks if a 3-part JWT carries SessionAudience without trusting its signature yet.
func IsSessionTokenAudience(rawToken string) bool {
	return session.IsTokenAudience(rawToken)
}

// SetSessionCookie writes the HttpOnly; Secure; SameSite=Lax Control Plane session cookie.
func SetSessionCookie(w http.ResponseWriter, token string, expiresAt time.Time) {
	session.SetCookie(w, token, expiresAt)
}

// ClearSessionCookie expires and clears the Control Plane session cookie.
func ClearSessionCookie(w http.ResponseWriter) {
	session.ClearCookie(w)
}

// IsMutatingHTTPMethod reports whether method is a state-changing HTTP method subject to CSRF enforcement.
func IsMutatingHTTPMethod(method string) bool {
	return session.IsMutatingHTTPMethod(method)
}

// ValidateCSRF checks the X-CSRF-Token header against the session's bound CSRF token.
func ValidateCSRF(r *http.Request, op *domain.OperatorContext) error {
	return session.ValidateCSRF(r, op)
}

// Rotation and expiry-alert subpackage constants, type aliases, and forwarding constructors.
const (
	// KeyRotationLockKey is the Redis distributed pod lock key acquired by KeyRotationManager.
	KeyRotationLockKey = rotation.KeyRotationLockKey
	// DefaultKeyRotationPollInterval is the default polling cadence for scheduled key rotation.
	DefaultKeyRotationPollInterval = rotation.DefaultKeyRotationPollInterval
	// DefaultKeyRotationGracePeriod is the default dual-active grace window for automated key rotation.
	DefaultKeyRotationGracePeriod = rotation.DefaultKeyRotationGracePeriod
	// DefaultKeyRotationLockTTL is the Redis pod lock TTL.
	DefaultKeyRotationLockTTL = rotation.DefaultKeyRotationLockTTL
	// DefaultKeyRotationBatchSize is the maximum number of due keys rotated per sweep.
	DefaultKeyRotationBatchSize = rotation.DefaultKeyRotationBatchSize

	// KeyExpiryAlertLockKey is the Redis distributed pod lock key acquired by KeyExpiryAlertManager.
	KeyExpiryAlertLockKey = rotation.KeyExpiryAlertLockKey
	// DefaultKeyExpiryAlertPollInterval is the default sweep cadence for proactive key expiry alerts.
	DefaultKeyExpiryAlertPollInterval = rotation.DefaultKeyExpiryAlertPollInterval
	// DefaultKeyExpiryAlertLockTTL is the distributed Redis lock TTL.
	DefaultKeyExpiryAlertLockTTL = rotation.DefaultKeyExpiryAlertLockTTL
	// DefaultKeyExpiryAlertBatchSize caps the number of expiring keys scanned per sweep.
	DefaultKeyExpiryAlertBatchSize = rotation.DefaultKeyExpiryAlertBatchSize
)

type (
	// RotationDelivery acknowledges durable external receipt of a scheduled replacement credential.
	RotationDelivery = rotation.DeliveryFunc
	// KeyRotatedSecretEvent carries the newly minted raw key for out-of-band in-process delivery.
	KeyRotatedSecretEvent = rotation.KeyRotatedSecretEvent
	// KeySecretSink receives newly minted virtual key secrets from automated rotation sweeps.
	KeySecretSink = rotation.KeySecretSink
	// KeySecretSinkFunc adapts a Go function into a KeySecretSink.
	KeySecretSinkFunc = rotation.KeySecretSinkFunc
	// KeyAutoRotatedWebhookPayload is posted to Organization.LifecycleWebhookURL without raw key material.
	KeyAutoRotatedWebhookPayload = rotation.KeyAutoRotatedWebhookPayload
	// KeyRotationConfig configures the background scheduled key rotation worker.
	KeyRotationConfig = rotation.KeyRotationConfig
	// KeyRotationSweepResult reports the outcome of a single KeyRotationManager sweep.
	KeyRotationSweepResult = rotation.KeyRotationSweepResult
	// KeyRotationManager periodically scans for virtual keys due for scheduled rotation.
	KeyRotationManager = rotation.KeyRotationManager
	// KeyRotationStore is the narrow storage contract required by KeyRotationManager.
	KeyRotationStore = rotation.KeyRotationStore

	// KeyExpiryAlertStore is the narrow storage contract required by KeyExpiryAlertManager.
	KeyExpiryAlertStore = rotation.KeyExpiryAlertStore
	// KeyExpiryAlertConfig configures KeyExpiryAlertManager.
	KeyExpiryAlertConfig = rotation.KeyExpiryAlertConfig
	// KeyExpiryAlertSweepResult summarizes a single expiry-alert scan cycle.
	KeyExpiryAlertSweepResult = rotation.KeyExpiryAlertSweepResult
	// KeyExpiryAlertPayload is posted to Organization.LifecycleWebhookURL for expiring keys.
	KeyExpiryAlertPayload = rotation.KeyExpiryAlertPayload
	// KeyExpiryAlertManager periodically scans for active virtual keys approaching expiration.
	KeyExpiryAlertManager = rotation.KeyExpiryAlertManager
)

// ManagementAllowedEndpoints returns a defensive copy of route patterns permitted for management keys.
func ManagementAllowedEndpoints() []string {
	return rotation.ManagementAllowedEndpoints()
}

// ReadOnlyAllowedEndpoints returns a defensive copy of route patterns permitted for read-only keys.
func ReadOnlyAllowedEndpoints() []string {
	return rotation.ReadOnlyAllowedEndpoints()
}

// NormalizeKeyType canonicalizes a VirtualKey key_type, defaulting empty values to "default".
func NormalizeKeyType(kt domain.KeyType) domain.KeyType {
	return rotation.NormalizeKeyType(kt)
}

// IsValidKeyType reports whether kt is empty or one of the supported key_type presets.
func IsValidKeyType(kt domain.KeyType) bool {
	return rotation.IsValidKeyType(kt)
}

// PreviewKeyTypePreset returns a copy of vk with its key_type preset applied without mutating vk.
func PreviewKeyTypePreset(vk *domain.VirtualKey) domain.VirtualKey {
	return rotation.PreviewKeyTypePreset(vk)
}

// ApplyKeyTypePreset applies the capability preset for vk.KeyType to vk.
func ApplyKeyTypePreset(vk *domain.VirtualKey) {
	rotation.ApplyKeyTypePreset(vk)
}

// NewKeyRotationManager constructs a KeyRotationManager backed by authSvc.
func NewKeyRotationManager(authSvc *Service, repo KeyRotationStore, redisFabric *storage.RedisFabric, cfg KeyRotationConfig) *KeyRotationManager {
	if repo == nil && authSvc != nil {
		repo = authSvc.Repo()
	}
	return rotation.NewKeyRotationManager(authSvc, repo, redisFabric, cfg)
}

// NewKeyExpiryAlertManager constructs a KeyExpiryAlertManager with SSRF-guarded outbound HTTP.
func NewKeyExpiryAlertManager(repo KeyExpiryAlertStore, redisFabric *storage.RedisFabric, cfg KeyExpiryAlertConfig) *KeyExpiryAlertManager {
	return rotation.NewKeyExpiryAlertManager(repo, redisFabric, cfg)
}
