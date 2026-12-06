package rotation

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/auth/vault"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
)

const (
	// KeyRotationLockKey is the Redis distributed pod lock key acquired by KeyRotationManager.
	KeyRotationLockKey = "gw:lock:key_rotation"

	// DefaultKeyRotationPollInterval is the default polling cadence for scheduled key rotation.
	DefaultKeyRotationPollInterval = 1 * time.Minute

	// DefaultKeyRotationGracePeriod is the default dual-active grace window for automated key rotation.
	DefaultKeyRotationGracePeriod = 24 * time.Hour

	// DefaultKeyRotationLockTTL is the Redis pod lock TTL (55s = 55000ms).
	DefaultKeyRotationLockTTL = 55 * time.Second

	// DefaultKeyRotationBatchSize is the maximum number of due keys rotated per sweep.
	DefaultKeyRotationBatchSize = 100
)

var managementAllowedEndpoints = []string{
	"/admin/v1/*",
}

var readOnlyAllowedEndpoints = []string{
	"/v1/models",
	"/models",
	"/v1/key/info",
	"/v1/files",
	"/v1/files/*",
	"/files",
	"/files/*",
	"/v1/batches",
	"/v1/batches/*",
	"/batches",
	"/batches/*",
	"/v1/goroute/mcp/registry",
	"/mcp-rest/tools/list",
	"/admin/v1/*",
}

// ManagementAllowedEndpoints returns a defensive copy of the route patterns permitted
// for management virtual keys (strictly Control Plane routes).
func ManagementAllowedEndpoints() []string {
	return slices.Clone(managementAllowedEndpoints)
}

// ReadOnlyAllowedEndpoints returns a defensive copy of the route patterns permitted
// for read-only virtual keys (GET/info routes on Data Plane and Control Plane).
func ReadOnlyAllowedEndpoints() []string {
	return slices.Clone(readOnlyAllowedEndpoints)
}

var releaseKeyRotationLockScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("DEL", KEYS[1])
end
return 0
`)

// NormalizeKeyType canonicalizes a VirtualKey key_type, defaulting empty values to "default".
func NormalizeKeyType(kt domain.KeyType) domain.KeyType {
	norm := domain.KeyType(strings.ToLower(strings.TrimSpace(string(kt))))
	if norm == "" {
		return domain.KeyTypeDefault
	}
	return norm
}

// IsValidKeyType reports whether kt is empty or one of the supported key_type presets.
func IsValidKeyType(kt domain.KeyType) bool {
	switch NormalizeKeyType(kt) {
	case domain.KeyTypeDefault,
		domain.KeyTypeLLMAPI,
		domain.KeyTypeManagement,
		domain.KeyTypeReadOnly,
		domain.KeyTypeServiceAccount:
		return true
	default:
		return false
	}
}

// PreviewKeyTypePreset returns a copy of vk with its key_type preset applied without mutating vk.
// Callers use this before authorization checks so privilege ceilings evaluate the effective post-preset key.
func PreviewKeyTypePreset(vk *domain.VirtualKey) domain.VirtualKey {
	if vk == nil {
		return domain.VirtualKey{}
	}
	cp := *vk
	if vk.AllowedEndpoints != nil {
		cp.AllowedEndpoints = append([]string{}, vk.AllowedEndpoints...)
	}
	ApplyKeyTypePreset(&cp)
	return cp
}

// ApplyKeyTypePreset applies the capability preset for vk.KeyType to vk's AllowedEndpoints, Role, and UserID.
// Supported presets:
//   - llm_api: data-plane inference routes (domain.DefaultAllowedEndpoints) and non-admin role
//   - management: /admin/v1/* Control Plane routes and operator role (default org_admin)
//   - read_only: GET/info routes + viewer/org_viewer role
//   - service_account: RoleServiceAccount with UserID cleared
//   - default: preserves caller-supplied role and endpoints
//
// An explicit non-nil empty AllowedEndpoints slice ([]string{}) is preserved as Deny All rather than
// widened to a preset default.
func ApplyKeyTypePreset(vk *domain.VirtualKey) {
	if vk == nil {
		return
	}
	vk.KeyType = NormalizeKeyType(vk.KeyType)

	switch vk.KeyType {
	case domain.KeyTypeLLMAPI:
		applyLLMAPIKeyPreset(vk)
	case domain.KeyTypeManagement:
		applyManagementKeyPreset(vk)
	case domain.KeyTypeReadOnly:
		applyReadOnlyKeyPreset(vk)
	case domain.KeyTypeServiceAccount:
		vk.Role = domain.RoleServiceAccount
		vk.UserID = ""
	case domain.KeyTypeDefault:
		// Default preset preserves existing backward-compatible behavior.
	}
}

func applyLLMAPIKeyPreset(vk *domain.VirtualKey) {
	if vk.AllowedEndpoints == nil || hasWildcardOrAdminEndpoint(vk.AllowedEndpoints) {
		vk.AllowedEndpoints = append([]string(nil), domain.DefaultAllowedEndpoints...)
	}
	if vk.Role == "" || isControlPlaneOperatorRole(vk.Role) {
		vk.Role = domain.RoleServiceAccount
	}
}

func applyManagementKeyPreset(vk *domain.VirtualKey) {
	if vk.AllowedEndpoints == nil || hasNonAdminEndpoint(vk.AllowedEndpoints) {
		vk.AllowedEndpoints = ManagementAllowedEndpoints()
	}
	if vk.Role == "" || !isControlPlaneOperatorRole(vk.Role) {
		vk.Role = domain.RoleOrgAdmin
	}
}

func applyReadOnlyKeyPreset(vk *domain.VirtualKey) {
	if vk.AllowedEndpoints == nil || hasNonReadOnlyEndpoint(vk.AllowedEndpoints) {
		vk.AllowedEndpoints = ReadOnlyAllowedEndpoints()
	}
	if vk.Role != domain.RoleViewer && vk.Role != domain.RoleOrgViewer {
		vk.Role = domain.RoleOrgViewer
	}
}

func isControlPlaneOperatorRole(role domain.Role) bool {
	switch role {
	case domain.RolePlatformAdmin, domain.RoleOrgAdmin, domain.RoleOrgViewer, domain.RoleTeamAdmin:
		return true
	default:
		return false
	}
}

func hasWildcardOrAdminEndpoint(endpoints []string) bool {
	for _, ep := range endpoints {
		trimmed := strings.TrimSpace(ep)
		if trimmed == "*" || strings.HasPrefix(trimmed, "/admin") {
			return true
		}
	}
	return false
}

func hasNonAdminEndpoint(endpoints []string) bool {
	for _, ep := range endpoints {
		trimmed := strings.TrimSpace(ep)
		isAdmin := strings.HasPrefix(trimmed, "/admin/v1/") || trimmed == "/admin/v1"
		isSelf := strings.HasPrefix(trimmed, "/v1/self/") || trimmed == "/v1/self"
		if trimmed == "*" || (!isAdmin && !isSelf) {
			return true
		}
	}
	return false
}

func hasNonReadOnlyEndpoint(endpoints []string) bool {
	for _, ep := range endpoints {
		trimmed := strings.TrimSpace(ep)
		if trimmed == "" || trimmed == "*" || !isAllowedReadOnlyPattern(trimmed) {
			return true
		}
	}
	return false
}

func isAllowedReadOnlyPattern(pattern string) bool {
	for _, allowed := range readOnlyAllowedEndpoints {
		if pattern == allowed {
			return true
		}
		if prefix, ok := strings.CutSuffix(allowed, "*"); ok {
			if strings.HasPrefix(pattern, prefix) {
				return true
			}
		}
	}
	return false
}

// StagedDeliveryFunc delivers a staged replacement virtual key before committing the hash swap.
type StagedDeliveryFunc func(ctx context.Context, event KeyRotatedSecretEvent) error

// VirtualKeyStore is the narrow storage contract required by RotateVirtualKeyWithGraceAt.
type VirtualKeyStore interface {
	GetVirtualKeyByID(ctx context.Context, id string) (*domain.VirtualKey, error)
	UpdateVirtualKey(ctx context.Context, vk *domain.VirtualKey) error
}

// RotateVirtualKeyWithGraceAt rotates virtual key id at timestamp now, optionally recording the
// previous hash for gracePeriod and staging encrypted replacement material via v before calling deliver.
func RotateVirtualKeyWithGraceAt(
	ctx context.Context,
	repo VirtualKeyStore,
	v *vault.Vault,
	invalidateKeyHash func(context.Context, string),
	id string,
	gracePeriod time.Duration,
	now time.Time,
	deliver StagedDeliveryFunc,
) (*domain.VirtualKey, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("virtual key id is required")
	}
	if gracePeriod < 0 {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_grace_period",
			Message:    "grace_period_seconds cannot be negative",
		}
	}

	existing, err := repo.GetVirtualKeyByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if existing == nil || !existing.IsActive || existing.RevokedAt != nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusConflict,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "key_revoked",
			Message:    "Cannot rotate a revoked or inactive virtual key; unblock the key explicitly first",
		}
	}

	now = now.UTC()
	nextRotationPtr, revokeAtPtr := computeRotationTimestamps(existing, gracePeriod, now)

	existing, rawKey, nextPrefix, nextHash, err := prepareReplacementKey(ctx, repo, v, existing, now, nextRotationPtr, revokeAtPtr, deliver)
	if err != nil {
		return nil, err
	}

	return commitRotatedVirtualKey(ctx, repo, invalidateKeyHash, existing, rawKey, nextPrefix, nextHash, now, nextRotationPtr, revokeAtPtr)
}

func computeRotationTimestamps(existing *domain.VirtualKey, gracePeriod time.Duration, now time.Time) (nextRotationPtr, revokeAtPtr *time.Time) {
	if existing.RotationIntervalSec > 0 {
		nextRotation := now.Add(time.Duration(existing.RotationIntervalSec) * time.Second)
		nextRotationPtr = &nextRotation
	}
	if gracePeriod > 0 {
		revAt := now.Add(gracePeriod).UTC()
		revokeAtPtr = &revAt
	}
	return nextRotationPtr, revokeAtPtr
}

func prepareReplacementKey(
	ctx context.Context,
	repo VirtualKeyStore,
	v *vault.Vault,
	existing *domain.VirtualKey,
	now time.Time,
	nextRotationPtr, revokeAtPtr *time.Time,
	deliver StagedDeliveryFunc,
) (*domain.VirtualKey, string, string, string, error) {
	if deliver == nil {
		rawKey, nextPrefix, nextHash, err := generateVirtualKeyMaterial()
		return existing, rawKey, nextPrefix, nextHash, err
	}
	if v == nil {
		return nil, "", "", "", errors.New("vault is required to stage scheduled virtual key rotation")
	}
	stagedAAD := vault.BuildVaultAAD("virtual_keys", "staged_encrypted_raw_key", existing.OrgID, existing.ID)
	existing, rawKey, nextPrefix, nextHash, err := loadOrStageReplacementKey(ctx, repo, v, existing, stagedAAD, now)
	if err != nil {
		return nil, "", "", "", err
	}

	ev := KeyRotatedSecretEvent{
		OrgID:                 existing.OrgID,
		TeamID:                existing.TeamID,
		UserID:                existing.UserID,
		VirtualKeyID:          existing.ID,
		Name:                  existing.Name,
		KeyPrefix:             nextPrefix,
		PreviousKeyPrefix:     existing.KeyPrefix,
		RawKey:                rawKey,
		DeprecatedKeyRevokeAt: revokeAtPtr,
		NextRotationAt:        nextRotationPtr,
		RotatedAt:             now,
	}
	if err := deliver(ctx, ev); err != nil {
		return nil, "", "", "", fmt.Errorf("deliver replacement credential: %w", err)
	}
	return existing, rawKey, nextPrefix, nextHash, nil
}

func loadOrStageReplacementKey(
	ctx context.Context,
	repo VirtualKeyStore,
	v *vault.Vault,
	existing *domain.VirtualKey,
	stagedAAD []byte,
	now time.Time,
) (*domain.VirtualKey, string, string, string, error) {
	if existing.StagedKeyHash != "" && existing.StagedEncryptedRawKey != "" && existing.StagedKeyDEK != "" {
		rawKey, err := v.DecryptStringWithAAD(existing.StagedEncryptedRawKey, existing.StagedKeyDEK, stagedAAD)
		if err != nil {
			return nil, "", "", "", fmt.Errorf("decrypt staged virtual key replacement: %w", err)
		}
		if hashVirtualKey(rawKey) != existing.StagedKeyHash {
			return nil, "", "", "", errors.New("staged virtual key replacement failed integrity verification")
		}
		return existing, rawKey, existing.StagedKeyPrefix, existing.StagedKeyHash, nil
	}
	rawKey, nextPrefix, nextHash, err := generateVirtualKeyMaterial()
	if err != nil {
		return nil, "", "", "", err
	}
	encRaw, dekHex, encErr := v.EncryptStringWithAAD(rawKey, stagedAAD)
	if encErr != nil {
		return nil, "", "", "", fmt.Errorf("encrypt staged virtual key replacement: %w", encErr)
	}
	staged := *existing
	staged.StagedKeyHash = nextHash
	staged.StagedKeyPrefix = nextPrefix
	staged.StagedEncryptedRawKey = encRaw
	staged.StagedKeyDEK = dekHex
	stagedAt := now
	staged.StagedCreatedAt = &stagedAt
	if err := repo.UpdateVirtualKey(ctx, &staged); err != nil {
		return nil, "", "", "", fmt.Errorf("persist staged virtual key replacement: %w", err)
	}
	return &staged, rawKey, nextPrefix, nextHash, nil
}

func commitRotatedVirtualKey(
	ctx context.Context,
	repo VirtualKeyStore,
	invalidateKeyHash func(context.Context, string),
	existing *domain.VirtualKey,
	rawKey, nextPrefix, nextHash string,
	now time.Time,
	nextRotationPtr, revokeAtPtr *time.Time,
) (*domain.VirtualKey, error) {
	oldHash := existing.KeyHash
	rotated := *existing
	rotated.KeyPrefix = nextPrefix
	rotated.KeyHash = nextHash
	rotated.StagedKeyHash = ""
	rotated.StagedKeyPrefix = ""
	rotated.StagedEncryptedRawKey = ""
	rotated.StagedKeyDEK = ""
	rotated.StagedCreatedAt = nil
	rotated.IsActive = true
	if nextRotationPtr != nil {
		rotated.KeyRotationAt = nextRotationPtr
	}

	// Store deprecated hash BEFORE swapping the primary hash so concurrent callers
	// never observe a transient 401 window during zero-downtime grace rotation.
	if revokeAtPtr != nil && oldHash != "" {
		rotRepo, ok := repo.(storage.KeyRotationRepository)
		if !ok || rotRepo == nil {
			return nil, errors.New("repository does not support deprecated key grace periods")
		}
		if err := rotRepo.AddDeprecatedVirtualKeyHash(ctx, oldHash, existing.ID, *revokeAtPtr); err != nil {
			return nil, fmt.Errorf("record deprecated virtual key hash: %w", err)
		}
	}

	if err := repo.UpdateVirtualKey(ctx, &rotated); err != nil {
		return nil, err
	}
	if govRepo, ok := repo.(storage.KeyGovernanceRepository); ok && govRepo != nil {
		_ = govRepo.MarkVirtualKeyRotated(ctx, rotated.ID, now)
	}
	rotated.LastRotatedAt = &now
	rotated.RotationCount = existing.RotationCount + 1
	if oldHash != "" && invalidateKeyHash != nil {
		invalidateKeyHash(ctx, oldHash)
	}
	rotated.RawKey = rawKey
	return &rotated, nil
}

func hashVirtualKey(rawKey string) string {
	sum := sha256.Sum256([]byte(rawKey))
	return hex.EncodeToString(sum[:])
}

func generateVirtualKeyMaterial() (rawKey, prefix, hash string, err error) {
	randBytes := make([]byte, 22)
	if _, err := rand.Read(randBytes); err != nil {
		return "", "", "", fmt.Errorf("generate random key bytes: %w", err)
	}
	randHex := hex.EncodeToString(randBytes)
	shortID := randHex[:8]
	secretPart := randHex[8:]
	rawKey = fmt.Sprintf("sk-gw-%s-%s", shortID, secretPart)
	prefix = "sk-gw-" + shortID
	hash = hashVirtualKey(rawKey)
	return rawKey, prefix, hash, nil
}

// DeliveryFunc acknowledges durable external receipt of a scheduled replacement credential.
type DeliveryFunc func(ctx context.Context, orgID, keyID, replacement string) error

// KeyRotatedSecretEvent carries the newly minted raw key for out-of-band in-process delivery
// to a secret manager without logging or sending plaintext keys in webhooks or audit trails.
type KeyRotatedSecretEvent struct {
	OrgID                 string     `json:"org_id"`
	TeamID                string     `json:"team_id,omitempty"`
	UserID                string     `json:"user_id,omitempty"`
	VirtualKeyID          string     `json:"virtual_key_id"`
	Name                  string     `json:"name"`
	KeyPrefix             string     `json:"key_prefix"`
	PreviousKeyPrefix     string     `json:"previous_key_prefix,omitempty"`
	RawKey                string     `json:"raw_key"`
	DeprecatedKeyRevokeAt *time.Time `json:"deprecated_key_revoke_at,omitempty"`
	NextRotationAt        *time.Time `json:"next_rotation_at,omitempty"`
	RotatedAt             time.Time  `json:"rotated_at"`
}

// KeySecretSink receives newly minted virtual key secrets from automated rotation sweeps
// so embedders can push rotated credentials into external vaults (e.g., Secrets Manager, Vault).
type KeySecretSink interface {
	DeliverRotatedSecret(ctx context.Context, event KeyRotatedSecretEvent) error
}

// KeySecretSinkFunc adapts a Go function into a KeySecretSink.
type KeySecretSinkFunc func(ctx context.Context, event KeyRotatedSecretEvent) error

// DeliverRotatedSecret invokes f(ctx, event).
func (f KeySecretSinkFunc) DeliverRotatedSecret(ctx context.Context, event KeyRotatedSecretEvent) error {
	return f(ctx, event)
}

// KeyAutoRotatedWebhookPayload is posted to Organization.LifecycleWebhookURL without raw key material.
type KeyAutoRotatedWebhookPayload struct {
	Event                 string     `json:"event"`
	OrgID                 string     `json:"org_id"`
	VirtualKeyID          string     `json:"virtual_key_id"`
	Name                  string     `json:"name"`
	KeyPrefix             string     `json:"key_prefix"`
	PreviousKeyPrefix     string     `json:"previous_key_prefix,omitempty"`
	GracePeriodSeconds    int64      `json:"grace_period_seconds"`
	DeprecatedKeyRevokeAt *time.Time `json:"deprecated_key_revoke_at,omitempty"`
	NextRotationAt        *time.Time `json:"next_rotation_at,omitempty"`
	Timestamp             time.Time  `json:"timestamp"`
}

// KeyRotator abstracts the virtual-key rotation operations invoked by KeyRotationManager.
type KeyRotator interface {
	RotateVirtualKeyWithGraceAt(ctx context.Context, id string, gracePeriod time.Duration, now time.Time, deliver StagedDeliveryFunc) (*domain.VirtualKey, error)
	HasVault() bool
	Now() time.Time
}

// KeyRotationConfig configures the background scheduled key rotation worker.
type KeyRotationConfig struct {
	Deliver            DeliveryFunc
	PollInterval       time.Duration
	GracePeriod        time.Duration
	DisableGracePeriod bool
	LockTTL            time.Duration
	BatchSize          int
	PodID              string
	NetworkPolicy      *network.Policy
	HTTPClient         *http.Client
	SecretSink         KeySecretSink
	Now                func() time.Time
}

// KeyRotationSweepResult reports the outcome of a single KeyRotationManager sweep.
type KeyRotationSweepResult struct {
	LockAcquired  bool
	PurgedHashes  int64
	RotatedKeys   int
	RotatedKeyIDs []string
	WebhooksSent  int
	Errors        int
}

// KeyRotationManager periodically scans for virtual keys due for scheduled rotation
// (`key_rotation_at <= now`), rotates them with a configurable dual-active grace period
// under a Redis distributed pod lock (`SET gw:lock:key_rotation <podID> NX PX 55000` + Lua release),
// records audit logs, dispatches SSRF-checked webhooks, delivers new secrets to KeySecretSink, and purges expired deprecated key hashes.
type KeyRotationManager struct {
	deliver      DeliveryFunc
	rotator      KeyRotator
	repo         KeyRotationStore
	redis        *storage.RedisFabric
	pollInterval time.Duration
	gracePeriod  time.Duration
	lockTTL      time.Duration
	batchSize    int
	podID        string
	netPolicy    *network.Policy
	httpClient   *http.Client
	secretSink   KeySecretSink
	nowFn        func() time.Time

	mu                    sync.Mutex
	running               bool
	cancel                context.CancelFunc
	done                  chan struct{}
	deliveriesTotal       atomic.Uint64
	deliveryFailuresTotal atomic.Uint64
}

// DeliveryStats returns cumulative succeeded and failed replacement credential deliveries.
func (m *KeyRotationManager) DeliveryStats() (deliveries, failures uint64) {
	if m == nil {
		return 0, 0
	}
	return m.deliveriesTotal.Load(), m.deliveryFailuresTotal.Load()
}

// NewKeyRotationManager constructs a KeyRotationManager with safe production defaults.
func NewKeyRotationManager(rotator KeyRotator, repo KeyRotationStore, redisFabric *storage.RedisFabric, cfg KeyRotationConfig) *KeyRotationManager {
	pollInterval := cfg.PollInterval
	if pollInterval <= 0 {
		pollInterval = DefaultKeyRotationPollInterval
	}
	gracePeriod := cfg.GracePeriod
	if cfg.DisableGracePeriod {
		gracePeriod = 0
	} else if gracePeriod <= 0 {
		gracePeriod = DefaultKeyRotationGracePeriod
	}
	lockTTL := cfg.LockTTL
	if lockTTL <= 0 {
		lockTTL = DefaultKeyRotationLockTTL
	}
	batchSize := cfg.BatchSize
	if batchSize <= 0 {
		batchSize = DefaultKeyRotationBatchSize
	}
	podID := resolveKeyRotationPodID(cfg.PodID)
	nowFn := cfg.Now
	if nowFn == nil {
		if rotator != nil {
			nowFn = rotator.Now
		} else {
			nowFn = func() time.Time { return time.Now().UTC() }
		}
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = network.NewNoRedirectHTTPClient(cfg.NetworkPolicy)
	}
	return &KeyRotationManager{
		deliver:      cfg.Deliver,
		rotator:      rotator,
		repo:         repo,
		redis:        redisFabric,
		pollInterval: pollInterval,
		gracePeriod:  gracePeriod,
		lockTTL:      lockTTL,
		batchSize:    batchSize,
		podID:        podID,
		netPolicy:    cfg.NetworkPolicy,
		httpClient:   httpClient,
		secretSink:   cfg.SecretSink,
		nowFn:        nowFn,
	}
}

func resolveKeyRotationPodID(configured string) string {
	podID := strings.TrimSpace(configured)
	if podID != "" {
		return podID
	}
	for _, envKey := range []string{"GATEWAY_REPLICA_ID", "POD_NAME"} {
		if envVal := strings.TrimSpace(os.Getenv(envKey)); envVal != "" {
			return envVal
		}
	}
	if host, _ := os.Hostname(); host != "" {
		return host
	}
	return uuid.NewString()
}

// SetSecretSink updates the in-process KeySecretSink notified whenever automated rotation mints a new key.
func (m *KeyRotationManager) SetSecretSink(sink KeySecretSink) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.secretSink = sink
	m.mu.Unlock()
}

func (m *KeyRotationManager) currentSecretSink() KeySecretSink {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	sink := m.secretSink
	m.mu.Unlock()
	return sink
}

// PodID returns this manager's unique distributed lock owner identifier.
func (m *KeyRotationManager) PodID() string {
	if m == nil {
		return ""
	}
	return m.podID
}

// Start launches the background rotation and expired-hash cleanup loop.
func (m *KeyRotationManager) Start(ctx context.Context) {
	if m == nil {
		return
	}
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.done = make(chan struct{})
	m.running = true
	done := m.done
	m.mu.Unlock()

	go func() {
		defer close(done)
		ticker := time.NewTicker(m.pollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				_, _ = m.RunOnce(runCtx)
			}
		}
	}()
}

// Stop stops the background worker and waits for its goroutine to exit cleanly.
func (m *KeyRotationManager) Stop() {
	if m == nil {
		return
	}
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return
	}
	cancel := m.cancel
	done := m.done
	m.cancel = nil
	m.running = false
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// RunOnce executes a single lock-guarded rotation and expired-hash purge sweep.
func (m *KeyRotationManager) RunOnce(ctx context.Context) (KeyRotationSweepResult, error) {
	var result KeyRotationSweepResult
	if m == nil || m.rotator == nil || m.repo == nil {
		return result, nil
	}

	acquired, err := m.acquireLock(ctx)
	if err != nil {
		slog.WarnContext(ctx, "Failed to acquire key rotation pod lock",
			slog.String("component", "key_rotation"),
			slog.String("pod_id", m.podID),
			slog.String("error", err.Error()),
		)
		return result, err
	}
	if !acquired {
		return result, nil
	}
	result.LockAcquired = true
	defer m.releaseLock(context.WithoutCancel(ctx))

	rotRepo, ok := m.repo.(storage.KeyRotationRepository)
	if !ok || rotRepo == nil {
		return result, nil
	}

	now := m.nowFn().UTC()
	m.purgeExpiredDeprecatedHashes(ctx, rotRepo, now, &result)

	if m.deliver == nil && m.currentSecretSink() == nil {
		return result, nil
	}

	dueKeys, err := rotRepo.ListVirtualKeysDueForRotation(ctx, now, m.batchSize)
	if err != nil {
		slog.WarnContext(ctx, "Failed to list virtual keys due for rotation",
			slog.String("component", "key_rotation"),
			slog.String("error", err.Error()),
		)
		result.Errors++
		return result, err
	}

	for _, vk := range dueKeys {
		m.rotateDueVirtualKey(ctx, vk, now, &result)
	}
	return result, nil
}

func (m *KeyRotationManager) purgeExpiredDeprecatedHashes(ctx context.Context, rotRepo storage.KeyRotationRepository, now time.Time, result *KeyRotationSweepResult) {
	purged, err := rotRepo.DeleteExpiredDeprecatedVirtualKeyHashes(ctx, now)
	if err != nil {
		slog.WarnContext(ctx, "Failed to purge expired deprecated virtual key hashes",
			slog.String("component", "key_rotation"),
			slog.String("error", err.Error()),
		)
		result.Errors++
		return
	}
	result.PurgedHashes = purged
}

func (m *KeyRotationManager) rotateDueVirtualKey(ctx context.Context, vk *domain.VirtualKey, now time.Time, result *KeyRotationSweepResult) {
	if !isDueForScheduledRotation(vk, now) {
		return
	}
	alreadyStaged := vk.StagedKeyHash != "" && vk.StagedEncryptedRawKey != "" && vk.StagedKeyDEK != ""
	activeSink := m.currentSecretSink()
	usePreCommit := m.deliver != nil || (activeSink != nil && m.rotator.HasVault())
	deliverFn := m.buildPreCommitDelivery(usePreCommit, activeSink)

	rotated, rotErr := m.rotator.RotateVirtualKeyWithGraceAt(ctx, vk.ID, m.gracePeriod, now, deliverFn)
	if rotErr != nil {
		m.handleRotationFailure(ctx, vk, alreadyStaged, rotErr, result)
		return
	}

	revokeAtPtr := m.recordAutoRotationAudit(ctx, vk, rotated, now)
	if !usePreCommit && activeSink != nil && rotated.RawKey != "" {
		m.deliverPostCommitSecret(ctx, activeSink, vk, rotated, revokeAtPtr, now, result)
	}
	m.dispatchAutoRotationWebhook(ctx, vk, rotated, revokeAtPtr, now, result)

	result.RotatedKeys++
	result.RotatedKeyIDs = append(result.RotatedKeyIDs, rotated.ID)
}

func isDueForScheduledRotation(vk *domain.VirtualKey, now time.Time) bool {
	if vk == nil || !vk.IsActive || vk.RevokedAt != nil || vk.RotationIntervalSec <= 0 || vk.KeyRotationAt == nil {
		return false
	}
	return !vk.KeyRotationAt.UTC().After(now)
}

func (m *KeyRotationManager) buildPreCommitDelivery(usePreCommit bool, activeSink KeySecretSink) StagedDeliveryFunc {
	if !usePreCommit {
		return nil
	}
	return func(dCtx context.Context, ev KeyRotatedSecretEvent) error {
		if m.deliver != nil {
			if err := m.deliver(dCtx, ev.OrgID, ev.VirtualKeyID, ev.RawKey); err != nil {
				m.deliveryFailuresTotal.Add(1)
				return err
			}
		}
		if activeSink != nil {
			if err := activeSink.DeliverRotatedSecret(dCtx, ev); err != nil {
				m.deliveryFailuresTotal.Add(1)
				return err
			}
		}
		m.deliveriesTotal.Add(1)
		return nil
	}
}

func (m *KeyRotationManager) handleRotationFailure(ctx context.Context, vk *domain.VirtualKey, alreadyStaged bool, rotErr error, result *KeyRotationSweepResult) {
	if gwErr, ok := errors.AsType[*domain.GatewayError](rotErr); ok && gwErr.Code == "key_revoked" {
		slog.InfoContext(ctx, "Skipping scheduled rotation for concurrently revoked virtual key",
			slog.String("component", "key_rotation"),
			slog.String("virtual_key_id", vk.ID),
			slog.String("org_id", vk.OrgID),
		)
		return
	}
	slog.WarnContext(ctx, "Scheduled virtual key auto-rotation failed",
		slog.String("component", "key_rotation"),
		slog.String("virtual_key_id", vk.ID),
		slog.String("org_id", vk.OrgID),
		slog.String("error", rotErr.Error()),
	)
	// Record one sanitized failure event on initial staging so prolonged outages do not flood audit_logs.
	if !alreadyStaged {
		recordRotationAudit(ctx, m.repo, &domain.AuditLog{
			OrgID:      vk.OrgID,
			ActorID:    "key-rotation-worker",
			Action:     "virtual_key.auto_rotation_failed",
			Resource:   "virtual_key",
			ResourceID: vk.ID,
			Details: map[string]any{
				"key_prefix": vk.KeyPrefix,
				"name":       vk.Name,
				"staged":     true,
				"pod_id":     m.podID,
				"error":      rotErr.Error(),
			},
		})
	}
	result.Errors++
}

func (m *KeyRotationManager) recordAutoRotationAudit(ctx context.Context, vk, rotated *domain.VirtualKey, now time.Time) *time.Time {
	details := map[string]any{
		"key_prefix":            rotated.KeyPrefix,
		"previous_key_prefix":   vk.KeyPrefix,
		"name":                  rotated.Name,
		"rotation_interval_sec": rotated.RotationIntervalSec,
		"grace_period_seconds":  int64(m.gracePeriod / time.Second),
		"automated":             true,
		"pod_id":                m.podID,
	}
	if rotated.KeyRotationAt != nil {
		details["next_rotation_at"] = rotated.KeyRotationAt.UTC().Format(time.RFC3339)
	}
	var revokeAtPtr *time.Time
	if m.gracePeriod > 0 {
		revAt := now.Add(m.gracePeriod).UTC()
		revokeAtPtr = &revAt
		details["deprecated_key_revoke_at"] = revAt.Format(time.RFC3339)
	}
	recordRotationAudit(ctx, m.repo, &domain.AuditLog{
		OrgID:      rotated.OrgID,
		ActorID:    "key-rotation-worker",
		Action:     "virtual_key.auto_rotated",
		Resource:   "virtual_key",
		ResourceID: rotated.ID,
		Details:    details,
	})
	return revokeAtPtr
}

func (m *KeyRotationManager) deliverPostCommitSecret(
	ctx context.Context,
	activeSink KeySecretSink,
	vk, rotated *domain.VirtualKey,
	revokeAtPtr *time.Time,
	now time.Time,
	result *KeyRotationSweepResult,
) {
	sinkErr := activeSink.DeliverRotatedSecret(ctx, KeyRotatedSecretEvent{
		OrgID:                 rotated.OrgID,
		TeamID:                rotated.TeamID,
		UserID:                rotated.UserID,
		VirtualKeyID:          rotated.ID,
		Name:                  rotated.Name,
		KeyPrefix:             rotated.KeyPrefix,
		PreviousKeyPrefix:     vk.KeyPrefix,
		RawKey:                rotated.RawKey,
		DeprecatedKeyRevokeAt: revokeAtPtr,
		NextRotationAt:        rotated.KeyRotationAt,
		RotatedAt:             now,
	})
	if sinkErr != nil {
		m.deliveryFailuresTotal.Add(1)
		slog.WarnContext(ctx, "Failed to deliver rotated key secret to sink",
			slog.String("component", "key_rotation"),
			slog.String("org_id", rotated.OrgID),
			slog.String("virtual_key_id", rotated.ID),
			slog.String("error", sinkErr.Error()),
		)
		result.Errors++
		return
	}
	m.deliveriesTotal.Add(1)
}

func (m *KeyRotationManager) dispatchAutoRotationWebhook(
	ctx context.Context,
	vk, rotated *domain.VirtualKey,
	revokeAtPtr *time.Time,
	now time.Time,
	result *KeyRotationSweepResult,
) {
	org, orgErr := m.repo.GetOrganization(ctx, rotated.OrgID)
	if orgErr != nil || org == nil || !org.IsActive {
		return
	}
	webhookURL := strings.TrimSpace(org.LifecycleWebhookURL)
	if webhookURL == "" {
		return
	}
	sendErr := dispatchLifecycleWebhook(ctx, m.httpClient, m.netPolicy, webhookURL, KeyAutoRotatedWebhookPayload{
		Event:                 "virtual_key.auto_rotated",
		OrgID:                 rotated.OrgID,
		VirtualKeyID:          rotated.ID,
		Name:                  rotated.Name,
		KeyPrefix:             rotated.KeyPrefix,
		PreviousKeyPrefix:     vk.KeyPrefix,
		GracePeriodSeconds:    int64(m.gracePeriod / time.Second),
		DeprecatedKeyRevokeAt: revokeAtPtr,
		NextRotationAt:        rotated.KeyRotationAt,
		Timestamp:             now,
	})
	if sendErr != nil {
		slog.WarnContext(ctx, "Failed to dispatch key auto-rotation webhook",
			slog.String("component", "key_rotation"),
			slog.String("org_id", rotated.OrgID),
			slog.String("virtual_key_id", rotated.ID),
			slog.String("error", sendErr.Error()),
		)
		result.Errors++
		return
	}
	result.WebhooksSent++
}

func (m *KeyRotationManager) acquireLock(ctx context.Context) (bool, error) {
	return acquireRedisPodLock(ctx, m.redis, KeyRotationLockKey, m.podID, m.lockTTL, DefaultKeyRotationLockTTL)
}

func (m *KeyRotationManager) releaseLock(ctx context.Context) {
	releaseRedisPodLock(ctx, m.redis, KeyRotationLockKey, m.podID)
}
