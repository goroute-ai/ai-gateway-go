package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// BuildVaultAAD constructs canonical AES-256-GCM Additional Authenticated Data binding a ciphertext
// and wrapped DEK to its table, column, tenant organization ID, and record identifier.
func BuildVaultAAD(table, column, orgID, recordID string) []byte {
	return []byte(strings.TrimSpace(table) + "|" + strings.TrimSpace(column) + "|" + strings.TrimSpace(orgID) + "|" + strings.TrimSpace(recordID))
}

func providerCredentialAAD(cred *domain.ProviderCredential) []byte {
	if cred == nil {
		return nil
	}
	return BuildVaultAAD("provider_credentials", "encrypted_api_key", cred.OrgID, cred.ID)
}

// Vault implements AES-256-GCM Envelope Encryption for Boundary 2 upstream provider API keys.
// Each credential record receives its own randomly generated 256-bit Data Encryption Key (DEK),
// and the DEK is encrypted using the Gateway's 256-bit Master Key Encryption Key (KEK).
type Vault struct {
	mu                     sync.RWMutex
	kek                    []byte
	previousKEKs           [][]byte
	allowLegacyAADFallback bool
	onDecryptFailure       func()
	onLegacyAADFallback    func()
}

// SetDecryptFailureHook registers an optional observability callback invoked
// whenever Vault fails to decrypt a DEK with the active or previous KEKs.
func (v *Vault) SetDecryptFailureHook(fn func()) {
	if v == nil {
		return
	}
	v.mu.Lock()
	v.onDecryptFailure = fn
	v.mu.Unlock()
}

// SetLegacyAADFallbackHook registers an optional observability callback invoked
// whenever Vault decrypts a pre-AAD legacy ciphertext using nil AAD fallback.
func (v *Vault) SetLegacyAADFallbackHook(fn func()) {
	if v == nil {
		return
	}
	v.mu.Lock()
	v.onLegacyAADFallback = fn
	v.mu.Unlock()
}

// SetAllowLegacyAADFallback controls whether Vault may fall back to legacy nil-AAD decryption
// for pre-existing ciphertexts created before AAD binding was enabled.
func (v *Vault) SetAllowLegacyAADFallback(allow bool) {
	if v == nil {
		return
	}
	v.mu.Lock()
	v.allowLegacyAADFallback = allow
	v.mu.Unlock()
}

// AllowLegacyAADFallback reports whether legacy nil-AAD fallback is currently enabled.
func (v *Vault) AllowLegacyAADFallback() bool {
	if v == nil {
		return false
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.allowLegacyAADFallback
}

func deriveKEK(rawKey string) ([]byte, error) {
	if len(rawKey) < 32 {
		return nil, errors.New("master encryption key must be at least 32 characters")
	}
	if decoded, err := hex.DecodeString(rawKey); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	sum := sha256.Sum256([]byte(rawKey))
	return sum[:], nil
}

// NewVault creates an AES-256-GCM encryption Vault derived from masterKey.
func NewVault(masterKey string) (*Vault, error) {
	return NewVaultWithPreviousKeys(masterKey, nil)
}

// NewVaultWithPreviousKeys initializes a Vault with a primary KEK and optional fallback KEKs
// used for zero-downtime decryption during multi-pod rolling KEK transitions.
func NewVaultWithPreviousKeys(masterKey string, previousKeys []string) (*Vault, error) {
	kek, err := deriveKEK(masterKey)
	if err != nil {
		return nil, err
	}
	var prev [][]byte
	for i, pk := range previousKeys {
		pk = strings.TrimSpace(pk)
		if pk == "" {
			continue
		}
		derived, pErr := deriveKEK(pk)
		if pErr != nil {
			return nil, fmt.Errorf("previous_master_encryption_keys[%d]: %w", i, pErr)
		}
		prev = append(prev, derived)
	}
	return &Vault{kek: kek, previousKEKs: prev, allowLegacyAADFallback: false}, nil
}

func (v *Vault) tryDecryptDEKLocked(nonce, encDEK, aad []byte) ([]byte, error) {
	dek, err := aesGCMDecryptWithAAD(v.kek, nonce, encDEK, aad)
	if err == nil {
		return dek, nil
	}
	for _, prevKEK := range slices.Backward(v.previousKEKs) {
		if dek, err = aesGCMDecryptWithAAD(prevKEK, nonce, encDEK, aad); err == nil {
			return dek, nil
		}
	}
	return nil, err
}

func (v *Vault) decryptDEKWithAADLocked(nonce, encDEK, aad []byte) (dek []byte, usedLegacy bool, err error) {
	if dek, err = v.tryDecryptDEKLocked(nonce, encDEK, aad); err == nil {
		return dek, false, nil
	}
	if len(aad) > 0 && v.allowLegacyAADFallback {
		if dek, err = v.tryDecryptDEKLocked(nonce, encDEK, nil); err == nil {
			if v.onLegacyAADFallback != nil {
				v.onLegacyAADFallback()
			}
			return dek, true, nil
		}
	}
	if v.onDecryptFailure != nil {
		v.onDecryptFailure()
	}
	if len(v.previousKEKs) == 0 && err != nil {
		return nil, false, err
	}
	return nil, false, errors.New("decrypt DEK with current or previous KEKs failed")
}

// KEKProvider abstracts local environment or external KMS key sources for Vault operations.
type KEKProvider interface {
	Fingerprint() string
	KnownFingerprints() []string
	PromoteByFingerprint(fp string) bool
}

var _ KEKProvider = (*Vault)(nil)

// KeyFingerprint returns a non-secret 16-byte hex SHA-256 prefix identifying a derived KEK.
func KeyFingerprint(kek []byte) string {
	if len(kek) == 0 {
		return ""
	}
	sum := sha256.Sum256(kek)
	return hex.EncodeToString(sum[:16])
}

// Fingerprint returns the non-secret SHA-256 fingerprint prefix of the active primary KEK.
func (v *Vault) Fingerprint() string {
	if v == nil {
		return ""
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	return KeyFingerprint(v.kek)
}

// KnownFingerprints returns deduplicated fingerprints for the primary and all staged previous KEKs.
func (v *Vault) KnownFingerprints() []string {
	if v == nil {
		return nil
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	seen := make(map[string]struct{}, 1+len(v.previousKEKs))
	out := make([]string, 0, 1+len(v.previousKEKs))
	if fp := KeyFingerprint(v.kek); fp != "" {
		seen[fp] = struct{}{}
		out = append(out, fp)
	}
	for _, pk := range v.previousKEKs {
		fp := KeyFingerprint(pk)
		if fp == "" {
			continue
		}
		if _, dup := seen[fp]; dup {
			continue
		}
		seen[fp] = struct{}{}
		out = append(out, fp)
	}
	return out
}

// PromoteByFingerprint promotes a staged previous KEK matching fp to primary,
// retaining the prior primary KEK for in-flight decryption. Returns true if fp
// is already primary or was promoted from staged keys; false if fp is unknown.
func (v *Vault) PromoteByFingerprint(fp string) bool {
	if v == nil || strings.TrimSpace(fp) == "" {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if KeyFingerprint(v.kek) == fp {
		return true
	}
	for i, prev := range slices.Backward(v.previousKEKs) {
		if KeyFingerprint(prev) == fp {
			target := append([]byte(nil), prev...)
			v.previousKEKs = append(v.previousKEKs[:i], v.previousKEKs[i+1:]...)
			if len(v.kek) > 0 {
				v.previousKEKs = append(v.previousKEKs, append([]byte(nil), v.kek...))
			}
			v.kek = target
			return true
		}
	}
	return false
}

// PromoteKEK atomically swaps in newVault's KEK as primary while keeping prior KEKs for in-flight decrypts.
func (v *Vault) PromoteKEK(newVault *Vault) error {
	if v == nil || newVault == nil {
		return errors.New("vault and newVault cannot be nil")
	}
	newVault.mu.RLock()
	nextKEK := append([]byte(nil), newVault.kek...)
	newVault.mu.RUnlock()

	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.kek) > 0 {
		v.previousKEKs = append(v.previousKEKs, append([]byte(nil), v.kek...))
	}
	v.kek = nextKEK
	return nil
}

// ReWrapString re-encrypts a generic packed DEK hex string under newVault's KEK without modifying ciphertext.
func (v *Vault) ReWrapString(dekHex string, newVault *Vault) (string, error) {
	if v == nil || newVault == nil {
		return "", errors.New("vault and newVault cannot be nil")
	}
	dekHex = strings.TrimSpace(dekHex)
	if dekHex == "" {
		return "", nil
	}
	packedDEK, err := hex.DecodeString(dekHex)
	if err != nil || len(packedDEK) < 12 {
		return "", fmt.Errorf("invalid packed DEK hex: %w", err)
	}
	dekNonce := packedDEK[:12]
	encDEK := packedDEK[12:]

	v.mu.RLock()
	dek, _, err := v.decryptDEKWithAADLocked(dekNonce, encDEK, nil)
	v.mu.RUnlock()
	if err != nil {
		return "", fmt.Errorf("decrypt DEK with old KEK: %w", err)
	}
	defer zeroBytes(dek)

	newVault.mu.RLock()
	newEncDEK, newDEKNonce, err := aesGCMEncryptWithAAD(newVault.kek, dek, nil)
	newVault.mu.RUnlock()
	if err != nil {
		return "", fmt.Errorf("encrypt DEK with new KEK: %w", err)
	}
	packedNew := packNonceAndCiphertext(newDEKNonce, newEncDEK)
	return hex.EncodeToString(packedNew), nil
}

// ReWrapStringWithAAD re-wraps an encrypted string envelope under newVault's KEK bound to aad.
// When the existing envelope was encrypted without AAD (legacy nil-AAD), both the data ciphertext
// and DEK are upgraded to canonical AAD-bound AES-256-GCM envelopes.
func (v *Vault) ReWrapStringWithAAD(encHex, dekHex string, aad []byte, newVault *Vault) (string, string, error) {
	if v == nil || newVault == nil {
		return "", "", errors.New("vault and newVault cannot be nil")
	}
	encHex = strings.TrimSpace(encHex)
	dekHex = strings.TrimSpace(dekHex)
	if dekHex == "" {
		return encHex, "", nil
	}
	packedDEK, err := hex.DecodeString(dekHex)
	if err != nil || len(packedDEK) < 12 {
		return "", "", fmt.Errorf("invalid packed DEK hex: %w", err)
	}
	dekNonce := packedDEK[:12]
	encDEK := packedDEK[12:]

	v.mu.RLock()
	dek, usedLegacy, err := v.decryptDEKWithAADLocked(dekNonce, encDEK, aad)
	v.mu.RUnlock()
	if err != nil {
		return "", "", fmt.Errorf("decrypt DEK with old KEK: %w", err)
	}
	defer zeroBytes(dek)

	if usedLegacy && len(aad) > 0 && encHex != "" {
		packedData, dErr := hex.DecodeString(encHex)
		if dErr != nil || len(packedData) < 12 {
			return "", "", fmt.Errorf("invalid packed data hex: %w", dErr)
		}
		plainBytes, decErr := aesGCMDecryptWithAAD(dek, packedData[:12], packedData[12:], nil)
		if decErr != nil {
			return "", "", fmt.Errorf("decrypt legacy data during KEK rotation: %w", decErr)
		}
		defer zeroBytes(plainBytes)
		return newVault.encryptRawBytesWithAAD(plainBytes, aad)
	}

	newVault.mu.RLock()
	newEncDEK, newDEKNonce, err := aesGCMEncryptWithAAD(newVault.kek, dek, aad)
	newVault.mu.RUnlock()
	if err != nil {
		return "", "", fmt.Errorf("encrypt DEK with new KEK: %w", err)
	}
	packedNew := make([]byte, 0, len(newDEKNonce)+len(newEncDEK))
	packedNew = append(packedNew, newDEKNonce...)
	packedNew = append(packedNew, newEncDEK...)
	return encHex, hex.EncodeToString(packedNew), nil
}

// EncryptVaultTokenWithAAD encrypts plaintext into a single self-contained
// "vault:<cipherHex>:<dekHex>" string bound to aad.
func (v *Vault) EncryptVaultTokenWithAAD(plaintext string, aad []byte) (string, error) {
	if v == nil {
		return "", errors.New("vault cannot be nil")
	}
	if plaintext == "" {
		return "", nil
	}
	cipherHex, dekHex, err := v.encryptRawBytesWithAAD([]byte(plaintext), aad)
	if err != nil {
		return "", err
	}
	return "vault:" + cipherHex + ":" + dekHex, nil
}

// DecryptVaultTokenWithAAD decrypts a "vault:<cipherHex>:<dekHex>" token bound to aad.
// Non-vault strings are returned untouched only when callers handle legacy plaintext fallback explicitly;
// malformed "vault:" envelopes fail closed.
func (v *Vault) DecryptVaultTokenWithAAD(token string, aad []byte) (string, error) {
	if v == nil {
		return "", errors.New("vault cannot be nil")
	}
	trimmed := strings.TrimSpace(token)
	if !strings.HasPrefix(trimmed, "vault:") {
		return token, nil
	}
	rest := strings.TrimPrefix(trimmed, "vault:")
	cipherHex, dekHex, ok := strings.Cut(rest, ":")
	cipherHex = strings.TrimSpace(cipherHex)
	dekHex = strings.TrimSpace(dekHex)
	if !ok || cipherHex == "" || dekHex == "" {
		return "", errors.New("malformed vault token envelope")
	}
	return v.DecryptStringWithAAD(cipherHex, dekHex, aad)
}

// ReWrapVaultToken re-wraps the DEK inside a "vault:<cipherHex>:<dekHex>" token
// string under newVault's KEK without modifying the underlying ciphertext.
func (v *Vault) ReWrapVaultToken(token string, newVault *Vault) (string, error) {
	return v.ReWrapVaultTokenWithAAD(token, nil, newVault)
}

// ReWrapVaultTokenWithAAD re-wraps a "vault:<cipherHex>:<dekHex>" token under newVault's KEK
// bound to aad, upgrading legacy nil-AAD envelopes when present.
func (v *Vault) ReWrapVaultTokenWithAAD(token string, aad []byte, newVault *Vault) (string, error) {
	if v == nil || newVault == nil {
		return "", errors.New("vault and newVault cannot be nil")
	}
	trimmed := strings.TrimSpace(token)
	if !strings.HasPrefix(trimmed, "vault:") {
		return trimmed, nil
	}
	rest := strings.TrimPrefix(trimmed, "vault:")
	cipherHex, dekHex, ok := strings.Cut(rest, ":")
	cipherHex = strings.TrimSpace(cipherHex)
	dekHex = strings.TrimSpace(dekHex)
	if !ok || cipherHex == "" || dekHex == "" {
		return "", errors.New("malformed vault token envelope")
	}
	newCipher, newDEK, err := v.ReWrapStringWithAAD(cipherHex, dekHex, aad, newVault)
	if err != nil {
		return "", err
	}
	return "vault:" + newCipher + ":" + newDEK, nil
}

// EncryptCredential encrypts a plaintext provider API key into cred's envelope fields,
// binding both the data ciphertext and wrapped DEK to cred's canonical AAD, and clears DecryptedAPIKey.
func (v *Vault) EncryptCredential(cred *domain.ProviderCredential, rawAPIKey string) error {
	if cred == nil {
		return errors.New("credential cannot be nil")
	}
	if strings.TrimSpace(cred.ID) == "" {
		cred.ID = uuid.NewString()
	}
	aad := providerCredentialAAD(cred)
	rawAPIKey = strings.TrimSpace(rawAPIKey)
	// 1. Generate random 32-byte DEK
	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return fmt.Errorf("generate DEK: %w", err)
	}
	defer zeroBytes(dek)

	// 2. Encrypt plaintext API key with DEK bound to canonical AAD
	encKey, dataNonce, err := aesGCMEncryptWithAAD(dek, []byte(rawAPIKey), aad)
	if err != nil {
		return fmt.Errorf("encrypt api key with DEK: %w", err)
	}

	// 3. Encrypt DEK with Master KEK bound to canonical AAD
	v.mu.RLock()
	encDEK, dekNonce, err := aesGCMEncryptWithAAD(v.kek, dek, aad)
	v.mu.RUnlock()
	if err != nil {
		return fmt.Errorf("encrypt DEK with KEK: %w", err)
	}

	cred.EncryptedAPIKey = encKey
	cred.DataNonce = dataNonce
	cred.EncryptedDEK = encDEK
	cred.DEKNonce = dekNonce
	cred.DecryptedAPIKey = ""
	if cred.KeyVersion <= 0 {
		cred.KeyVersion = 1
	}
	return nil
}

// RotateCredential re-encrypts a provider credential with a fresh 256-bit DEK, increments KeyVersion, and sets LastRotatedAt.
func (v *Vault) RotateCredential(cred *domain.ProviderCredential, newAPIKey string) error {
	if cred == nil {
		return errors.New("credential cannot be nil")
	}
	if err := v.EncryptCredential(cred, newAPIKey); err != nil {
		return err
	}
	cred.KeyVersion++
	now := time.Now().UTC()
	cred.LastRotatedAt = &now
	return nil
}

// ReWrapCredential re-encrypts the DEK using a new Vault's KEK, upgrading legacy nil-AAD data
// ciphertexts to canonical AAD-bound envelopes when detected.
func (v *Vault) ReWrapCredential(cred *domain.ProviderCredential, newVault *Vault) (*domain.ProviderCredential, error) {
	if cred == nil || newVault == nil {
		return nil, errors.New("credential and newVault cannot be nil")
	}
	aad := providerCredentialAAD(cred)
	v.mu.RLock()
	dek, usedLegacy, err := v.decryptDEKWithAADLocked(cred.DEKNonce, cred.EncryptedDEK, aad)
	v.mu.RUnlock()
	if err != nil {
		return nil, fmt.Errorf("decrypt DEK with old KEK: %w", err)
	}
	defer zeroBytes(dek)

	rotated := *cred
	if usedLegacy && len(aad) > 0 && len(cred.EncryptedAPIKey) > 0 {
		rawKey, decErr := aesGCMDecryptWithAAD(dek, cred.DataNonce, cred.EncryptedAPIKey, nil)
		if decErr != nil {
			return nil, fmt.Errorf("decrypt legacy API key during KEK rotation: %w", decErr)
		}
		defer zeroBytes(rawKey)
		if encErr := newVault.EncryptCredential(&rotated, string(rawKey)); encErr != nil {
			return nil, encErr
		}
		rotated.KeyVersion = cred.KeyVersion + 1
		now := time.Now().UTC()
		rotated.LastRotatedAt = &now
		return &rotated, nil
	}

	newVault.mu.RLock()
	newEncDEK, newDEKNonce, err := aesGCMEncryptWithAAD(newVault.kek, dek, aad)
	newVault.mu.RUnlock()
	if err != nil {
		return nil, fmt.Errorf("encrypt DEK with new KEK: %w", err)
	}

	rotated.EncryptedDEK = newEncDEK
	rotated.DEKNonce = newDEKNonce
	rotated.KeyVersion++
	now := time.Now().UTC()
	rotated.LastRotatedAt = &now
	return &rotated, nil
}

// DecryptCredential decrypts the envelope-encrypted API key in cred and returns the plaintext string.
func (v *Vault) DecryptCredential(cred *domain.ProviderCredential) (string, error) {
	if cred == nil {
		return "", nil
	}
	if cred.DecryptedAPIKey != "" {
		return cred.DecryptedAPIKey, nil
	}
	if len(cred.EncryptedAPIKey) == 0 || len(cred.EncryptedDEK) == 0 {
		return "", nil
	}

	aad := providerCredentialAAD(cred)
	v.mu.RLock()
	dek, usedLegacy, err := v.decryptDEKWithAADLocked(cred.DEKNonce, cred.EncryptedDEK, aad)
	v.mu.RUnlock()
	if err != nil {
		return "", fmt.Errorf("decrypt DEK: %w", err)
	}
	defer zeroBytes(dek)

	dataAAD := aad
	if usedLegacy {
		dataAAD = nil
	}
	rawKey, err := aesGCMDecryptWithAAD(dek, cred.DataNonce, cred.EncryptedAPIKey, dataAAD)
	if err != nil {
		return "", fmt.Errorf("decrypt API key: %w", err)
	}
	return string(rawKey), nil
}

// EncryptString provides generic AES-256-GCM envelope encryption for any secret string (MCP, A2A, BYOK).
func (v *Vault) EncryptString(plaintext string) (string, string, error) {
	return v.EncryptStringWithAAD(plaintext, nil)
}

// EncryptStringWithAAD encrypts plaintext using AES-256-GCM envelope encryption with both data and DEK bound to aad.
func (v *Vault) EncryptStringWithAAD(plaintext string, aad []byte) (string, string, error) {
	plaintext = strings.TrimSpace(plaintext)
	if plaintext == "" {
		return "", "", nil
	}
	return v.encryptRawBytesWithAAD([]byte(plaintext), aad)
}

func (v *Vault) encryptRawBytesWithAAD(plainBytes, aad []byte) (string, string, error) {
	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return "", "", fmt.Errorf("generate DEK: %w", err)
	}
	defer zeroBytes(dek)

	encData, dataNonce, err := aesGCMEncryptWithAAD(dek, plainBytes, aad)
	if err != nil {
		return "", "", fmt.Errorf("encrypt data: %w", err)
	}
	v.mu.RLock()
	encDEK, dekNonce, err := aesGCMEncryptWithAAD(v.kek, dek, aad)
	v.mu.RUnlock()
	if err != nil {
		return "", "", fmt.Errorf("encrypt DEK: %w", err)
	}

	packedData := packNonceAndCiphertext(dataNonce, encData)
	packedDEK := packNonceAndCiphertext(dekNonce, encDEK)

	return hex.EncodeToString(packedData), hex.EncodeToString(packedDEK), nil
}

func packNonceAndCiphertext(nonce, ciphertext []byte) []byte {
	packed := make([]byte, 0, len(nonce)+len(ciphertext))
	packed = append(packed, nonce...)
	packed = append(packed, ciphertext...)
	return packed
}

// DecryptString decrypts generic AES-256-GCM envelope-encrypted secrets without AAD.
func (v *Vault) DecryptString(encHex, dekHex string) (string, error) {
	return v.DecryptStringWithAAD(encHex, dekHex, nil)
}

// DecryptStringWithAAD decrypts an AES-256-GCM envelope-encrypted secret verifying aad,
// falling back to legacy nil AAD only when enabled on the Vault.
func (v *Vault) DecryptStringWithAAD(encHex, dekHex string, aad []byte) (string, error) {
	encHex = strings.TrimSpace(encHex)
	dekHex = strings.TrimSpace(dekHex)
	if encHex == "" || dekHex == "" {
		return "", nil
	}

	packedData, err := hex.DecodeString(encHex)
	if err != nil || len(packedData) < 12 {
		return "", fmt.Errorf("invalid packed data hex: %w", err)
	}
	packedDEK, err := hex.DecodeString(dekHex)
	if err != nil || len(packedDEK) < 12 {
		return "", fmt.Errorf("invalid packed DEK hex: %w", err)
	}

	dekNonce := packedDEK[:12]
	encDEK := packedDEK[12:]
	v.mu.RLock()
	dek, usedLegacy, err := v.decryptDEKWithAADLocked(dekNonce, encDEK, aad)
	v.mu.RUnlock()
	if err != nil {
		return "", fmt.Errorf("decrypt DEK: %w", err)
	}
	defer zeroBytes(dek)

	dataNonce := packedData[:12]
	encData := packedData[12:]
	dataAAD := aad
	if usedLegacy {
		dataAAD = nil
	}
	plainBytes, err := aesGCMDecryptWithAAD(dek, dataNonce, encData, dataAAD)
	if err != nil {
		return "", fmt.Errorf("decrypt data: %w", err)
	}

	return string(plainBytes), nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func aesGCMEncryptWithAAD(key, plaintext, aad []byte) (ciphertext, nonce []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	ciphertext = gcm.Seal(nil, nonce, plaintext, aad)
	return ciphertext, nonce, nil
}

func aesGCMDecryptWithAAD(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("invalid GCM nonce length %d (expected %d)", len(nonce), gcm.NonceSize())
	}
	if len(ciphertext) < gcm.Overhead() {
		return nil, fmt.Errorf("invalid GCM ciphertext length %d (minimum %d)", len(ciphertext), gcm.Overhead())
	}
	return gcm.Open(nil, nonce, ciphertext, aad)
}
