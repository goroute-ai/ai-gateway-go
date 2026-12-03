package auth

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

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// Vault implements AES-256-GCM Envelope Encryption for Boundary 2 upstream provider API keys.
// Each credential record receives its own randomly generated 256-bit Data Encryption Key (DEK),
// and the DEK is encrypted using the Gateway's 256-bit Master Key Encryption Key (KEK).
type Vault struct {
	mu               sync.RWMutex
	kek              []byte
	previousKEKs     [][]byte
	onDecryptFailure func()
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

func deriveKEK(rawKey string) ([]byte, error) {
	if len(rawKey) < 32 {
		return nil, fmt.Errorf("master encryption key must be at least 32 characters")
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
	return &Vault{kek: kek, previousKEKs: prev}, nil
}

func (v *Vault) decryptDEKLocked(nonce, encDEK []byte) ([]byte, error) {
	if dek, err := aesGCMDecrypt(v.kek, nonce, encDEK); err == nil {
		return dek, nil
	} else if len(v.previousKEKs) == 0 {
		if v.onDecryptFailure != nil {
			v.onDecryptFailure()
		}
		return nil, err
	}
	for i := len(v.previousKEKs) - 1; i >= 0; i-- {
		if dek, err := aesGCMDecrypt(v.previousKEKs[i], nonce, encDEK); err == nil {
			return dek, nil
		}
	}
	if v.onDecryptFailure != nil {
		v.onDecryptFailure()
	}
	return nil, fmt.Errorf("decrypt DEK with current or previous KEKs failed")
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
		return fmt.Errorf("vault and newVault cannot be nil")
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
		return "", fmt.Errorf("vault and newVault cannot be nil")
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
	dek, err := v.decryptDEKLocked(dekNonce, encDEK)
	v.mu.RUnlock()
	if err != nil {
		return "", fmt.Errorf("decrypt DEK with old KEK: %w", err)
	}
	defer func() {
		for i := range dek {
			dek[i] = 0
		}
	}()

	newVault.mu.RLock()
	newEncDEK, newDEKNonce, err := aesGCMEncrypt(newVault.kek, dek)
	newVault.mu.RUnlock()
	if err != nil {
		return "", fmt.Errorf("encrypt DEK with new KEK: %w", err)
	}
	packedNew := append(newDEKNonce, newEncDEK...)
	return hex.EncodeToString(packedNew), nil
}

// ReWrapVaultToken re-wraps the DEK inside a "vault:<cipherHex>:<dekHex>" token
// string under newVault's KEK without modifying the underlying ciphertext.
func (v *Vault) ReWrapVaultToken(token string, newVault *Vault) (string, error) {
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
	newDEK, err := v.ReWrapString(dekHex, newVault)
	if err != nil {
		return "", err
	}
	return "vault:" + cipherHex + ":" + newDEK, nil
}

// EncryptCredential encrypts a plaintext provider API key into cred's envelope fields and clears DecryptedAPIKey.
func (v *Vault) EncryptCredential(cred *domain.ProviderCredential, rawAPIKey string) error {
	rawAPIKey = strings.TrimSpace(rawAPIKey)
	// 1. Generate random 32-byte DEK
	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return fmt.Errorf("generate DEK: %w", err)
	}
	defer func() {
		for i := range dek {
			dek[i] = 0
		}
	}()

	// 2. Encrypt plaintext API key with DEK
	encKey, dataNonce, err := aesGCMEncrypt(dek, []byte(rawAPIKey))
	if err != nil {
		return fmt.Errorf("encrypt api key with DEK: %w", err)
	}

	// 3. Encrypt DEK with Master KEK
	v.mu.RLock()
	encDEK, dekNonce, err := aesGCMEncrypt(v.kek, dek)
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
		return fmt.Errorf("credential cannot be nil")
	}
	if err := v.EncryptCredential(cred, newAPIKey); err != nil {
		return err
	}
	cred.KeyVersion++
	now := time.Now().UTC()
	cred.LastRotatedAt = &now
	return nil
}

// ReWrapCredential re-encrypts the DEK using a new Vault's KEK, leaving data ciphertext unchanged.
// It returns a newly rotated credential snapshot for atomic substitution, achieving zero-downtime,
// zero-race master key rotation under high-load production.
func (v *Vault) ReWrapCredential(cred *domain.ProviderCredential, newVault *Vault) (*domain.ProviderCredential, error) {
	if cred == nil || newVault == nil {
		return nil, fmt.Errorf("credential and newVault cannot be nil")
	}
	v.mu.RLock()
	dek, err := v.decryptDEKLocked(cred.DEKNonce, cred.EncryptedDEK)
	v.mu.RUnlock()
	if err != nil {
		return nil, fmt.Errorf("decrypt DEK with old KEK: %w", err)
	}
	defer func() {
		for i := range dek {
			dek[i] = 0
		}
	}()

	newVault.mu.RLock()
	newEncDEK, newDEKNonce, err := aesGCMEncrypt(newVault.kek, dek)
	newVault.mu.RUnlock()
	if err != nil {
		return nil, fmt.Errorf("encrypt DEK with new KEK: %w", err)
	}

	rotated := *cred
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

	v.mu.RLock()
	dek, err := v.decryptDEKLocked(cred.DEKNonce, cred.EncryptedDEK)
	v.mu.RUnlock()
	if err != nil {
		return "", fmt.Errorf("decrypt DEK: %w", err)
	}
	defer func() {
		for i := range dek {
			dek[i] = 0
		}
	}()

	rawKey, err := aesGCMDecrypt(dek, cred.DataNonce, cred.EncryptedAPIKey)
	if err != nil {
		return "", fmt.Errorf("decrypt API key: %w", err)
	}
	return string(rawKey), nil
}

// EncryptString provides generic AES-256-GCM envelope encryption for any secret string (MCP, A2A, BYOK).
func (v *Vault) EncryptString(plaintext string) (string, string, error) {
	plaintext = strings.TrimSpace(plaintext)
	if plaintext == "" {
		return "", "", nil
	}

	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return "", "", fmt.Errorf("generate DEK: %w", err)
	}
	defer func() {
		for i := range dek {
			dek[i] = 0
		}
	}()

	encData, dataNonce, err := aesGCMEncrypt(dek, []byte(plaintext))
	if err != nil {
		return "", "", fmt.Errorf("encrypt data: %w", err)
	}
	v.mu.RLock()
	encDEK, dekNonce, err := aesGCMEncrypt(v.kek, dek)
	v.mu.RUnlock()
	if err != nil {
		return "", "", fmt.Errorf("encrypt DEK: %w", err)
	}

	packedData := append(dataNonce, encData...)
	packedDEK := append(dekNonce, encDEK...)

	return hex.EncodeToString(packedData), hex.EncodeToString(packedDEK), nil
}

// DecryptString decrypts generic AES-256-GCM envelope-encrypted secrets.
func (v *Vault) DecryptString(encHex, dekHex string) (string, error) {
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
	dek, err := v.decryptDEKLocked(dekNonce, encDEK)
	v.mu.RUnlock()
	if err != nil {
		return "", fmt.Errorf("decrypt DEK: %w", err)
	}
	defer func() {
		for i := range dek {
			dek[i] = 0
		}
	}()

	dataNonce := packedData[:12]
	encData := packedData[12:]
	plainBytes, err := aesGCMDecrypt(dek, dataNonce, encData)
	if err != nil {
		return "", fmt.Errorf("decrypt data: %w", err)
	}

	return string(plainBytes), nil
}

func aesGCMEncrypt(key, plaintext []byte) (ciphertext, nonce []byte, err error) {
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
	ciphertext = gcm.Seal(nil, nonce, plaintext, nil)
	return ciphertext, nonce, nil
}

func aesGCMDecrypt(key, nonce, ciphertext []byte) ([]byte, error) {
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
	return gcm.Open(nil, nonce, ciphertext, nil)
}
