package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
)

// MRTRClaims contains authenticated identity and security parameters bound to an MCP Round-Trip Token.
type MRTRClaims struct {
	JTI            string `json:"jti"`
	KeyID          string `json:"kid"`
	OrgID          string `json:"org_id"`
	VirtualKeyID   string `json:"virtual_key_id,omitempty"`
	KeyPrefix      string `json:"key_prefix"`
	UserID         string `json:"user_id,omitempty"`
	CallingAgentID string `json:"calling_agent_id,omitempty"`
	Method         string `json:"method"`
	ParamsSHA256   string `json:"params_sha256"`
	IssuedAt       int64  `json:"iat"`
	ExpiresAt      int64  `json:"exp"`
}

func canonicalMRTRParamsSHA256(params []byte) string {
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 {
		sum := sha256.Sum256(nil)
		return hex.EncodeToString(sum[:])
	}
	var decoded any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&decoded); err == nil {
		if canon, mErr := json.Marshal(decoded); mErr == nil {
			sum := sha256.Sum256(canon)
			return hex.EncodeToString(sum[:])
		}
	}
	sum := sha256.Sum256(trimmed)
	return hex.EncodeToString(sum[:])
}

func (m *MRTRManager) mrtrAAD(orgID, keyID string) []byte {
	return auth.BuildVaultAAD("mcp_mrtr", "claims", orgID, "v1."+strings.TrimSpace(keyID))
}

// MRTRManager handles issuance, encryption, verification, and single-use anti-replay enforcement of MRTR tokens.
type MRTRManager struct {
	vault       *auth.Vault
	redis       *storage.RedisFabric
	keyID       string
	memMu       sync.Mutex
	memUsedJTIs map[string]time.Time // in-memory fallback for anti-replay if Redis is unavailable
}

// NewMRTRManager creates a new MRTR manager.
func NewMRTRManager(vault *auth.Vault, redis *storage.RedisFabric, keyID string) *MRTRManager {
	if keyID == "" {
		keyID = "mrtr_v1"
	}
	return &MRTRManager{
		vault:       vault,
		redis:       redis,
		keyID:       keyID,
		memUsedJTIs: make(map[string]time.Time),
	}
}

// IssueToken mints an AEAD-encrypted single-use MRTR token bound to caller identity and payload hash.
func (m *MRTRManager) IssueToken(
	ctx context.Context,
	idCtx *domain.IdentityContext,
	method string,
	params []byte,
	ttl time.Duration,
) (string, error) {
	if m == nil || m.vault == nil {
		return "", errors.New("mrtr: vault is required")
	}
	if idCtx == nil {
		return "", errors.New("mrtr: identity context required")
	}
	orgID := strings.TrimSpace(idCtx.OrgID)
	vkID := strings.TrimSpace(idCtx.VirtualKeyID)
	keyPrefix := strings.TrimSpace(idCtx.KeyPrefix)
	userID := strings.TrimSpace(idCtx.UserID)
	method = strings.TrimSpace(method)
	if orgID == "" {
		return "", errors.New("mrtr: org_id is required")
	}
	if vkID == "" && keyPrefix == "" && userID == "" {
		return "", errors.New("mrtr: caller principal identifier is required")
	}
	if method == "" {
		return "", errors.New("mrtr: method is required")
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}

	now := time.Now().UTC()
	paramsHash := canonicalMRTRParamsSHA256(params)

	claims := MRTRClaims{
		JTI:          "mrtr_" + uuid.NewString(),
		KeyID:        m.keyID,
		OrgID:        orgID,
		VirtualKeyID: vkID,
		KeyPrefix:    keyPrefix,
		UserID:       userID,
		Method:       method,
		ParamsSHA256: paramsHash,
		IssuedAt:     now.UnixMilli(),
		ExpiresAt:    now.Add(ttl).UnixMilli(),
	}

	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("mrtr: marshal claims: %w", err)
	}

	// Encrypt claims using AEAD Vault bound to tenant and key ID.
	ciphertext, dek, err := m.vault.EncryptStringWithAAD(string(claimsBytes), m.mrtrAAD(orgID, m.keyID))
	if err != nil {
		return "", fmt.Errorf("mrtr: encrypt claims: %w", err)
	}

	// Payload pack: dek + "." + ciphertext
	pack := dek + "." + ciphertext
	tokenStr := fmt.Sprintf("v1.%s.%s", m.keyID, base64.RawURLEncoding.EncodeToString([]byte(pack)))
	return tokenStr, nil
}

// VerifyAndConsumeToken validates the token integrity, caller binding, parameter integrity,
// and enforces single-use replay protection.
func (m *MRTRManager) VerifyAndConsumeToken(
	ctx context.Context,
	tokenStr string,
	idCtx *domain.IdentityContext,
	method string,
	params []byte,
) (*MRTRClaims, error) {
	if m == nil || m.vault == nil {
		return nil, &JSONRPCError{
			Code:    CodeInvalidRequest,
			Message: "mrtr verification unavailable",
		}
	}
	if idCtx == nil || strings.TrimSpace(idCtx.OrgID) == "" {
		return nil, &JSONRPCError{
			Code:    CodeInvalidRequest,
			Message: "Forbidden: authenticated caller identity is required for mrtr verification",
		}
	}
	method = strings.TrimSpace(method)
	if method == "" {
		return nil, &JSONRPCError{
			Code:    CodeInvalidParams,
			Message: "mrtr verification requires non-empty method",
		}
	}

	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 || parts[0] != "v1" || parts[1] != m.keyID {
		return nil, &JSONRPCError{
			Code:    CodeInvalidParams,
			Message: "invalid mrtr token format or key identifier",
		}
	}

	rawPack, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, &JSONRPCError{
			Code:    CodeInvalidParams,
			Message: "corrupted mrtr token encoding",
		}
	}

	packParts := strings.SplitN(string(rawPack), ".", 2)
	if len(packParts) != 2 {
		return nil, &JSONRPCError{
			Code:    CodeInvalidParams,
			Message: "corrupted mrtr token payload",
		}
	}

	dek := packParts[0]
	ciphertext := packParts[1]

	orgID := strings.TrimSpace(idCtx.OrgID)
	plainJSON, err := m.vault.DecryptStringWithAAD(ciphertext, dek, m.mrtrAAD(orgID, parts[1]))
	if err != nil {
		return nil, &JSONRPCError{
			Code:    CodeInvalidRequest,
			Message: "Forbidden: mrtr token decryption failed or caller binding mismatch",
		}
	}

	var claims MRTRClaims
	if err := json.Unmarshal([]byte(plainJSON), &claims); err != nil {
		return nil, &JSONRPCError{
			Code:    CodeInvalidParams,
			Message: "mrtr token claims unmarshal error",
		}
	}
	if strings.TrimSpace(claims.JTI) == "" || claims.KeyID != m.keyID {
		return nil, &JSONRPCError{
			Code:    CodeInvalidParams,
			Message: "mrtr token claims key identifier or jti invalid",
		}
	}

	// Expiration check
	now := time.Now().UTC().UnixMilli()
	if now > claims.ExpiresAt {
		return nil, &JSONRPCError{
			Code:    CodeInvalidParams,
			Message: "mrtr token has expired",
		}
	}

	// Strict caller identity binding checks (no skipping on empty fields).
	if claims.OrgID != orgID {
		return nil, &JSONRPCError{
			Code:    CodeInvalidRequest,
			Message: "Forbidden: mrtr token org mismatch",
		}
	}
	if claims.VirtualKeyID != strings.TrimSpace(idCtx.VirtualKeyID) {
		return nil, &JSONRPCError{
			Code:    CodeInvalidRequest,
			Message: "Forbidden: mrtr token virtual key mismatch",
		}
	}
	if claims.KeyPrefix != strings.TrimSpace(idCtx.KeyPrefix) {
		return nil, &JSONRPCError{
			Code:    CodeInvalidRequest,
			Message: "Forbidden: mrtr token key prefix mismatch",
		}
	}
	if claims.UserID != strings.TrimSpace(idCtx.UserID) {
		return nil, &JSONRPCError{
			Code:    CodeInvalidRequest,
			Message: "Forbidden: mrtr token user mismatch",
		}
	}

	// Strict method binding check
	if claims.Method != method {
		return nil, &JSONRPCError{
			Code:    CodeInvalidParams,
			Message: fmt.Sprintf("mrtr token method mismatch: expected %s, got %s", claims.Method, method),
		}
	}

	// Strict canonical parameters hash check (including empty params)
	actualHash := canonicalMRTRParamsSHA256(params)
	if claims.ParamsSHA256 == "" || subtle.ConstantTimeCompare([]byte(actualHash), []byte(claims.ParamsSHA256)) != 1 {
		return nil, &JSONRPCError{
			Code:    CodeInvalidParams,
			Message: "mrtr token parameters tamper detected: payload hash mismatch",
		}
	}

	// Anti-Replay: Ensure single-use via Redis SetNX or in-memory fallback
	ttlMs := claims.ExpiresAt - now
	if ttlMs <= 0 {
		ttlMs = 1000
	}
	ttl := time.Duration(ttlMs) * time.Millisecond

	isReplay := false
	usedRedis := false
	if m.redis != nil {
		res, err := m.redis.Execute(func(rdb redis.UniversalClient) (any, error) {
			return rdb.SetNX(ctx, "gw:mcp:mrtr:jti:"+claims.JTI, "used", ttl).Result()
		})
		if err == nil {
			usedRedis = true
			if ok, _ := res.(bool); !ok {
				isReplay = true
			}
		}
	}
	if !usedRedis {
		nowTime := time.Now()
		m.memMu.Lock()
		for k, exp := range m.memUsedJTIs {
			if !nowTime.Before(exp) {
				delete(m.memUsedJTIs, k)
			}
		}
		if exp, exists := m.memUsedJTIs[claims.JTI]; exists && nowTime.Before(exp) {
			isReplay = true
		} else {
			m.memUsedJTIs[claims.JTI] = nowTime.Add(ttl)
		}
		m.memMu.Unlock()
	}

	if isReplay {
		return nil, &JSONRPCError{
			Code:    CodeInvalidRequest,
			Message: "mrtr token replay detected: token has already been consumed",
		}
	}

	return &claims, nil
}
