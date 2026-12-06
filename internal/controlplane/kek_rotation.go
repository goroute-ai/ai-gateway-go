package controlplane

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/mcp"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

const errCodeKEKRewrapFailed = "kek_rewrap_failed"

// RotateKEKInput defines parameters for vault master KEK rotation.
type RotateKEKInput struct {
	NewMasterKey  string `json:"new_master_key"`
	ForceUnstaged bool   `json:"force_unstaged,omitempty"`
	DryRun        bool   `json:"-"`
}

// KEKRotationInternalError wraps an internal KEK failure along with its safe public code and message.
type KEKRotationInternalError struct {
	Code    string
	Message string
	Err     error
}

func (e *KEKRotationInternalError) Error() string { return e.Message }
func (e *KEKRotationInternalError) Unwrap() error { return e.Err }

func kekRewrapError(msg string) *domain.GatewayError {
	return &domain.GatewayError{
		StatusCode: http.StatusInternalServerError,
		Type:       domain.ErrorTypeServer,
		Code:       errCodeKEKRewrapFailed,
		Message:    msg,
	}
}

// RotateKEK validates staging, re-wraps all encrypted DEKs transactionally (or per-org),
// persists authoritative KEK state, promotes the local vault KEK, and broadcasts rotation.
func (s *GovernanceService) RotateKEK(ctx context.Context, op *domain.OperatorContext, in RotateKEKInput) (map[string]any, error) {
	if op == nil || op.Role != domain.OperatorRolePlatformAdmin {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodePlatformAdminRequired,
			Message:    "Only platform_admin can rotate the master key encryption key (KEK)",
		}
	}
	if s.vault == nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusServiceUnavailable, Type: domain.ErrorTypeServer, Code: "vault_unavailable", Message: "Encryption vault is not initialized"}
	}
	if strings.TrimSpace(in.NewMasterKey) == "" {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_master_key", Message: "new_master_key (>= 32 chars or 64-hex) is required"}
	}
	newVault, err := auth.NewVault(in.NewMasterKey)
	if err != nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_master_key", Message: err.Error()}
	}
	candidateFP := newVault.Fingerprint()
	stagingReport := s.checkKEKStaging(ctx, candidateFP)
	if in.DryRun {
		return map[string]any{"dry_run": true, "staging": stagingReport}, nil
	}
	if err := s.enforceKEKStaging(ctx, stagingReport, candidateFP, in.ForceUnstaged); err != nil {
		return nil, err
	}
	actorID := "platform_admin"
	if op.ActorID != "" {
		actorID = op.ActorID
	}
	rotSummary, err := s.executeKEKRewrap(ctx, newVault, candidateFP, actorID)
	if err != nil {
		return nil, err
	}
	kekState, err := s.persistAndPromoteKEK(ctx, newVault, &rotSummary, candidateFP, actorID)
	if err != nil {
		return nil, err
	}
	return s.finalizeKEKRotation(ctx, candidateFP, kekState, stagingReport, rotSummary, in.ForceUnstaged), nil
}

func (s *GovernanceService) checkKEKStaging(ctx context.Context, candidateFP string) auth.KEKStagingReport {
	if s.kekCoordinator != nil {
		return s.kekCoordinator.CheckStaging(ctx, candidateFP)
	}
	return auth.KEKStagingReport{
		CandidateFingerprint: candidateFP,
		LiveReplicas:         []string{"local"},
		StagedReplicas:       []string{"local"},
		MissingReplicas:      []string{},
		AllStaged:            true,
		Verified:             true,
	}
}

func (s *GovernanceService) enforceKEKStaging(ctx context.Context, report auth.KEKStagingReport, candidateFP string, force bool) error {
	if !report.Verified && !force {
		return &domain.GatewayError{
			StatusCode:    http.StatusServiceUnavailable,
			Type:          domain.ErrorTypeServer,
			Code:          "kek_staging_unverifiable",
			Message:       "Unable to verify replica KEK staging state from Redis; retry once Redis is reachable or pass force_unstaged=true",
			RetryAfterSec: 5,
		}
	}
	if !report.AllStaged && !force {
		return &domain.GatewayError{
			StatusCode: http.StatusConflict,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "kek_not_staged",
			Message:    fmt.Sprintf("new KEK fingerprint %s is not staged on live replicas %v; stage in previous_master_encryption_keys first or pass force_unstaged=true", candidateFP, report.MissingReplicas),
		}
	}
	if force && (!report.Verified || !report.AllStaged) && s.audit != nil {
		s.audit.Audit(ctx, "", "security.kek.rotate.forced", "vault_kek", candidateFP, map[string]any{
			"verified":         report.Verified,
			"all_staged":       report.AllStaged,
			"missing_replicas": report.MissingReplicas,
			"check_error":      report.CheckError,
		})
	}
	return nil
}

func (s *GovernanceService) executeKEKRewrap(ctx context.Context, newVault *auth.Vault, candidateFP, actorID string) (storage.KEKRotationSummary, error) {
	if s.kekRotationRepo != nil {
		rotSummary, txErr := s.kekRotationRepo.RotateKEKsTransactionally(ctx, func(batch storage.KEKRotationBatch) (storage.KEKRotationBatch, error) {
			return s.rewrapKEKBatch(batch, newVault, candidateFP, actorID)
		})
		if txErr != nil {
			return rotSummary, &KEKRotationInternalError{Code: errCodeKEKRewrapFailed, Message: "Failed to re-wrap encrypted records under new master key", Err: txErr}
		}
		return rotSummary, nil
	}
	rotSummary, nonTxErr := s.rotateKEKsNonTransactional(ctx, newVault)
	if nonTxErr != nil {
		return rotSummary, &KEKRotationInternalError{Code: errCodeKEKRewrapFailed, Message: "Failed to re-wrap encrypted records under new master key", Err: nonTxErr}
	}
	return rotSummary, nil
}

func (s *GovernanceService) persistAndPromoteKEK(
	ctx context.Context,
	newVault *auth.Vault,
	rotSummary *storage.KEKRotationSummary,
	candidateFP, actorID string,
) (*domain.KEKState, error) {
	kekState := rotSummary.KEKState
	if kekState == nil {
		var stateErr error
		kekState, stateErr = auth.RecordAuthoritativeKEKState(ctx, s.kekStateRepo, candidateFP, actorID)
		if stateErr != nil {
			return nil, &KEKRotationInternalError{Code: "kek_state_persist_failed", Message: "Failed to persist authoritative KEK state", Err: stateErr}
		}
	}
	if s.sessions != nil {
		localCount, localErr := s.sessions.ReWrapLocalSessions(s.vault, newVault)
		if localErr != nil {
			return nil, &KEKRotationInternalError{Code: errCodeKEKRewrapFailed, Message: "Failed to re-wrap local operator sessions under new master key", Err: localErr}
		}
		rotSummary.OperatorSessionsRewrapped += localCount
	}
	if err := s.vault.PromoteKEK(newVault); err != nil {
		return nil, &KEKRotationInternalError{Code: "kek_promote_failed", Message: "Failed to promote rotated master encryption key", Err: err}
	}
	return kekState, nil
}

func (s *GovernanceService) finalizeKEKRotation(
	ctx context.Context,
	candidateFP string,
	kekState *domain.KEKState,
	stagingReport auth.KEKStagingReport,
	rotSummary storage.KEKRotationSummary,
	forceUnstaged bool,
) map[string]any {
	if s.kekCoordinator != nil {
		s.kekCoordinator.HandleRotationEvent(ctx, candidateFP)
	}
	if s.redisPublisher != nil {
		s.redisPublisher.PublishInvalidation(ctx, storage.InvalidationEvent{
			Type:       "vault_kek_rotated",
			EntityType: "vault",
			EntityID:   candidateFP,
		})
	}
	kekVersion := 1
	if kekState != nil && kekState.Version > 0 {
		kekVersion = kekState.Version
	}
	summary := map[string]any{
		"credentials_rewrapped":         rotSummary.CredentialsRewrapped,
		"mcp_servers_rewrapped":         rotSummary.MCPServersRewrapped,
		"a2a_agents_rewrapped":          rotSummary.A2AAgentsRewrapped,
		"guardrails_rewrapped":          rotSummary.GuardrailsRewrapped,
		"staged_virtual_keys_rewrapped": rotSummary.StagedVirtualKeysRewrapped,
		"operator_sessions_rewrapped":   rotSummary.OperatorSessionsRewrapped,
		"mcp_user_creds_rewrapped":      rotSummary.MCPUserCredsRewrapped,
		"a2a_push_configs_rewrapped":    rotSummary.A2APushConfigsRewrapped,
		"source_pod":                    s.podID,
		"active_fingerprint":            candidateFP,
		"kek_version":                   kekVersion,
		"force_unstaged":                forceUnstaged,
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, "", "security.kek_rotated", "vault", "master_kek", summary, nil, summary)
	}
	return map[string]any{
		"status":             "rotated",
		"active_fingerprint": candidateFP,
		"kek_version":        kekVersion,
		"staging":            stagingReport,
		"rewrapped":          summary,
		"multi_pod_notice":   "Database DEKs rotated atomically and active KEK fingerprint broadcast to peers; unstaged peers drain via /readyz until updated.",
	}
}

func (s *GovernanceService) rewrapKEKBatch(batch storage.KEKRotationBatch, newVault *auth.Vault, candidateFP, actorID string) (storage.KEKRotationBatch, error) {
	out := storage.KEKRotationBatch{
		ActiveFingerprint: candidateFP,
		RotatedBy:         actorID,
	}
	if err := s.rewrapKEKCredentialsAndMCP(batch, newVault, &out); err != nil {
		return out, err
	}
	if err := s.rewrapKEKA2AAndGuardrails(batch, newVault, &out); err != nil {
		return out, err
	}
	if err := s.rewrapKEKSessionAndProtocolSecrets(batch, newVault, &out); err != nil {
		return out, err
	}
	return out, nil
}

func (s *GovernanceService) rewrapKEKCredentialsAndMCP(batch storage.KEKRotationBatch, newVault *auth.Vault, out *storage.KEKRotationBatch) error {
	for _, cred := range batch.Credentials {
		if cred == nil || len(cred.EncryptedDEK) == 0 {
			continue
		}
		rotated, rErr := s.vault.ReWrapCredential(cred, newVault)
		if rErr != nil {
			return kekRewrapError(fmt.Sprintf("re-wrap credential %s: %v", cred.ID, rErr))
		}
		out.Credentials = append(out.Credentials, rotated)
	}
	for _, srv := range batch.MCPServers {
		cp, changed, err := s.rewrapMCPServerRecord(srv, newVault)
		if err != nil {
			return err
		}
		if changed {
			out.MCPServers = append(out.MCPServers, cp)
		}
	}
	return nil
}

func (s *GovernanceService) rewrapMCPServerRecord(srv *domain.MCPServer, newVault *auth.Vault) (*domain.MCPServer, bool, error) {
	if srv == nil {
		return nil, false, nil
	}
	hasAuthDEK := strings.TrimSpace(srv.EncryptedAuthDEK) != ""
	hasStaticHeaders := len(srv.StaticHeaders) > 0
	if !hasAuthDEK && !hasStaticHeaders {
		return nil, false, nil
	}
	cp := *srv
	rewrapped := false
	if hasAuthDEK {
		aad := auth.BuildVaultAAD("mcp_servers", "encrypted_auth_secret", srv.OrgID, srv.ID)
		newCipher, newDEK, rErr := s.vault.ReWrapStringWithAAD(srv.EncryptedAuthSecret, srv.EncryptedAuthDEK, aad, newVault)
		if rErr != nil {
			return nil, false, kekRewrapError(fmt.Sprintf("re-wrap MCP server %s DEK: %v", srv.ID, rErr))
		}
		cp.EncryptedAuthSecret = newCipher
		cp.EncryptedAuthDEK = newDEK
		rewrapped = true
	}
	if hasStaticHeaders {
		newHeaders, hdrChanged, hErr := mcp.ReWrapStaticHeaders(s.vault, newVault, srv.OrgID, srv.ID, srv.StaticHeaders)
		if hErr != nil {
			return nil, false, kekRewrapError(fmt.Sprintf("re-wrap MCP server %s static headers: %v", srv.ID, hErr))
		}
		cp.StaticHeaders = newHeaders
		if hdrChanged {
			rewrapped = true
		}
	}
	return &cp, rewrapped, nil
}

func (s *GovernanceService) rewrapKEKA2AAndGuardrails(batch storage.KEKRotationBatch, newVault *auth.Vault, out *storage.KEKRotationBatch) error {
	for _, ag := range batch.A2AAgents {
		if ag == nil || strings.TrimSpace(ag.EncryptedAuthDEK) == "" {
			continue
		}
		aad := auth.BuildVaultAAD("a2a_agents", "encrypted_auth_secret", ag.OrgID, ag.ID)
		newCipher, newDEK, rErr := s.vault.ReWrapStringWithAAD(ag.EncryptedAuthSecret, ag.EncryptedAuthDEK, aad, newVault)
		if rErr != nil {
			return kekRewrapError(fmt.Sprintf("re-wrap A2A agent %s DEK: %v", ag.ID, rErr))
		}
		cp := *ag
		cp.EncryptedAuthSecret = newCipher
		cp.EncryptedAuthDEK = newDEK
		out.A2AAgents = append(out.A2AAgents, &cp)
	}
	for _, gd := range batch.Guardrails {
		if gd == nil || strings.TrimSpace(gd.EncryptedDEK) == "" {
			continue
		}
		aad := auth.BuildVaultAAD("guardrail_definitions", "encrypted_secrets", gd.OrgID, gd.ID)
		newCipher, newDEK, rErr := s.vault.ReWrapStringWithAAD(gd.EncryptedSecrets, gd.EncryptedDEK, aad, newVault)
		if rErr != nil {
			return kekRewrapError(fmt.Sprintf("re-wrap guardrail definition %s DEK: %v", gd.ID, rErr))
		}
		cp := *gd
		cp.EncryptedSecrets = newCipher
		cp.EncryptedDEK = newDEK
		out.Guardrails = append(out.Guardrails, &cp)
	}
	return nil
}

func (s *GovernanceService) rewrapKEKSessionAndProtocolSecrets(batch storage.KEKRotationBatch, newVault *auth.Vault, out *storage.KEKRotationBatch) error {
	for _, vk := range batch.StagedVirtualKeys {
		if vk == nil || strings.TrimSpace(vk.StagedKeyDEK) == "" {
			continue
		}
		aad := auth.BuildVaultAAD("virtual_keys", "staged_encrypted_raw_key", vk.OrgID, vk.ID)
		newCipher, newDEK, rErr := s.vault.ReWrapStringWithAAD(vk.StagedEncryptedRawKey, vk.StagedKeyDEK, aad, newVault)
		if rErr != nil {
			return kekRewrapError(fmt.Sprintf("re-wrap virtual key %s staged DEK: %v", vk.ID, rErr))
		}
		cp := *vk
		cp.StagedEncryptedRawKey = newCipher
		cp.StagedKeyDEK = newDEK
		out.StagedVirtualKeys = append(out.StagedVirtualKeys, &cp)
	}
	for _, sess := range batch.OperatorSessions {
		if sess == nil || strings.TrimSpace(sess.EncryptedIDTokenDEK) == "" {
			continue
		}
		aad := auth.BuildVaultAAD("operator_sessions", "encrypted_id_token", sess.OrgID, sess.ID)
		newCipher, newDEK, rErr := s.vault.ReWrapStringWithAAD(sess.EncryptedIDToken, sess.EncryptedIDTokenDEK, aad, newVault)
		if rErr != nil {
			return kekRewrapError(fmt.Sprintf("re-wrap operator session %s DEK: %v", sess.ID, rErr))
		}
		cp := *sess
		cp.EncryptedIDToken = newCipher
		cp.EncryptedIDTokenDEK = newDEK
		out.OperatorSessions = append(out.OperatorSessions, &cp)
	}
	return s.rewrapKEKProtocolCredentials(batch, newVault, out)
}

func (s *GovernanceService) rewrapKEKProtocolCredentials(batch storage.KEKRotationBatch, newVault *auth.Vault, out *storage.KEKRotationBatch) error {
	for _, cred := range batch.MCPUserCreds {
		if cred == nil || strings.TrimSpace(cred.EncryptedDEK) == "" {
			continue
		}
		aad := auth.BuildVaultAAD("mcp_user_credentials", "encrypted_token", cred.OrgID, cred.ID)
		newCipher, newDEK, rErr := s.vault.ReWrapStringWithAAD(cred.EncryptedToken, cred.EncryptedDEK, aad, newVault)
		if rErr != nil {
			return kekRewrapError(fmt.Sprintf("re-wrap MCP user credential %s DEK: %v", cred.ID, rErr))
		}
		cp := *cred
		cp.EncryptedToken = newCipher
		cp.EncryptedDEK = newDEK
		out.MCPUserCreds = append(out.MCPUserCreds, &cp)
	}
	for _, cfg := range batch.A2APushConfigs {
		if cfg == nil || !strings.HasPrefix(strings.TrimSpace(cfg.AuthToken), "vault:") {
			continue
		}
		newToken, rErr := s.vault.ReWrapVaultTokenWithAAD(cfg.AuthToken, a2a.PushNotificationAuthAAD(cfg.TaskID), newVault)
		if rErr != nil {
			return kekRewrapError(fmt.Sprintf("re-wrap A2A push config %s token: %v", cfg.ID, rErr))
		}
		cp := *cfg
		cp.AuthToken = newToken
		out.A2APushConfigs = append(out.A2APushConfigs, &cp)
	}
	return nil
}

func (s *GovernanceService) rotateKEKsNonTransactional(ctx context.Context, newVault *auth.Vault) (storage.KEKRotationSummary, error) {
	var rotSummary storage.KEKRotationSummary
	orgs, err := s.store.ListOrganizations(ctx)
	if err != nil {
		return rotSummary, err
	}
	for _, org := range orgs {
		if org == nil {
			continue
		}
		if err := s.rotateOrgCoreKEKsNonTx(ctx, org.ID, newVault, &rotSummary); err != nil {
			return rotSummary, err
		}
		if err := s.rotateOrgGovernanceKEKsNonTx(ctx, org.ID, newVault, &rotSummary); err != nil {
			return rotSummary, err
		}
	}
	return rotSummary, nil
}

func (s *GovernanceService) rotateOrgCoreKEKsNonTx(ctx context.Context, orgID string, newVault *auth.Vault, rotSummary *storage.KEKRotationSummary) error {
	creds, _ := s.store.ListProviderCredentials(ctx, orgID)
	for _, cred := range creds {
		if cred == nil || len(cred.EncryptedDEK) == 0 {
			continue
		}
		rotated, rErr := s.vault.ReWrapCredential(cred, newVault)
		if rErr != nil {
			return kekRewrapError(fmt.Sprintf("re-wrap credential %s: %v", cred.ID, rErr))
		}
		if uErr := s.store.UpdateProviderCredential(ctx, rotated); uErr != nil {
			return uErr
		}
		rotSummary.CredentialsRewrapped++
	}
	servers, _ := s.store.ListMCPServers(ctx, orgID)
	for _, srv := range servers {
		cp, changed, err := s.rewrapMCPServerRecord(srv, newVault)
		if err != nil {
			return err
		}
		if !changed {
			continue
		}
		if uErr := s.store.UpdateMCPServer(ctx, cp); uErr != nil {
			return uErr
		}
		rotSummary.MCPServersRewrapped++
	}
	return s.rotateOrgA2AKEKsNonTx(ctx, orgID, newVault, rotSummary)
}

func (s *GovernanceService) rotateOrgA2AKEKsNonTx(ctx context.Context, orgID string, newVault *auth.Vault, rotSummary *storage.KEKRotationSummary) error {
	agents, _ := s.store.ListA2AAgents(ctx, orgID)
	for _, ag := range agents {
		if ag == nil || strings.TrimSpace(ag.EncryptedAuthDEK) == "" {
			continue
		}
		aad := auth.BuildVaultAAD("a2a_agents", "encrypted_auth_secret", ag.OrgID, ag.ID)
		newCipher, newDEK, rErr := s.vault.ReWrapStringWithAAD(ag.EncryptedAuthSecret, ag.EncryptedAuthDEK, aad, newVault)
		if rErr != nil {
			return kekRewrapError(fmt.Sprintf("re-wrap A2A agent %s DEK: %v", ag.ID, rErr))
		}
		cp := *ag
		cp.EncryptedAuthSecret = newCipher
		cp.EncryptedAuthDEK = newDEK
		if uErr := s.store.UpdateA2AAgent(ctx, &cp); uErr != nil {
			return uErr
		}
		rotSummary.A2AAgentsRewrapped++
	}
	return nil
}

func (s *GovernanceService) rotateOrgGovernanceKEKsNonTx(ctx context.Context, orgID string, newVault *auth.Vault, rotSummary *storage.KEKRotationSummary) error {
	grDefs, _ := s.store.ListGuardrailDefinitions(ctx, orgID, false)
	for _, gd := range grDefs {
		if gd == nil || strings.TrimSpace(gd.EncryptedDEK) == "" {
			continue
		}
		aad := auth.BuildVaultAAD("guardrail_definitions", "encrypted_secrets", gd.OrgID, gd.ID)
		newCipher, newDEK, rErr := s.vault.ReWrapStringWithAAD(gd.EncryptedSecrets, gd.EncryptedDEK, aad, newVault)
		if rErr != nil {
			return kekRewrapError(fmt.Sprintf("re-wrap guardrail definition %s DEK: %v", gd.ID, rErr))
		}
		cp := *gd
		cp.EncryptedSecrets = newCipher
		cp.EncryptedDEK = newDEK
		if uErr := s.store.UpdateGuardrailDefinition(ctx, &cp); uErr != nil {
			return uErr
		}
		rotSummary.GuardrailsRewrapped++
	}
	vks, _ := s.store.ListVirtualKeys(ctx, orgID)
	for _, vk := range vks {
		if vk == nil || strings.TrimSpace(vk.StagedKeyDEK) == "" {
			continue
		}
		aad := auth.BuildVaultAAD("virtual_keys", "staged_encrypted_raw_key", vk.OrgID, vk.ID)
		newCipher, newDEK, rErr := s.vault.ReWrapStringWithAAD(vk.StagedEncryptedRawKey, vk.StagedKeyDEK, aad, newVault)
		if rErr != nil {
			return kekRewrapError(fmt.Sprintf("re-wrap virtual key %s staged DEK: %v", vk.ID, rErr))
		}
		cp := *vk
		cp.StagedEncryptedRawKey = newCipher
		cp.StagedKeyDEK = newDEK
		if uErr := s.store.UpdateVirtualKey(ctx, &cp); uErr != nil {
			return uErr
		}
		rotSummary.StagedVirtualKeysRewrapped++
	}
	return nil
}
