package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/a2a"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/mcp"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

type serverAuditAdapter struct {
	s *GatewayServer
}

func (a serverAuditAdapter) Audit(ctx context.Context, orgID, action, resource, resourceID string, details map[string]any) {
	a.s.audit(ctx, orgID, action, resource, resourceID, details)
}

func (a serverAuditAdapter) AuditWithDiff(ctx context.Context, orgID, action, resource, resourceID string, details map[string]any, before, after any) {
	a.s.auditWithDiff(ctx, orgID, action, resource, resourceID, details, before, after)
}

type serverCacheInvalidator struct {
	s *GatewayServer
}

func (i serverCacheInvalidator) InvalidateRoutingCaches(ctx context.Context, ev storage.InvalidationEvent) {
	i.s.invalidateRoutingCaches(ctx, ev)
}

func (s *GatewayServer) orgService() *controlplane.OrgService {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.orgSvc != nil && s.orgSvc.Store() == controlplane.OrgStore(s.repo) {
		return s.orgSvc
	}
	var rbacInv controlplane.RBACInvalidator
	if s.rbac != nil {
		rbacInv = s.rbac
	}
	s.orgSvc = controlplane.NewOrgService(controlplane.OrgServiceDeps{
		Store:              s.repo,
		RBAC:               rbacInv,
		Audit:              serverAuditAdapter{s: s},
		ValidateWebhookURL: s.validateLifecycleWebhookURL,
	})
	return s.orgSvc
}

func (s *GatewayServer) teamService() *controlplane.TeamService {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.teamSvc != nil && s.teamSvc.Store() == controlplane.TeamStore(s.repo) {
		return s.teamSvc
	}
	s.teamSvc = controlplane.NewTeamService(s.repo, serverAuditAdapter{s: s})
	return s.teamSvc
}

func (s *GatewayServer) keyService() *controlplane.KeyService {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.keySvc != nil && s.keySvc.Store() == controlplane.KeyStore(s.repo) {
		return s.keySvc
	}
	caps := s.capabilities()
	s.keySvc = controlplane.NewKeyService(controlplane.KeyServiceDeps{
		Store:           s.repo,
		GovernanceStore: caps.KeyGovernance,
		ProjectLookup: func(ctx context.Context, projectID string) (*domain.Project, bool, error) {
			pmRepo := s.capabilities().ProjectAndMembership
			if pmRepo == nil {
				return nil, false, nil
			}
			proj, err := pmRepo.GetProject(ctx, projectID)
			return proj, true, err
		},
		Issuer: s.authSvc,
		Audit:  serverAuditAdapter{s: s},
		ValidateTeamTargetUser: func(ctx context.Context, op *domain.OperatorContext, orgID, userID string) error {
			return s.checkTeamAdminKeyTargetUser(ctx, op, orgID, userID)
		},
		EnforceSelfServeBudget: func(ctx context.Context, op *domain.OperatorContext, orgID, teamID string, currentMax, requestedMax int64) error {
			return controlplane.CheckSelfServeBudgetPolicy(ctx, s.repo, op, orgID, teamID, currentMax, requestedMax)
		},
		EnforceGuaranteedThrough: func(ctx context.Context, orgID, teamID, excludeKeyID string, rpm, tpm int) error {
			return controlplane.CheckGuaranteedThroughput(ctx, s.repo, s.capabilities().KeyGovernance, orgID, teamID, excludeKeyID, rpm, tpm)
		},
	})
	return s.keySvc
}

func (s *GatewayServer) credentialService() *controlplane.CredentialService {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.credSvc != nil && s.credSvc.Store() == controlplane.CredentialStore(s.repo) {
		return s.credSvc
	}
	s.credSvc = controlplane.NewCredentialService(controlplane.CredentialServiceDeps{
		Store:       s.repo,
		Vault:       s.vault,
		Adapters:    s.reg,
		Cfg:         s.cfg,
		NetPolicy:   s.netPolicy,
		Audit:       serverAuditAdapter{s: s},
		Invalidator: serverCacheInvalidator{s: s},
	})
	return s.credSvc
}

func (s *GatewayServer) routingAdminService() *controlplane.RoutingAdminService {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.routingAdminSvc != nil && s.routingAdminSvc.Store() == controlplane.RoutingStore(s.repo) {
		return s.routingAdminSvc
	}
	var depBudgetEvictor controlplane.DeploymentBudgetEvictor
	if s.depBudgets != nil {
		depBudgetEvictor = s.depBudgets
	}
	strictPostgres := (s.cfg != nil && s.cfg.Storage.Mode == "postgres") || s.capabilities().HasPostgresPool
	s.routingAdminSvc = controlplane.NewRoutingAdminService(controlplane.RoutingAdminServiceDeps{
		Store:            s.repo,
		StrictPostgres:   strictPostgres,
		Audit:            serverAuditAdapter{s: s},
		Invalidator:      serverCacheInvalidator{s: s},
		DepBudgetEvictor: depBudgetEvictor,
		OnGroupDeleted:   s.evictDeletedGroup,
		OnDeployDeleted:  s.evictDeletedDeployment,
	})
	return s.routingAdminSvc
}

func (s *GatewayServer) catalogueService() *controlplane.CatalogueService {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.catalogueSvc != nil && s.catalogueSvc.Store() == controlplane.CatalogueStore(s.repo) {
		return s.catalogueSvc
	}
	s.catalogueSvc = controlplane.NewCatalogueService(controlplane.CatalogueServiceDeps{
		Store:       s.repo,
		CatRepo:     s.capabilities().CatalogueModel,
		Audit:       serverAuditAdapter{s: s},
		Invalidator: serverCacheInvalidator{s: s},
		NowUTC:      s.nowUTC,
	})
	return s.catalogueSvc
}

func (s *GatewayServer) analyticsService() *controlplane.AnalyticsService {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.analyticsSvc != nil && s.analyticsSvc.Store() == controlplane.AnalyticsStore(s.repo) {
		return s.analyticsSvc
	}
	var flusher controlplane.SpendFlusher
	if s.spendWorker != nil {
		flusher = s.spendWorker
	}
	s.analyticsSvc = controlplane.NewAnalyticsService(controlplane.AnalyticsServiceDeps{
		Store:      s.repo,
		TeamSpend:  s.capabilities().TeamSpend,
		SpendFlush: flusher,
	})
	return s.analyticsSvc
}

func (s *GatewayServer) accessRuleService() *controlplane.AccessRuleService {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.accessRuleSvc != nil && s.accessRuleSvc.Store() == controlplane.AccessRuleStore(s.repo) {
		return s.accessRuleSvc
	}
	var rbacInv controlplane.AccessRuleRBACInvalidator
	if s.rbac != nil {
		rbacInv = s.rbac
	}
	s.accessRuleSvc = controlplane.NewAccessRuleService(controlplane.AccessRuleServiceDeps{
		Store:    s.repo,
		RuleRepo: s.capabilities().AccessRule,
		RBAC:     rbacInv,
		Audit:    serverAuditAdapter{s: s},
	})
	return s.accessRuleSvc
}

func (s *GatewayServer) jwtMappingService() *controlplane.JWTMappingService {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.jwtMappingSvc != nil && s.jwtMappingSvc.Store() == controlplane.JWTMappingStore(s.repo) {
		return s.jwtMappingSvc
	}
	caps := s.capabilities()
	s.jwtMappingSvc = controlplane.NewJWTMappingService(controlplane.JWTMappingServiceDeps{
		Store:       s.repo,
		MappingRepo: caps.JWTMapping,
		LookupRepo:  caps.JWTMappingLookup,
		Audit:       serverAuditAdapter{s: s},
	})
	return s.jwtMappingSvc
}

func (s *GatewayServer) ptuService() *controlplane.PTUService {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.ptuSvc != nil && s.ptuSvc.Store() == controlplane.PTUStore(s.repo) {
		return s.ptuSvc
	}
	s.ptuSvc = controlplane.NewPTUService(controlplane.PTUServiceDeps{
		Store:       s.repo,
		PTURepo:     s.capabilities().PTUShare,
		Audit:       serverAuditAdapter{s: s},
		Invalidator: serverCacheInvalidator{s: s},
	})
	return s.ptuSvc
}

func (s *GatewayServer) quotaAdminService() *controlplane.QuotaAdminService {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.quotaAdminSvc != nil && s.quotaAdminSvc.Store() == controlplane.QuotaAdminStore(s.repo) {
		return s.quotaAdminSvc
	}
	caps := s.capabilities()
	var rbacInv controlplane.QuotaRBACInvalidator
	if s.rbac != nil {
		rbacInv = s.rbac
	}
	var keyCache controlplane.KeyCacheInvalidator
	if s.authSvc != nil {
		keyCache = s.authSvc
	}
	s.quotaAdminSvc = controlplane.NewQuotaAdminService(controlplane.QuotaAdminServiceDeps{
		Store:       s.repo,
		QuotaRepo:   caps.QuotaPolicy,
		BudgetRepo:  caps.BudgetWindow,
		TempRepo:    caps.TempBudget,
		EndUserRepo: caps.EndUser,
		TagRepo:     caps.Tag,
		MAGRepo:     caps.ModelAccessGroup,
		RBAC:        rbacInv,
		KeyCache:    keyCache,
		Audit:       serverAuditAdapter{s: s},
	})
	return s.quotaAdminSvc
}

func (s *GatewayServer) projectService() *controlplane.ProjectService {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.projectSvc != nil && s.projectSvc.Store() == controlplane.ProjectStore(s.repo) {
		return s.projectSvc
	}
	caps := s.capabilities()
	var teamCache controlplane.TeamCacheInvalidator
	if s.authSvc != nil {
		teamCache = s.authSvc
	}
	s.projectSvc = controlplane.NewProjectService(controlplane.ProjectServiceDeps{
		Store:        s.repo,
		UserLookup:   caps.UserLookup,
		PMRepo:       caps.ProjectAndMembership,
		BulkSyncRepo: caps.TeamMembershipBulkSync,
		TeamCache:    teamCache,
		Audit:        serverAuditAdapter{s: s},
	})
	return s.projectSvc
}

func (s *GatewayServer) lifecycleService() *controlplane.LifecycleService {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.lifecycleSvc != nil && s.lifecycleSvc.Store() == controlplane.LifecycleStore(s.repo) {
		return s.lifecycleSvc
	}
	caps := s.capabilities()
	var authMgr controlplane.LifecycleAuthManager
	if s.authSvc != nil {
		authMgr = s.authSvc
	}
	var sessRevoker controlplane.SessionRevoker
	if s.sessionMgr != nil {
		sessRevoker = s.sessionMgr
	}
	s.lifecycleSvc = controlplane.NewLifecycleService(controlplane.LifecycleServiceDeps{
		Store:                  s.repo,
		UserLookup:             caps.UserLookup,
		PMRepo:                 caps.ProjectAndMembership,
		PTURepo:                caps.PTUShare,
		GovRepo:                caps.KeyGovernance,
		Auth:                   authMgr,
		Sessions:               sessRevoker,
		Audit:                  serverAuditAdapter{s: s},
		ValidateTeamTargetUser: s.checkTeamAdminKeyTargetUser,
	})
	return s.lifecycleSvc
}

func (s *GatewayServer) governanceService() *controlplane.GovernanceService {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.governanceSvc != nil && s.governanceSvc.Store() == controlplane.GovernanceStore(s.repo) {
		return s.governanceSvc
	}
	caps := s.capabilities()
	var authMgr controlplane.GovernanceAuthManager
	if s.authSvc != nil {
		authMgr = s.authSvc
	}
	var sessRewrap controlplane.SessionKEKReWrapper
	if s.sessionMgr != nil {
		sessRewrap = s.sessionMgr
	}
	var spendClear controlplane.SpendClearer
	if s.limiter != nil {
		spendClear = s.limiter
	}
	var redisPub controlplane.InvalidationPublisher
	if s.redisFabric != nil {
		redisPub = s.redisFabric
	}
	podID := ""
	if s.keyRotation != nil {
		podID = s.keyRotation.PodID()
	}
	s.governanceSvc = controlplane.NewGovernanceService(controlplane.GovernanceServiceDeps{
		Store:             s.repo,
		OrgUpdateRepo:     caps.OrganizationUpdate,
		GovRepo:           caps.KeyGovernance,
		DepKeyLookup:      caps.DeprecatedKeyLookup,
		KEKRotationRepo:   caps.KEKRotation,
		KEKStateRepo:      caps.KEKState,
		Auth:              authMgr,
		Vault:             s.vault,
		KEKCoordinator:    s.kekCoordinator,
		Sessions:          sessRewrap,
		SpendClearer:      spendClear,
		RedisPublisher:    redisPub,
		Cfg:               s.cfg,
		NetPolicy:         s.netPolicy,
		PodID:             podID,
		Audit:             serverAuditAdapter{s: s},
		UserBelongsToTeam: s.userBelongsToTeam,
	})
	return s.governanceSvc
}

func (s *GatewayServer) a2aAdminService() *a2a.AdminService {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.a2aAdminSvc != nil && s.a2aAdminSvc.Store() == a2a.AdminStore(s.repo) {
		return s.a2aAdminSvc
	}
	defaultOrgID := ""
	if s.cfg != nil {
		defaultOrgID = s.cfg.Auth.DefaultOrgID
	}
	s.a2aAdminSvc = a2a.NewAdminService(a2a.AdminServiceDeps{
		Store:        s.repo,
		Vault:        s.vault,
		DefaultOrgID: defaultOrgID,
		ValidateURL:  s.validateAdminOutboundURL,
		AuditDiff:    s.auditWithDiff,
	})
	return s.a2aAdminSvc
}

func (s *GatewayServer) mcpAdminService() *mcp.AdminService {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.mcpAdminSvc != nil && s.mcpAdminSvc.Store() == mcp.AdminStore(s.repo) {
		return s.mcpAdminSvc
	}
	defaultOrgID := ""
	var ssrfCfg network.OutboundSSRFConfig
	if s.cfg != nil {
		defaultOrgID = s.cfg.Auth.DefaultOrgID
		ssrfCfg = s.cfg.Security.Network.OutboundSSRF
	}
	s.mcpAdminSvc = mcp.NewAdminService(mcp.AdminServiceDeps{
		Store:           s.repo,
		SettingsStore:   s.capabilities().MCPRuntimeSettings,
		Hub:             s.mcpHub,
		Vault:           s.vault,
		Guardrails:      s.guardrails,
		SSRFConfig:      ssrfCfg,
		DefaultOrgID:    defaultOrgID,
		ValidateURL:     s.validateAdminOutboundURL,
		ValidateHeaders: validateCredentialHeaders,
		RedactHeaders:   redactHeaders,
		AuditDiff:       s.auditWithDiff,
		Invalidate:      s.invalidateRoutingCaches,
	})
	return s.mcpAdminSvc
}

func (s *GatewayServer) guardrailAdminService() *guardrails.AdminService {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.guardrailAdminSvc != nil && s.guardrailAdminSvc.Store() == guardrails.AdminStore(s.repo) {
		return s.guardrailAdminSvc
	}
	s.guardrailAdminSvc = guardrails.NewAdminService(guardrails.AdminServiceDeps{
		Store:      s.repo,
		Engine:     s.guardrails,
		IsNotFound: func(err error) bool { return errors.Is(err, storage.ErrNotFound) },
		NewDefinitionID: func() string {
			return "gr_" + uuid.NewString()
		},
		HasProvider: func(provider string) (bool, []string) {
			reg := s.newGuardrailDriverRegistry()
			return reg.Has(provider), reg.Providers()
		},
		EncryptSecrets: func(orgID, defID, plaintext string) (string, string, error) {
			if s.vault == nil {
				return "", "", errors.New("vault is not configured to encrypt guardrail secrets")
			}
			return s.vault.EncryptStringWithAAD(plaintext, auth.BuildVaultAAD("guardrail_definitions", "encrypted_secrets", orgID, defID))
		},
		ResolveEnv:          config.ResolveEnvValue,
		ValidateOutboundURL: s.validateGuardrailOutboundURL,
		ValidateHeaders:     validateCredentialHeaders,
		ValidatePolicy:      validateGuardrailPolicy,
		Audit:               s.audit,
	})
	return s.guardrailAdminSvc
}

func (s *GatewayServer) ssoService() *auth.SSOService {
	var ssoCfg auth.SSOServiceConfig
	if s.cfg != nil {
		ssoCfg = auth.SSOServiceConfig{
			DefaultOrgID:         s.cfg.Auth.DefaultOrgID,
			JITRequireMembership: s.cfg.Auth.JITRequireMembershipEnabled(),
			CLILoginDefaultTTL:   s.cfg.Auth.CLILoginDefaultTTL,
			CLILoginMaxTTL:       s.cfg.Auth.CLILoginMaxTTL,
		}
	} else {
		ssoCfg.JITRequireMembership = true
	}
	caps := s.capabilities()
	return auth.NewSSOService(auth.SSOServiceDeps{
		Store:        s.repo,
		OIDCUser:     caps.OIDCUser,
		OperatorSess: caps.OperatorSession,
		UserLookup:   caps.UserLookup,
		LookupUser:   s.lookupUserByID,
		AuthSvc:      s.authSvc,
		AuthResolver: s.authResolver,
		SessionMgr:   s.sessionMgr,
		SSOMgr:       s.ssoMgr,
		SSOState:     s.ssoStateStore,
		CLILogin:     s.cliLoginStore,
		Cfg:          ssoCfg,
		Audit:        s.audit,
		AuditDiff:    s.auditWithDiff,
	})
}

func (s *GatewayServer) lookupUserByID(ctx context.Context, userID string) (*domain.User, error) {
	return s.lifecycleService().LookupUserByID(ctx, userID)
}

func (s *GatewayServer) userBelongsToTeam(ctx context.Context, orgID, teamID, userID string) bool {
	return s.projectService().UserBelongsToTeam(ctx, orgID, teamID, userID)
}

func (s *GatewayServer) validateLifecycleWebhookURL(ctx context.Context, raw string) (string, error) {
	return s.governanceService().ValidateLifecycleWebhookURL(ctx, raw)
}

func (s *GatewayServer) checkTeamAdminKeyTargetUser(ctx context.Context, op *domain.OperatorContext, orgID, userID string) error {
	if op == nil || op.Role != domain.OperatorRoleTeamAdmin || strings.TrimSpace(userID) == "" {
		return nil
	}
	if !s.userBelongsToTeam(ctx, orgID, op.TeamID, userID) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodeCrossTeamAccessDenied,
			Message:    "team_admin can only bind virtual keys to users belonging to their own team",
		}
	}
	if targetUser, err := s.lookupUserByID(ctx, userID); err == nil && targetUser != nil &&
		(targetUser.Role == domain.RolePlatformAdmin || targetUser.Role == domain.RoleOrgAdmin) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "cross_role_access_denied",
			Message:    "team_admin cannot bind virtual keys to organization or platform administrators",
		}
	}
	return nil
}
