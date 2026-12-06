package server

import (
	"context"
	"net/http"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/controlplane"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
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
	govRepo, _ := s.keyGovernanceRepo()
	s.keySvc = controlplane.NewKeyService(controlplane.KeyServiceDeps{
		Store:           s.repo,
		GovernanceStore: govRepo,
		ProjectLookup: func(ctx context.Context, projectID string) (*domain.Project, bool, error) {
			pmRepo, ok := s.projectMembershipRepo()
			if !ok {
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
			gRepo, _ := s.keyGovernanceRepo()
			return controlplane.CheckGuaranteedThroughput(ctx, s.repo, gRepo, orgID, teamID, excludeKeyID, rpm, tpm)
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
