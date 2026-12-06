package controlplane

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// PTUStore is the narrow persistence contract for PTUService.
type PTUStore interface {
	ListAllDeployments(ctx context.Context) ([]*domain.Deployment, error)
	GetModelGroupByID(ctx context.Context, id string) (*domain.ModelGroup, error)
	GetTeam(ctx context.Context, id string) (*domain.Team, error)
	GetOrganization(ctx context.Context, id string) (*domain.Organization, error)
}

// PTUServiceDeps configures dependencies for PTUService.
type PTUServiceDeps struct {
	Store       PTUStore
	PTURepo     storage.PTUShareRepository
	Audit       AuditRecorder
	Invalidator CacheInvalidator
}

// PTUService orchestrates deployment PTU shares and organization priority classes.
type PTUService struct {
	store       PTUStore
	ptuRepo     storage.PTUShareRepository
	audit       AuditRecorder
	invalidator CacheInvalidator
}

// NewPTUService constructs a PTUService backed by narrow store contracts.
func NewPTUService(deps PTUServiceDeps) *PTUService {
	return &PTUService{
		store:       deps.Store,
		ptuRepo:     deps.PTURepo,
		audit:       deps.Audit,
		invalidator: deps.Invalidator,
	}
}

// Store returns the underlying PTUStore for dynamic test-double identity checks.
func (s *PTUService) Store() PTUStore { return s.store }

// SupportsPTU reports whether the backing repository supports PTU shares and priority classes.
func (s *PTUService) SupportsPTU() bool { return s.ptuRepo != nil }

// ResolveDeploymentAndOrg locates a deployment and its owning organization ID.
func (s *PTUService) ResolveDeploymentAndOrg(ctx context.Context, depID string) (*domain.Deployment, string, error) {
	if s.store == nil {
		return nil, "", storage.ErrNotFound
	}
	deps, err := s.store.ListAllDeployments(ctx)
	if err != nil {
		return nil, "", err
	}
	var target *domain.Deployment
	for _, d := range deps {
		if d != nil && d.ID == depID {
			target = d
			break
		}
	}
	if target == nil {
		return nil, "", storage.ErrNotFound
	}
	if strings.TrimSpace(target.ModelGroupID) == "" {
		return target, "", nil
	}
	mg, err := s.store.GetModelGroupByID(ctx, target.ModelGroupID)
	if err != nil || mg == nil {
		return target, "", err
	}
	return target, mg.OrgID, nil
}

// UpsertPTUShareInput defines parameters for upserting a deployment PTU share.
type UpsertPTUShareInput struct {
	TeamID      string
	ReservedRPM int
	ReservedTPM int
}

// UpsertPTUShare validates capacity and tenant ownership, then upserts a team PTU share on dep.
func (s *PTUService) UpsertPTUShare(ctx context.Context, dep *domain.Deployment, targetOrgID string, in UpsertPTUShareInput) (*domain.DeploymentPTUShare, error) {
	if s.ptuRepo == nil {
		return nil, errPTUSharesUnsupported()
	}
	teamID := strings.TrimSpace(in.TeamID)
	if teamID == "" {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_team_id", Message: "team_id is required"}
	}
	if in.ReservedRPM < 0 || in.ReservedTPM < 0 {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_ptu_share", Message: "reserved_rpm and reserved_tpm must be non-negative"}
	}
	team, err := s.store.GetTeam(ctx, teamID)
	if err != nil || team == nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "team_not_found", Message: "Target team not found"}
	}
	if targetOrgID != "" && team.OrgID != targetOrgID {
		return nil, &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeCrossOrgAccessDenied, Message: "Target team does not belong to deployment's organization"}
	}
	effectiveOrgID := targetOrgID
	if effectiveOrgID == "" {
		effectiveOrgID = team.OrgID
	}
	existingShares, err := s.ptuRepo.ListDeploymentPTUShares(ctx, dep.ID)
	if err != nil && (dep.RPMCapacity > 0 || dep.TPMCapacity > 0) {
		return nil, err
	}
	if err := validatePTUCapacity(dep, existingShares, teamID, in.ReservedRPM, in.ReservedTPM); err != nil {
		return nil, err
	}
	beforeShare := findTeamPTUShare(existingShares, teamID)
	share := &domain.DeploymentPTUShare{
		OrgID:        effectiveOrgID,
		DeploymentID: dep.ID,
		TeamID:       teamID,
		ReservedRPM:  in.ReservedRPM,
		ReservedTPM:  in.ReservedTPM,
	}
	if err := s.ptuRepo.UpsertDeploymentPTUShare(ctx, share); err != nil {
		return nil, err
	}
	if s.invalidator != nil {
		s.invalidator.InvalidateRoutingCaches(ctx, storage.InvalidationEvent{EntityType: "ptu_share", EntityID: dep.ID, OrgID: effectiveOrgID})
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, effectiveOrgID, "ptu_share.upserted", "deployment_ptu_share", share.ID, map[string]any{
			"deployment_id": dep.ID,
			fieldTeamID:     teamID,
			"reserved_rpm":  share.ReservedRPM,
			"reserved_tpm":  share.ReservedTPM,
		}, beforeShare, share)
	}
	return share, nil
}

func validatePTUCapacity(dep *domain.Deployment, existing []*domain.DeploymentPTUShare, teamID string, reservedRPM, reservedTPM int) error {
	if dep.RPMCapacity <= 0 && dep.TPMCapacity <= 0 {
		return nil
	}
	totalRPM := reservedRPM
	totalTPM := reservedTPM
	for _, item := range existing {
		if item == nil || item.TeamID == teamID {
			continue
		}
		totalRPM += item.ReservedRPM
		totalTPM += item.ReservedTPM
	}
	if dep.RPMCapacity > 0 && totalRPM > dep.RPMCapacity {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "ptu_capacity_exceeded", Message: "Total reserved PTU RPM exceeds deployment rpm_capacity"}
	}
	if dep.TPMCapacity > 0 && totalTPM > dep.TPMCapacity {
		return &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "ptu_capacity_exceeded", Message: "Total reserved PTU TPM exceeds deployment tpm_capacity"}
	}
	return nil
}

func findTeamPTUShare(shares []*domain.DeploymentPTUShare, teamID string) *domain.DeploymentPTUShare {
	for _, item := range shares {
		if item != nil && item.TeamID == teamID {
			cp := *item
			return &cp
		}
	}
	return nil
}

// ListPTUShares returns all PTU shares configured on depID.
func (s *PTUService) ListPTUShares(ctx context.Context, depID string) ([]*domain.DeploymentPTUShare, error) {
	if s.ptuRepo == nil {
		return nil, errPTUSharesUnsupported()
	}
	shares, err := s.ptuRepo.ListDeploymentPTUShares(ctx, depID)
	if err != nil {
		return nil, err
	}
	if shares == nil {
		return []*domain.DeploymentPTUShare{}, nil
	}
	return shares, nil
}

// DeletePTUShare deletes a team's PTU share from depID.
func (s *PTUService) DeletePTUShare(ctx context.Context, depID, teamID, targetOrgID string) error {
	if s.ptuRepo == nil {
		return errPTUSharesUnsupported()
	}
	var beforeShare *domain.DeploymentPTUShare
	if shares, listErr := s.ptuRepo.ListDeploymentPTUShares(ctx, depID); listErr == nil {
		beforeShare = findTeamPTUShare(shares, teamID)
	}
	if err := s.ptuRepo.DeleteDeploymentPTUShare(ctx, depID, teamID); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "ptu_share_not_found", Message: "Deployment PTU share not found"}
		}
		return err
	}
	if s.invalidator != nil {
		s.invalidator.InvalidateRoutingCaches(ctx, storage.InvalidationEvent{EntityType: "ptu_share", EntityID: depID, OrgID: targetOrgID})
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, targetOrgID, "ptu_share.deleted", "deployment_ptu_share", depID+":"+teamID, map[string]any{
			"deployment_id": depID,
			fieldTeamID:     teamID,
		}, beforeShare, nil)
	}
	return nil
}

// UpsertPriorityClassInput defines parameters for upserting a priority class.
type UpsertPriorityClassInput struct {
	ID                string  `json:"id,omitempty"`
	OrgID             string  `json:"org_id,omitempty"`
	Name              string  `json:"name"`
	Weight            float64 `json:"weight"`
	PriorityRank      int     `json:"priority_rank"`
	MaxBorrowMultiple float64 `json:"max_borrow_multiple"`
}

// UpsertPriorityClass validates and upserts an organization priority class.
func (s *PTUService) UpsertPriorityClass(ctx context.Context, orgID string, in UpsertPriorityClassInput) (*domain.PriorityClass, error) {
	if orgID == "" {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_org_id", Message: errMsgOrgIDRequired}
	}
	if s.ptuRepo == nil {
		return nil, errPriorityClassesUnsupported()
	}
	if _, err := s.store.GetOrganization(ctx, orgID); err != nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "organization_not_found", Message: "Organization not found"}
	}
	if strings.TrimSpace(in.Name) == "" || in.Weight < 0 || in.MaxBorrowMultiple < 0 {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_priority_class", Message: "name is required and weight/max_borrow_multiple must be non-negative"}
	}
	pc := &domain.PriorityClass{
		ID:                strings.TrimSpace(in.ID),
		OrgID:             orgID,
		Name:              strings.TrimSpace(in.Name),
		Weight:            in.Weight,
		PriorityRank:      in.PriorityRank,
		MaxBorrowMultiple: in.MaxBorrowMultiple,
	}
	var beforePC *domain.PriorityClass
	if pcs, listErr := s.ptuRepo.ListPriorityClasses(ctx, orgID); listErr == nil {
		for _, item := range pcs {
			if item != nil && ((pc.ID != "" && item.ID == pc.ID) || strings.EqualFold(item.Name, pc.Name)) {
				cp := *item
				beforePC = &cp
				break
			}
		}
	}
	if err := s.ptuRepo.UpsertPriorityClass(ctx, pc); err != nil {
		return nil, err
	}
	if s.invalidator != nil {
		s.invalidator.InvalidateRoutingCaches(ctx, storage.InvalidationEvent{EntityType: "priority_class", EntityID: pc.ID, OrgID: orgID})
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, orgID, "priority_class.upserted", "priority_class", pc.ID, map[string]any{
			fieldName:             pc.Name,
			"weight":              pc.Weight,
			"priority_rank":       pc.PriorityRank,
			"max_borrow_multiple": pc.MaxBorrowMultiple,
		}, beforePC, pc)
	}
	return pc, nil
}

// ListPriorityClasses returns all priority classes for an organization.
func (s *PTUService) ListPriorityClasses(ctx context.Context, orgID string) ([]*domain.PriorityClass, error) {
	if s.ptuRepo == nil {
		return nil, errPriorityClassesUnsupported()
	}
	classes, err := s.ptuRepo.ListPriorityClasses(ctx, orgID)
	if err != nil {
		return nil, err
	}
	if classes == nil {
		return []*domain.PriorityClass{}, nil
	}
	return classes, nil
}

func errPTUSharesUnsupported() *domain.GatewayError {
	return &domain.GatewayError{
		StatusCode: http.StatusNotImplemented,
		Type:       domain.ErrorTypeServer,
		Code:       "ptu_shares_unsupported",
		Message:    "Configured storage repository does not support PTU shares",
	}
}

func errPriorityClassesUnsupported() *domain.GatewayError {
	return &domain.GatewayError{
		StatusCode: http.StatusNotImplemented,
		Type:       domain.ErrorTypeServer,
		Code:       "priority_classes_unsupported",
		Message:    "Configured storage repository does not support priority classes",
	}
}
