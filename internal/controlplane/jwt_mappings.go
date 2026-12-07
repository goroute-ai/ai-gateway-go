package controlplane

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// JWTMappingStore is the narrow store interface for JWTMappingService.
type JWTMappingStore interface {
	GetOrganization(ctx context.Context, id string) (*domain.Organization, error)
	GetVirtualKeyByID(ctx context.Context, id string) (*domain.VirtualKey, error)
}

// JWTMappingServiceDeps configures dependencies for JWTMappingService.
type JWTMappingServiceDeps struct {
	Store       JWTMappingStore
	MappingRepo storage.JWTMappingRepository
	LookupRepo  storage.JWTMappingLookupRepository
	Audit       AuditRecorder
}

// JWTMappingService orchestrates JWT claim-to-virtual-key mapping CRUD.
type JWTMappingService struct {
	store       JWTMappingStore
	mappingRepo storage.JWTMappingRepository
	lookupRepo  storage.JWTMappingLookupRepository
	audit       AuditRecorder
}

// NewJWTMappingService constructs a JWTMappingService backed by narrow store contracts.
func NewJWTMappingService(deps JWTMappingServiceDeps) *JWTMappingService {
	return &JWTMappingService{
		store:       deps.Store,
		mappingRepo: deps.MappingRepo,
		lookupRepo:  deps.LookupRepo,
		audit:       deps.Audit,
	}
}

// Store returns the underlying JWTMappingStore for dynamic test-double identity checks.
func (s *JWTMappingService) Store() JWTMappingStore { return s.store }

// CreateJWTMappingInput defines parameters for creating a JWT key mapping.
type CreateJWTMappingInput struct {
	OrgID        string `json:"org_id"`
	Issuer       string `json:"issuer"`
	ClaimName    string `json:"claim_name"`
	ClaimValue   string `json:"claim_value"`
	VirtualKeyID string `json:"virtual_key_id"`
}

func errJWTMappingsUnsupported() *domain.GatewayError {
	return &domain.GatewayError{
		StatusCode: http.StatusNotImplemented,
		Type:       domain.ErrorTypeServer,
		Code:       "jwt_mappings_unsupported",
		Message:    "Configured storage repository does not support JWT key mappings",
	}
}

// CreateMapping validates tenant ownership, role ceilings, impersonation restrictions, and persists a JWT mapping.
func (s *JWTMappingService) CreateMapping(ctx context.Context, op *domain.OperatorContext, orgID string, in CreateJWTMappingInput) (*domain.JWTKeyMapping, error) {
	if orgID == "" {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "missing_org_id", Message: errMsgOrgIDRequired}
	}
	issuer := strings.TrimSpace(in.Issuer)
	claimName := strings.TrimSpace(in.ClaimName)
	claimValue := strings.TrimSpace(in.ClaimValue)
	vkID := strings.TrimSpace(in.VirtualKeyID)
	if issuer == "" || claimName == "" || claimValue == "" || vkID == "" {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_jwt_mapping",
			Message:    "issuer, claim_name, claim_value, and virtual_key_id are required",
		}
	}
	if s.mappingRepo == nil {
		return nil, errJWTMappingsUnsupported()
	}
	if err := s.validateTargetOrgAndKey(ctx, op, orgID, vkID); err != nil {
		return nil, err
	}
	mapping := &domain.JWTKeyMapping{
		OrgID:        orgID,
		Issuer:       issuer,
		ClaimName:    claimName,
		ClaimValue:   claimValue,
		VirtualKeyID: vkID,
	}
	if err := s.mappingRepo.CreateJWTKeyMapping(ctx, mapping); err != nil {
		return nil, conflictGatewayError(err, "jwt_mapping_conflict", "A JWT key mapping for this (org_id, issuer, claim_name, claim_value) already exists")
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, mapping.OrgID, "jwt_mapping.created", "jwt_key_mapping", mapping.ID, map[string]any{
			"issuer":         mapping.Issuer,
			"claim_name":     mapping.ClaimName,
			"claim_value":    mapping.ClaimValue,
			"virtual_key_id": mapping.VirtualKeyID,
		}, nil, mapping)
	}
	return mapping, nil
}

func (s *JWTMappingService) validateTargetOrgAndKey(ctx context.Context, op *domain.OperatorContext, orgID, vkID string) error {
	if _, err := s.store.GetOrganization(ctx, orgID); err != nil {
		return &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "organization_not_found", Message: "Organization not found"}
	}
	vk, err := s.store.GetVirtualKeyByID(ctx, vkID)
	if err != nil || vk == nil {
		return &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: errCodeVirtualKeyNotFound, Message: "Target virtual key not found"}
	}
	if vk.OrgID != orgID {
		return &domain.GatewayError{StatusCode: http.StatusForbidden, Type: domain.ErrorTypePermission, Code: errCodeCrossOrgAccessDenied, Message: "Target virtual key does not belong to the requested organization"}
	}
	if gwErr := ValidateOperatorCanMutateTargetRole(op, vk.Role, "jwt key mapping"); gwErr != nil {
		return gwErr
	}
	if vk.CanImpersonate && (op == nil || op.Role != domain.OperatorRolePlatformAdmin) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       errCodePlatformAdminRequired,
			Message:    "Only platform_admin can bind JWT mappings to impersonation-capable virtual keys",
		}
	}
	return nil
}

// ListMappings lists JWT key mappings for an organization.
func (s *JWTMappingService) ListMappings(ctx context.Context, orgID string) ([]*domain.JWTKeyMapping, error) {
	if s.mappingRepo == nil {
		return nil, errJWTMappingsUnsupported()
	}
	mappings, err := s.mappingRepo.ListJWTKeyMappings(ctx, orgID)
	if err != nil {
		return nil, err
	}
	if mappings == nil {
		return []*domain.JWTKeyMapping{}, nil
	}
	return mappings, nil
}

// LookupMapping retrieves a JWT key mapping by ID, using the optional direct-lookup capability when available.
func (s *JWTMappingService) LookupMapping(ctx context.Context, id string) (*domain.JWTKeyMapping, error) {
	if s.mappingRepo == nil {
		return nil, errJWTMappingsUnsupported()
	}
	if s.lookupRepo != nil {
		return s.lookupRepo.GetJWTKeyMapping(ctx, id)
	}
	list, err := s.mappingRepo.ListJWTKeyMappings(ctx, "")
	if err != nil {
		return nil, err
	}
	for _, m := range list {
		if m != nil && m.ID == id {
			return m, nil
		}
	}
	return nil, storage.ErrNotFound
}

// DeleteMapping deletes an authorized JWT key mapping and records an audit diff.
func (s *JWTMappingService) DeleteMapping(ctx context.Context, existing *domain.JWTKeyMapping) error {
	if s.mappingRepo == nil {
		return errJWTMappingsUnsupported()
	}
	if err := s.mappingRepo.DeleteJWTKeyMapping(ctx, existing.ID); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "jwt_mapping_not_found", Message: "JWT key mapping not found"}
		}
		return err
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, existing.OrgID, "jwt_mapping.deleted", "jwt_key_mapping", existing.ID, map[string]any{
			"issuer":         existing.Issuer,
			"claim_name":     existing.ClaimName,
			"claim_value":    existing.ClaimValue,
			"virtual_key_id": existing.VirtualKeyID,
		}, existing, nil)
	}
	return nil
}
