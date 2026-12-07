package controlplane

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// UpsertEndUserInput defines parameters for upserting an end user.
type UpsertEndUserInput struct {
	ID                string                   `json:"id,omitempty"`
	OrgID             string                   `json:"org_id"`
	EndUserID         string                   `json:"end_user_id"`
	Alias             string                   `json:"alias,omitempty"`
	MaxBudgetMicros   int64                    `json:"max_budget_micros,omitempty"`
	BudgetResetPeriod domain.BudgetResetPeriod `json:"budget_reset_period,omitempty"`
	BudgetResetAt     *time.Time               `json:"budget_reset_at,omitempty"`
	RPMLimit          int                      `json:"rpm_limit,omitempty"`
	TPMLimit          int                      `json:"tpm_limit,omitempty"`
	ITPMLimit         int                      `json:"itpm_limit,omitempty"`
	OTPMLimit         int                      `json:"otpm_limit,omitempty"`
	TPDLimit          int64                    `json:"tpd_limit,omitempty"`
	MaxConcurrent     int                      `json:"max_concurrent,omitempty"`
	AllowedModels     []string                 `json:"allowed_models,omitempty"`
	IsActive          *bool                    `json:"is_active,omitempty"`
	IsBlocked         *bool                    `json:"is_blocked,omitempty"`
	Metadata          map[string]string        `json:"metadata,omitempty"`
}

// UpsertTagInput defines parameters for upserting a quota tag.
type UpsertTagInput struct {
	ID                string                   `json:"id,omitempty"`
	OrgID             string                   `json:"org_id"`
	Tag               string                   `json:"tag"`
	Description       string                   `json:"description,omitempty"`
	MaxBudgetMicros   int64                    `json:"max_budget_micros,omitempty"`
	BudgetResetPeriod domain.BudgetResetPeriod `json:"budget_reset_period,omitempty"`
	BudgetResetAt     *time.Time               `json:"budget_reset_at,omitempty"`
	RPMLimit          int                      `json:"rpm_limit,omitempty"`
	TPMLimit          int                      `json:"tpm_limit,omitempty"`
	ITPMLimit         int                      `json:"itpm_limit,omitempty"`
	OTPMLimit         int                      `json:"otpm_limit,omitempty"`
	TPDLimit          int64                    `json:"tpd_limit,omitempty"`
	MaxConcurrent     int                      `json:"max_concurrent,omitempty"`
	AllowedModels     []string                 `json:"allowed_models,omitempty"`
	IsActive          *bool                    `json:"is_active,omitempty"`
	Metadata          map[string]string        `json:"metadata,omitempty"`
}

// UpsertModelAccessGroupInput defines parameters for upserting a model access group.
type UpsertModelAccessGroupInput struct {
	ID                string                           `json:"id,omitempty"`
	OrgID             string                           `json:"org_id"`
	Name              string                           `json:"name"`
	Description       string                           `json:"description,omitempty"`
	MaxBudgetMicros   int64                            `json:"max_budget_micros,omitempty"`
	BudgetResetPeriod domain.BudgetResetPeriod         `json:"budget_reset_period,omitempty"`
	BudgetResetAt     *time.Time                       `json:"budget_reset_at,omitempty"`
	RPMLimit          int                              `json:"rpm_limit,omitempty"`
	TPMLimit          int                              `json:"tpm_limit,omitempty"`
	ITPMLimit         int                              `json:"itpm_limit,omitempty"`
	OTPMLimit         int                              `json:"otpm_limit,omitempty"`
	TPDLimit          int64                            `json:"tpd_limit,omitempty"`
	MaxConcurrent     int                              `json:"max_concurrent,omitempty"`
	AllowedMCPServers []string                         `json:"allowed_mcp_servers,omitempty"`
	AllowedMCPTools   []string                         `json:"allowed_mcp_tools,omitempty"`
	AllowedA2AAgents  []string                         `json:"allowed_a2a_agents,omitempty"`
	IsActive          *bool                            `json:"is_active,omitempty"`
	Metadata          map[string]string                `json:"metadata,omitempty"`
	Members           []*domain.ModelAccessGroupMember `json:"members,omitempty"`
}

// AddModelAccessGroupMemberInput defines parameters for adding a member to a model access group.
type AddModelAccessGroupMemberInput struct {
	ID         string                            `json:"id,omitempty"`
	OrgID      *string                           `json:"org_id,omitempty"`
	MemberType domain.ModelAccessGroupMemberType `json:"member_type"`
	MemberID   string                            `json:"member_id"`
}

func errEndUsersUnsupported() *domain.GatewayError {
	return &domain.GatewayError{StatusCode: http.StatusNotImplemented, Type: domain.ErrorTypeServer, Code: "end_users_unsupported", Message: "Configured storage repository does not support end users"}
}

func errTagsUnsupported() *domain.GatewayError {
	return &domain.GatewayError{StatusCode: http.StatusNotImplemented, Type: domain.ErrorTypeServer, Code: "tags_unsupported", Message: "Configured storage repository does not support tags"}
}

func errModelAccessGroupsUnsupported() *domain.GatewayError {
	return &domain.GatewayError{StatusCode: http.StatusNotImplemented, Type: domain.ErrorTypeServer, Code: "model_access_groups_unsupported", Message: "Configured storage repository does not support model access groups"}
}

// SupportsEndUsers reports whether the backing repository supports end users.
func (s *QuotaAdminService) SupportsEndUsers() bool { return s.endUserRepo != nil }

// SupportsTags reports whether the backing repository supports tags.
func (s *QuotaAdminService) SupportsTags() bool { return s.tagRepo != nil }

// SupportsModelAccessGroups reports whether the backing repository supports model access groups.
func (s *QuotaAdminService) SupportsModelAccessGroups() bool { return s.magRepo != nil }

// UpsertEndUser validates and persists an end user record.
func (s *QuotaAdminService) UpsertEndUser(ctx context.Context, in UpsertEndUserInput) (*domain.EndUser, error) {
	if s.endUserRepo == nil {
		return nil, errEndUsersUnsupported()
	}
	isActive := true
	if in.IsActive != nil {
		isActive = *in.IsActive
	}
	if in.IsBlocked != nil && *in.IsBlocked {
		isActive = false
	}
	eu := &domain.EndUser{
		ID:                strings.TrimSpace(in.ID),
		OrgID:             in.OrgID,
		EndUserID:         strings.TrimSpace(in.EndUserID),
		Alias:             strings.TrimSpace(in.Alias),
		MaxBudgetMicros:   in.MaxBudgetMicros,
		BudgetResetPeriod: in.BudgetResetPeriod,
		BudgetResetAt:     in.BudgetResetAt,
		RPMLimit:          in.RPMLimit,
		TPMLimit:          in.TPMLimit,
		ITPMLimit:         in.ITPMLimit,
		OTPMLimit:         in.OTPMLimit,
		TPDLimit:          in.TPDLimit,
		MaxConcurrent:     in.MaxConcurrent,
		AllowedModels:     in.AllowedModels,
		IsActive:          isActive,
		Metadata:          in.Metadata,
	}
	if err := s.endUserRepo.UpsertEndUser(ctx, eu); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return nil, &domain.GatewayError{StatusCode: http.StatusConflict, Type: domain.ErrorTypeInvalidRequest, Code: "end_user_conflict", Message: err.Error()}
		}
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_end_user", Message: err.Error()}
	}
	if s.rbac != nil {
		s.rbac.InvalidateEndUser(ctx, eu.OrgID, eu.EndUserID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, eu.OrgID, "end_user.upserted", "end_user", eu.ID, map[string]any{
			"end_user_id": eu.EndUserID,
			fieldIsActive: eu.IsActive,
		}, nil, eu)
	}
	return eu, nil
}

// ListEndUsers lists end users matching filter.
func (s *QuotaAdminService) ListEndUsers(ctx context.Context, filter storage.EndUserFilter) ([]*domain.EndUser, error) {
	if s.endUserRepo == nil {
		return nil, errEndUsersUnsupported()
	}
	list, err := s.endUserRepo.ListEndUsers(ctx, filter)
	if err != nil {
		return nil, err
	}
	if list == nil {
		return []*domain.EndUser{}, nil
	}
	return list, nil
}

// ResolveEndUser resolves an end user by primary ID or (scopedOrg, externalID).
func (s *QuotaAdminService) ResolveEndUser(ctx context.Context, scopedOrg, idOrExt string) (*domain.EndUser, error) {
	if s.endUserRepo == nil {
		return nil, errEndUsersUnsupported()
	}
	eu, err := s.endUserRepo.GetEndUser(ctx, idOrExt)
	if err == nil && eu != nil {
		return eu, nil
	}
	if !errors.Is(err, storage.ErrNotFound) {
		return nil, err
	}
	if scopedOrg != "" {
		return s.endUserRepo.GetEndUserByExternalID(ctx, scopedOrg, idOrExt)
	}
	return nil, storage.ErrNotFound
}

// DeleteEndUser deletes an authorized end user and invalidates RBAC cache.
func (s *QuotaAdminService) DeleteEndUser(ctx context.Context, existing *domain.EndUser) error {
	if s.endUserRepo == nil {
		return errEndUsersUnsupported()
	}
	if err := s.endUserRepo.DeleteEndUser(ctx, existing.ID); err != nil {
		return err
	}
	if s.rbac != nil {
		s.rbac.InvalidateEndUser(ctx, existing.OrgID, existing.EndUserID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, existing.OrgID, "end_user.deleted", "end_user", existing.ID, map[string]any{
			"end_user_id": existing.EndUserID,
		}, existing, nil)
	}
	return nil
}

// UpsertTag validates and persists a quota tag.
func (s *QuotaAdminService) UpsertTag(ctx context.Context, in UpsertTagInput) (*domain.Tag, error) {
	if s.tagRepo == nil {
		return nil, errTagsUnsupported()
	}
	isActive := true
	if in.IsActive != nil {
		isActive = *in.IsActive
	}
	t := &domain.Tag{
		ID:                strings.TrimSpace(in.ID),
		OrgID:             in.OrgID,
		Tag:               strings.TrimSpace(in.Tag),
		Description:       strings.TrimSpace(in.Description),
		MaxBudgetMicros:   in.MaxBudgetMicros,
		BudgetResetPeriod: in.BudgetResetPeriod,
		BudgetResetAt:     in.BudgetResetAt,
		RPMLimit:          in.RPMLimit,
		TPMLimit:          in.TPMLimit,
		ITPMLimit:         in.ITPMLimit,
		OTPMLimit:         in.OTPMLimit,
		TPDLimit:          in.TPDLimit,
		MaxConcurrent:     in.MaxConcurrent,
		AllowedModels:     in.AllowedModels,
		IsActive:          isActive,
		Metadata:          in.Metadata,
	}
	if err := s.tagRepo.UpsertTag(ctx, t); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return nil, &domain.GatewayError{StatusCode: http.StatusConflict, Type: domain.ErrorTypeInvalidRequest, Code: "tag_conflict", Message: err.Error()}
		}
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_tag", Message: err.Error()}
	}
	if s.rbac != nil {
		s.rbac.InvalidatePolicyScope(ctx, "rbac_tags", t.OrgID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, t.OrgID, "tag.upserted", "tag", t.ID, map[string]any{
			"tag":         t.Tag,
			fieldIsActive: t.IsActive,
		}, nil, t)
	}
	return t, nil
}

// ListTags lists quota tags matching filter.
func (s *QuotaAdminService) ListTags(ctx context.Context, filter storage.TagFilter) ([]*domain.Tag, error) {
	if s.tagRepo == nil {
		return nil, errTagsUnsupported()
	}
	list, err := s.tagRepo.ListTags(ctx, filter)
	if err != nil {
		return nil, err
	}
	if list == nil {
		return []*domain.Tag{}, nil
	}
	return list, nil
}

// ResolveTag resolves a tag by ID or (scopedOrg, name).
func (s *QuotaAdminService) ResolveTag(ctx context.Context, scopedOrg, idOrName string) (*domain.Tag, error) {
	if s.tagRepo == nil {
		return nil, errTagsUnsupported()
	}
	t, err := s.tagRepo.GetTag(ctx, idOrName)
	if err == nil && t != nil {
		return t, nil
	}
	if !errors.Is(err, storage.ErrNotFound) {
		return nil, err
	}
	if scopedOrg != "" {
		return s.tagRepo.GetTagByName(ctx, scopedOrg, idOrName)
	}
	return nil, storage.ErrNotFound
}

// DeleteTag deletes an authorized tag and invalidates RBAC caches.
func (s *QuotaAdminService) DeleteTag(ctx context.Context, existing *domain.Tag) error {
	if s.tagRepo == nil {
		return errTagsUnsupported()
	}
	if err := s.tagRepo.DeleteTag(ctx, existing.ID); err != nil {
		return err
	}
	if s.rbac != nil {
		s.rbac.InvalidatePolicyScope(ctx, "rbac_tags", existing.OrgID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, existing.OrgID, "tag.deleted", "tag", existing.ID, map[string]any{
			"tag": existing.Tag,
		}, existing, nil)
	}
	return nil
}

// UpsertModelAccessGroup creates or updates a model access group and optional initial members.
func (s *QuotaAdminService) UpsertModelAccessGroup(ctx context.Context, in UpsertModelAccessGroupInput) (*domain.ModelAccessGroup, error) {
	if s.magRepo == nil {
		return nil, errModelAccessGroupsUnsupported()
	}
	isActive := true
	if in.IsActive != nil {
		isActive = *in.IsActive
	}
	group := &domain.ModelAccessGroup{
		ID:                strings.TrimSpace(in.ID),
		OrgID:             in.OrgID,
		Name:              strings.TrimSpace(in.Name),
		Description:       strings.TrimSpace(in.Description),
		MaxBudgetMicros:   in.MaxBudgetMicros,
		BudgetResetPeriod: in.BudgetResetPeriod,
		BudgetResetAt:     in.BudgetResetAt,
		RPMLimit:          in.RPMLimit,
		TPMLimit:          in.TPMLimit,
		ITPMLimit:         in.ITPMLimit,
		OTPMLimit:         in.OTPMLimit,
		TPDLimit:          in.TPDLimit,
		MaxConcurrent:     in.MaxConcurrent,
		AllowedMCPServers: in.AllowedMCPServers,
		AllowedMCPTools:   in.AllowedMCPTools,
		AllowedA2AAgents:  in.AllowedA2AAgents,
		IsActive:          isActive,
		Metadata:          in.Metadata,
	}
	if err := s.magRepo.UpsertModelAccessGroup(ctx, group); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return nil, &domain.GatewayError{StatusCode: http.StatusConflict, Type: domain.ErrorTypeInvalidRequest, Code: "model_access_group_conflict", Message: err.Error()}
		}
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_model_access_group", Message: err.Error()}
	}
	for _, m := range in.Members {
		if m == nil {
			continue
		}
		m.OrgID = group.OrgID
		m.GroupID = group.ID
		if err := s.magRepo.AddModelAccessGroupMember(ctx, m); err != nil {
			return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_model_access_group_member", Message: err.Error()}
		}
	}
	if members, err := s.magRepo.ListModelAccessGroupMembers(ctx, group.ID); err == nil {
		group.Members = members
	}
	if s.rbac != nil {
		s.rbac.InvalidatePolicyScope(ctx, "rbac_mag", group.OrgID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, group.OrgID, "model_access_group.upserted", "model_access_group", group.ID, map[string]any{
			fieldName:     group.Name,
			fieldIsActive: group.IsActive,
		}, nil, group)
	}
	return group, nil
}

// ListModelAccessGroups lists model access groups matching filter and hydrates their members.
func (s *QuotaAdminService) ListModelAccessGroups(ctx context.Context, filter storage.ModelAccessGroupFilter) ([]*domain.ModelAccessGroup, error) {
	if s.magRepo == nil {
		return nil, errModelAccessGroupsUnsupported()
	}
	list, err := s.magRepo.ListModelAccessGroups(ctx, filter)
	if err != nil {
		return nil, err
	}
	for _, g := range list {
		if g == nil {
			continue
		}
		if members, mErr := s.magRepo.ListModelAccessGroupMembers(ctx, g.ID); mErr == nil {
			g.Members = members
		}
	}
	if list == nil {
		return []*domain.ModelAccessGroup{}, nil
	}
	return list, nil
}

// ResolveModelAccessGroup resolves a model access group by ID or (scopedOrg, name).
func (s *QuotaAdminService) ResolveModelAccessGroup(ctx context.Context, scopedOrg, idOrName string) (*domain.ModelAccessGroup, error) {
	if s.magRepo == nil {
		return nil, errModelAccessGroupsUnsupported()
	}
	g, err := s.magRepo.GetModelAccessGroup(ctx, idOrName)
	if err == nil && g != nil {
		return g, nil
	}
	if !errors.Is(err, storage.ErrNotFound) {
		return nil, err
	}
	if scopedOrg != "" {
		return s.magRepo.GetModelAccessGroupByName(ctx, scopedOrg, idOrName)
	}
	return nil, storage.ErrNotFound
}

// HydrateModelAccessGroupMembers populates group.Members from storage if available.
func (s *QuotaAdminService) HydrateModelAccessGroupMembers(ctx context.Context, group *domain.ModelAccessGroup) {
	if s.magRepo == nil || group == nil {
		return
	}
	if members, err := s.magRepo.ListModelAccessGroupMembers(ctx, group.ID); err == nil {
		group.Members = members
	}
}

// DeleteModelAccessGroup deletes an authorized model access group and invalidates RBAC caches.
func (s *QuotaAdminService) DeleteModelAccessGroup(ctx context.Context, existing *domain.ModelAccessGroup) error {
	if s.magRepo == nil {
		return errModelAccessGroupsUnsupported()
	}
	if err := s.magRepo.DeleteModelAccessGroup(ctx, existing.ID); err != nil {
		return err
	}
	if s.rbac != nil {
		s.rbac.InvalidatePolicyScope(ctx, "rbac_mag", existing.OrgID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, existing.OrgID, "model_access_group.deleted", "model_access_group", existing.ID, map[string]any{
			fieldName: existing.Name,
		}, existing, nil)
	}
	return nil
}

// AddModelAccessGroupMember adds a member to an authorized model access group.
func (s *QuotaAdminService) AddModelAccessGroupMember(ctx context.Context, existing *domain.ModelAccessGroup, in AddModelAccessGroupMemberInput) (*domain.ModelAccessGroupMember, error) {
	if s.magRepo == nil {
		return nil, errModelAccessGroupsUnsupported()
	}
	member := &domain.ModelAccessGroupMember{
		ID:         strings.TrimSpace(in.ID),
		OrgID:      existing.OrgID,
		GroupID:    existing.ID,
		MemberType: in.MemberType,
		MemberID:   strings.TrimSpace(in.MemberID),
	}
	if err := s.magRepo.AddModelAccessGroupMember(ctx, member); err != nil {
		return nil, &domain.GatewayError{StatusCode: http.StatusBadRequest, Type: domain.ErrorTypeInvalidRequest, Code: "invalid_model_access_group_member", Message: err.Error()}
	}
	if s.rbac != nil {
		s.rbac.InvalidatePolicyScope(ctx, "rbac_mag", existing.OrgID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, existing.OrgID, "model_access_group_member.added", "model_access_group_member", member.ID, map[string]any{
			"group_id":    existing.ID,
			"member_type": member.MemberType,
			"member_id":   member.MemberID,
		}, nil, member)
	}
	return member, nil
}

// ListModelAccessGroupMembers lists all members of groupID.
func (s *QuotaAdminService) ListModelAccessGroupMembers(ctx context.Context, groupID string) ([]*domain.ModelAccessGroupMember, error) {
	if s.magRepo == nil {
		return nil, errModelAccessGroupsUnsupported()
	}
	members, err := s.magRepo.ListModelAccessGroupMembers(ctx, groupID)
	if err != nil {
		return nil, err
	}
	if members == nil {
		return []*domain.ModelAccessGroupMember{}, nil
	}
	return members, nil
}

// RemoveModelAccessGroupMember removes a member by ID or (memberType, memberID) tuple.
func (s *QuotaAdminService) RemoveModelAccessGroupMember(ctx context.Context, existing *domain.ModelAccessGroup, memberTypeRaw, memberID string) error {
	if s.magRepo == nil {
		return errModelAccessGroupsUnsupported()
	}
	var delErr error
	if memberTypeRaw != "" {
		delErr = s.magRepo.RemoveModelAccessGroupMemberByTuple(ctx, existing.ID, domain.ModelAccessGroupMemberType(strings.ToLower(memberTypeRaw)), memberID)
	} else {
		delErr = s.magRepo.RemoveModelAccessGroupMember(ctx, existing.ID, memberID)
	}
	if delErr != nil {
		if errors.Is(delErr, storage.ErrNotFound) {
			return &domain.GatewayError{StatusCode: http.StatusNotFound, Type: domain.ErrorTypeNotFound, Code: "model_access_group_member_not_found", Message: "Model access group member not found"}
		}
		return delErr
	}
	if s.rbac != nil {
		s.rbac.InvalidatePolicyScope(ctx, "rbac_mag", existing.OrgID)
	}
	if s.audit != nil {
		s.audit.AuditWithDiff(ctx, existing.OrgID, "model_access_group_member.removed", "model_access_group_member", memberID, map[string]any{
			"group_id": existing.ID,
		}, map[string]any{"group_id": existing.ID, "member_id": memberID}, nil)
	}
	return nil
}
