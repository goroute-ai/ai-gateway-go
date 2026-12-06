package scim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// ListGroups returns a filtered, paginated SCIM ListResponse of teams in orgID.
func (s *Service) ListGroups(ctx context.Context, orgID, filterStr string, startIndex, count int) (ListResponse, *Error) {
	teams, err := s.store.ListTeams(ctx, orgID)
	if err != nil {
		return ListResponse{}, &Error{
			StatusCode: http.StatusInternalServerError,
			Detail:     "Failed to list SCIM groups",
			Internal:   err,
		}
	}
	return filterAndPaginateList(
		teams,
		filterStr,
		startIndex,
		count,
		func(t *domain.Team) bool { return t != nil && t.OrgID == orgID },
		GroupMatchesFilter,
		func(t *domain.Team) GroupResource { return s.ToGroupResource(ctx, orgID, t) },
	)
}

// CreateGroup creates a SCIM group (gateway Team) and synchronizes initial members.
func (s *Service) CreateGroup(ctx context.Context, orgID string, req GroupRequest) (GroupResource, *Error) {
	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		return GroupResource{}, &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidValue, Detail: "displayName is required"}
	}
	if dupErr := s.checkGroupNameConflict(ctx, orgID, displayName, ""); dupErr != nil {
		return GroupResource{}, dupErr
	}

	team := &domain.Team{
		OrgID:             orgID,
		Name:              displayName,
		BudgetResetPeriod: domain.BudgetResetMonthly,
		IsActive:          true,
	}
	if err := s.store.CreateTeam(ctx, team); err != nil {
		return GroupResource{}, &Error{StatusCode: http.StatusBadRequest, Detail: err.Error()}
	}
	if err := s.syncGroupMembers(ctx, orgID, team.ID, req.Members, true); err != nil {
		_ = s.store.DeleteTeam(ctx, team.ID)
		return GroupResource{}, &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidValue, Detail: err.Error()}
	}
	s.auditWithDiff(ctx, orgID, "scim.group.created", "team", team.ID, map[string]any{
		attrName:       team.Name,
		"member_count": len(req.Members),
	}, nil, team)
	return s.ToGroupResource(ctx, orgID, team), nil
}

// GetGroup retrieves a single SCIM group scoped to orgID.
func (s *Service) GetGroup(ctx context.Context, orgID, teamID string) (GroupResource, *Error) {
	team, err := s.store.GetTeam(ctx, strings.TrimSpace(teamID))
	if err != nil || team == nil || team.OrgID != orgID {
		return GroupResource{}, &Error{StatusCode: http.StatusNotFound, Detail: "Group not found"}
	}
	return s.ToGroupResource(ctx, orgID, team), nil
}

// ReplaceGroup handles SCIM PUT /scim/v2/Groups/{id} using transactional UpdateSCIMGroup.
func (s *Service) ReplaceGroup(ctx context.Context, orgID, teamID string, req GroupRequest) (GroupResource, *Error) {
	existing, err := s.store.GetTeam(ctx, strings.TrimSpace(teamID))
	if err != nil || existing == nil || existing.OrgID != orgID {
		return GroupResource{}, &Error{StatusCode: http.StatusNotFound, Detail: "Group not found"}
	}

	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		return GroupResource{}, &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidValue, Detail: "displayName is required"}
	}
	if displayName != existing.Name {
		if dupErr := s.checkGroupNameConflict(ctx, orgID, displayName, existing.ID); dupErr != nil {
			return GroupResource{}, dupErr
		}
	}

	prevMembers := s.collectGroupMemberIDs(ctx, orgID, existing.ID)
	newMembers := ExtractMemberIDs(req.Members)
	updated := *existing
	updated.Name = displayName
	if updErr := s.updateGroupTransactional(ctx, &updated, newMembers, true); updErr != nil {
		return GroupResource{}, updErr
	}
	s.invalidateGroupCaches(ctx, orgID, updated.ID, prevMembers, newMembers)
	s.auditWithDiff(ctx, orgID, "scim.group.updated", "team", updated.ID, map[string]any{
		attrName:       updated.Name,
		"member_count": len(req.Members),
	}, existing, &updated)
	return s.ToGroupResource(ctx, orgID, &updated), nil
}

// PatchGroup applies RFC 7644 PATCH operations to a SCIM group and commits
// changes atomically via UpdateSCIMGroup.
func (s *Service) PatchGroup(ctx context.Context, orgID, teamID string, patch PatchRequest) (GroupResource, *Error) {
	existing, err := s.store.GetTeam(ctx, strings.TrimSpace(teamID))
	if err != nil || existing == nil || existing.OrgID != orgID {
		return GroupResource{}, &Error{StatusCode: http.StatusNotFound, Detail: "Group not found"}
	}

	updated := *existing
	prevMembers := s.collectGroupMemberIDs(ctx, orgID, existing.ID)
	currentMembers := append([]string(nil), prevMembers...)
	membersChanged := false

	for _, op := range patch.Operations {
		nextMembers, changed, patchErr := applyGroupPatchOp(&updated, currentMembers, op)
		if patchErr != nil {
			return GroupResource{}, patchErr
		}
		currentMembers = nextMembers
		if changed {
			membersChanged = true
		}
	}

	if updated.Name != existing.Name {
		if dupErr := s.checkGroupNameConflict(ctx, orgID, updated.Name, existing.ID); dupErr != nil {
			return GroupResource{}, dupErr
		}
	}
	if updErr := s.updateGroupTransactional(ctx, &updated, currentMembers, membersChanged); updErr != nil {
		return GroupResource{}, updErr
	}
	if membersChanged {
		s.invalidateGroupCaches(ctx, orgID, updated.ID, prevMembers, currentMembers)
	} else {
		s.invalidateGroupCaches(ctx, orgID, updated.ID, nil, nil)
	}
	s.auditWithDiff(ctx, orgID, "scim.group.patched", "team", updated.ID, map[string]any{
		attrName:       updated.Name,
		"member_count": len(currentMembers),
	}, existing, &updated)
	return s.ToGroupResource(ctx, orgID, &updated), nil
}

func applyGroupPatchOp(updated *domain.Team, currentMembers []string, op PatchOpDetail) ([]string, bool, *Error) {
	opName := strings.ToLower(strings.TrimSpace(op.Op))
	path := strings.TrimSpace(op.Path)
	lowerPath := strings.ToLower(path)

	switch {
	case path == "":
		return applyGroupPatchBody(updated, currentMembers, opName, op.Value)
	case lowerPath == "displayname":
		var name string
		if err := json.Unmarshal(op.Value, &name); err != nil || strings.TrimSpace(name) == "" {
			return nil, false, &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidValue, Detail: "invalid displayName value"}
		}
		updated.Name = strings.TrimSpace(name)
		return currentMembers, false, nil
	case lowerPath == "members":
		return applyGroupMembersPathPatch(currentMembers, opName, op.Op, op.Value)
	case strings.HasPrefix(lowerPath, "members["):
		return applyGroupMemberFilterPatch(currentMembers, opName, op.Op, path)
	default:
		return nil, false, &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidPath, Detail: fmt.Sprintf("unsupported patch path %q", path)}
	}
}

func applyGroupPatchBody(updated *domain.Team, currentMembers []string, opName string, raw json.RawMessage) ([]string, bool, *Error) {
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, false, &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidValue, Detail: "invalid patch value object"}
	}
	if rawName, ok := body["displayName"]; ok {
		var name string
		if err := json.Unmarshal(rawName, &name); err != nil || strings.TrimSpace(name) == "" {
			return nil, false, &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidValue, Detail: "invalid displayName in patch"}
		}
		updated.Name = strings.TrimSpace(name)
	}
	rawMembers, hasMembers := body["members"]
	if !hasMembers {
		return currentMembers, false, nil
	}
	var refs []MemberRef
	if err := json.Unmarshal(rawMembers, &refs); err != nil {
		return nil, false, &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidValue, Detail: "invalid members in patch"}
	}
	switch opName {
	case PatchOpAdd:
		return MergeMemberIDs(currentMembers, refs), true, nil
	case PatchOpRemove:
		return RemoveMemberIDs(currentMembers, refs), true, nil
	default:
		return ExtractMemberIDs(refs), true, nil
	}
}

func applyGroupMembersPathPatch(currentMembers []string, opName, rawOp string, val json.RawMessage) ([]string, bool, *Error) {
	if opName == PatchOpRemove && len(val) == 0 {
		return nil, true, nil
	}
	var refs []MemberRef
	if err := json.Unmarshal(val, &refs); err != nil {
		return nil, false, &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidValue, Detail: "invalid members value"}
	}
	switch opName {
	case PatchOpReplace:
		return ExtractMemberIDs(refs), true, nil
	case PatchOpAdd:
		return MergeMemberIDs(currentMembers, refs), true, nil
	case PatchOpRemove:
		return RemoveMemberIDs(currentMembers, refs), true, nil
	default:
		return nil, false, &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidValue, Detail: fmt.Sprintf("unsupported patch op %q", rawOp)}
	}
}

func applyGroupMemberFilterPatch(currentMembers []string, opName, rawOp, path string) ([]string, bool, *Error) {
	memberID, ok := ExtractMemberFilterValue(path)
	if !ok {
		return nil, false, &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidPath, Detail: fmt.Sprintf("unsupported member filter path %q", path)}
	}
	if opName != PatchOpRemove {
		return nil, false, &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidValue, Detail: fmt.Sprintf("unsupported op %q for member filter path", rawOp)}
	}
	return RemoveMemberIDs(currentMembers, []MemberRef{{Value: memberID}}), true, nil
}

// DeleteGroup deletes a SCIM group after verifying it holds no active virtual
// keys, then repairs users whose primary TeamID pointed to the deleted group.
func (s *Service) DeleteGroup(ctx context.Context, orgID, teamID string) *Error {
	existing, err := s.store.GetTeam(ctx, strings.TrimSpace(teamID))
	if err != nil || existing == nil || existing.OrgID != orgID {
		return &Error{StatusCode: http.StatusNotFound, Detail: "Group not found"}
	}

	keys, err := s.store.ListVirtualKeys(ctx, orgID)
	if err != nil {
		return &Error{StatusCode: http.StatusInternalServerError, Detail: "Failed to check group virtual keys", Internal: err}
	}
	now := time.Now().UTC()
	for _, vk := range keys {
		if vk != nil && vk.TeamID == existing.ID && isVirtualKeyActive(vk, now) {
			return &Error{StatusCode: http.StatusConflict, Detail: "Cannot delete group while it still has active virtual keys"}
		}
	}

	if err := s.store.DeleteTeam(ctx, existing.ID); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return &Error{StatusCode: http.StatusConflict, Detail: "Group cannot be deleted due to active references"}
		}
		return &Error{StatusCode: http.StatusInternalServerError, Detail: "Failed to delete SCIM group", Internal: err}
	}

	s.reassignUsersAfterGroupDelete(ctx, orgID, existing.ID)
	if s.deps.AuthSvc != nil {
		s.deps.AuthSvc.InvalidateTeam(ctx, existing.ID)
		s.deps.AuthSvc.InvalidateOrg(ctx, orgID)
	}
	s.auditWithDiff(ctx, orgID, "scim.group.deleted", "team", existing.ID, map[string]any{
		attrName: existing.Name,
	}, existing, nil)
	return nil
}

func (s *Service) reassignUsersAfterGroupDelete(ctx context.Context, orgID, deletedTeamID string) {
	users, err := s.store.ListUsers(ctx, orgID)
	if err != nil {
		return
	}
	pmRepo := s.capabilities().ProjectAndMembership
	for _, u := range users {
		if u == nil || u.OrgID != orgID || u.TeamID != deletedTeamID {
			continue
		}
		cp := *u
		cp.TeamID = s.findFallbackTeamID(ctx, pmRepo, orgID, u.ID, deletedTeamID)
		_ = s.store.UpdateUser(ctx, &cp)
	}
}

func (s *Service) findFallbackTeamID(ctx context.Context, pmRepo storage.ProjectAndMembershipRepository, orgID, userID, excludeTeamID string) string {
	if pmRepo == nil {
		return ""
	}
	ms, err := pmRepo.ListTeamMemberships(ctx, orgID, "", userID)
	if err != nil {
		return ""
	}
	for _, m := range ms {
		if m != nil && m.TeamID != excludeTeamID {
			return m.TeamID
		}
	}
	return ""
}

func (s *Service) checkGroupNameConflict(ctx context.Context, orgID, displayName, excludeID string) *Error {
	scimRepo := s.capabilities().SCIM
	if scimRepo == nil {
		return nil
	}
	existing, err := scimRepo.GetTeamByName(ctx, orgID, displayName)
	if err == nil && existing != nil && existing.ID != excludeID {
		return &Error{StatusCode: http.StatusConflict, SCIMType: ErrorTypeUniqueness, Detail: fmt.Sprintf("group %q already exists", displayName)}
	}
	return nil
}

func (s *Service) updateGroupTransactional(ctx context.Context, group *domain.Team, members []string, replace bool) *Error {
	repo := s.capabilities().SCIM
	if repo == nil {
		return &Error{StatusCode: http.StatusServiceUnavailable, Detail: "SCIM group updates are unavailable"}
	}
	if err := repo.UpdateSCIMGroup(ctx, group, members, replace); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return &Error{StatusCode: http.StatusConflict, Detail: "Group changed or the name is already in use"}
		}
		return &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidValue, Detail: "Could not apply group update"}
	}
	return nil
}

func (s *Service) invalidateGroupCaches(ctx context.Context, orgID, teamID string, prevMembers, nextMembers []string) {
	if s.deps.AuthSvc != nil {
		s.deps.AuthSvc.InvalidateTeam(ctx, teamID)
		seen := make(map[string]struct{}, len(prevMembers)+len(nextMembers))
		for _, uid := range prevMembers {
			invalidateUniqueUser(ctx, s.deps.AuthSvc, orgID, uid, seen)
		}
		for _, uid := range nextMembers {
			invalidateUniqueUser(ctx, s.deps.AuthSvc, orgID, uid, seen)
		}
	}
	if s.deps.RBAC != nil {
		s.deps.RBAC.InvalidateAccessGroupRules(ctx, orgID)
	}
}

func invalidateUniqueUser(ctx context.Context, authSvc *auth.Service, orgID, uid string, seen map[string]struct{}) {
	if uid == "" {
		return
	}
	if _, ok := seen[uid]; ok {
		return
	}
	seen[uid] = struct{}{}
	authSvc.InvalidateUserKeys(ctx, orgID, uid)
}

// ToGroupResource converts a domain.Team and its members into a SCIM GroupResource.
func (s *Service) ToGroupResource(ctx context.Context, orgID string, t *domain.Team) GroupResource {
	memberIDs := s.collectGroupMemberIDs(ctx, orgID, t.ID)
	members := make([]MemberRef, 0, len(memberIDs))
	for _, uid := range memberIDs {
		display := uid
		if u, err := s.lookupUserByID(ctx, uid); err == nil && u != nil && u.OrgID == orgID {
			if u.Name != "" {
				display = u.Name
			} else if u.Email != "" {
				display = u.Email
			}
		}
		members = append(members, MemberRef{
			Value:   uid,
			Display: display,
			Ref:     "/scim/v2/Users/" + uid,
		})
	}
	return GroupResource{
		Schemas:     []string{SchemaGroup},
		ID:          t.ID,
		DisplayName: t.Name,
		Members:     members,
		Meta: Meta{
			ResourceType: "Group",
			Created:      FormatTime(t.CreatedAt),
			LastModified: FormatTime(t.UpdatedAt),
			Location:     "/scim/v2/Groups/" + t.ID,
		},
	}
}

func (s *Service) collectGroupMemberIDs(ctx context.Context, orgID, teamID string) []string {
	seen := make(map[string]struct{})
	var ids []string
	add := func(uid string) {
		uid = strings.TrimSpace(uid)
		if uid == "" {
			return
		}
		if _, ok := seen[uid]; !ok {
			seen[uid] = struct{}{}
			ids = append(ids, uid)
		}
	}
	if pmRepo := s.capabilities().ProjectAndMembership; pmRepo != nil {
		if memberships, err := pmRepo.ListTeamMemberships(ctx, orgID, teamID, ""); err == nil {
			for _, m := range memberships {
				if m != nil && m.OrgID == orgID && m.TeamID == teamID {
					add(m.UserID)
				}
			}
		}
	}
	if users, err := s.store.ListUsers(ctx, orgID); err == nil {
		for _, u := range users {
			if u != nil && u.OrgID == orgID && u.TeamID == teamID {
				add(u.ID)
			}
		}
	}
	return ids
}

func (s *Service) syncGroupMembers(ctx context.Context, orgID, teamID string, desiredRefs []MemberRef, replace bool) error {
	desired, desiredUsers, err := s.resolveDesiredGroupUsers(ctx, orgID, desiredRefs)
	if err != nil {
		return err
	}
	pmRepo := s.capabilities().ProjectAndMembership
	if replace {
		s.removeStaleGroupMembers(ctx, pmRepo, orgID, teamID, desired)
	}
	return s.attachDesiredGroupMembers(ctx, pmRepo, orgID, teamID, desiredUsers)
}

func (s *Service) resolveDesiredGroupUsers(ctx context.Context, orgID string, desiredRefs []MemberRef) (map[string]struct{}, []*domain.User, error) {
	desired := make(map[string]struct{}, len(desiredRefs))
	desiredUsers := make([]*domain.User, 0, len(desiredRefs))
	for _, ref := range desiredRefs {
		uid := strings.TrimSpace(ref.Value)
		if uid == "" {
			continue
		}
		if _, dup := desired[uid]; dup {
			continue
		}
		u, err := s.lookupSCIMUser(ctx, orgID, uid)
		if err != nil || u == nil || u.OrgID != orgID {
			return nil, nil, fmt.Errorf("member user %q not found in organization", uid)
		}
		desired[u.ID] = struct{}{}
		desiredUsers = append(desiredUsers, u)
	}
	return desired, desiredUsers, nil
}

func (s *Service) removeStaleGroupMembers(ctx context.Context, pmRepo storage.ProjectAndMembershipRepository, orgID, teamID string, desired map[string]struct{}) {
	for _, uid := range s.collectGroupMemberIDs(ctx, orgID, teamID) {
		if _, keep := desired[uid]; keep {
			continue
		}
		if pmRepo != nil {
			_ = pmRepo.DeleteTeamMembership(ctx, teamID, uid)
		}
		if u, err := s.lookupUserByID(ctx, uid); err == nil && u != nil && u.OrgID == orgID && u.TeamID == teamID {
			cp := *u
			cp.TeamID = s.findFallbackTeamID(ctx, pmRepo, orgID, uid, teamID)
			_ = s.store.UpdateUser(ctx, &cp)
		}
	}
}

func (s *Service) attachDesiredGroupMembers(ctx context.Context, pmRepo storage.ProjectAndMembershipRepository, orgID, teamID string, desiredUsers []*domain.User) error {
	for _, u := range desiredUsers {
		if pmRepo != nil {
			role := u.Role
			if role == "" {
				role = domain.RoleDeveloper
			}
			if existingM, err := pmRepo.GetTeamMembership(ctx, teamID, u.ID); err != nil || existingM == nil {
				if err := pmRepo.UpsertTeamMembership(ctx, &domain.TeamMembership{
					OrgID:  orgID,
					TeamID: teamID,
					UserID: u.ID,
					Role:   role,
				}); err != nil {
					return err
				}
			}
		}
		if u.TeamID == "" {
			cp := *u
			cp.TeamID = teamID
			if err := s.store.UpdateUser(ctx, &cp); err != nil {
				return err
			}
		}
	}
	return nil
}

func isVirtualKeyActive(vk *domain.VirtualKey, now time.Time) bool {
	if vk == nil || !vk.IsActive {
		return false
	}
	if vk.ExpiresAt != nil && !now.Before(*vk.ExpiresAt) {
		return false
	}
	return true
}
