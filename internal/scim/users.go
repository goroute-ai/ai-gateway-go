package scim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// OperatorRoleRank returns the monotonic privilege rank for an operator role.
func OperatorRoleRank(role domain.OperatorRole) int {
	switch role {
	case domain.OperatorRolePlatformAdmin:
		return 50
	case domain.OperatorRoleOrgAdmin:
		return 40
	case domain.OperatorRoleTeamAdmin:
		return 30
	case domain.OperatorRole(domain.RoleServiceAccount):
		return 25
	case domain.OperatorRole(domain.RoleDeveloper):
		return 20
	case domain.OperatorRoleOrgViewer:
		return 15
	case domain.OperatorRole(domain.RoleViewer):
		return 10
	default:
		return 0
	}
}

// UserRoleRank returns the monotonic privilege rank for a gateway user role.
func UserRoleRank(role domain.Role) int {
	switch role {
	case domain.RolePlatformAdmin:
		return 50
	case domain.RoleOrgAdmin:
		return 40
	case domain.RoleTeamAdmin:
		return 30
	case domain.RoleServiceAccount:
		return 25
	case domain.RoleDeveloper:
		return 20
	case domain.RoleOrgViewer:
		return 15
	case domain.RoleViewer:
		return 10
	default:
		return 0
	}
}

// CanMutateUser verifies that the operator bound to ctx has sufficient rank to
// modify or deprovision existing.
func CanMutateUser(ctx context.Context, existing *domain.User) *Error {
	if existing == nil {
		return nil
	}
	op := auth.OperatorFromContext(ctx)
	if op == nil {
		return &Error{StatusCode: http.StatusForbidden, Detail: "Authenticated SCIM operator context is required"}
	}
	if op.Role == domain.OperatorRolePlatformAdmin {
		return nil
	}
	if existing.Role == domain.RolePlatformAdmin {
		return &Error{StatusCode: http.StatusForbidden, Detail: "Only platform_admin can modify or deprovision platform_admin users"}
	}
	if UserRoleRank(existing.Role) > OperatorRoleRank(op.Role) {
		return &Error{
			StatusCode: http.StatusForbidden,
			Detail:     fmt.Sprintf("Role %q cannot modify or deprovision a %q user", op.Role, existing.Role),
		}
	}
	return nil
}

// ListUsers returns a filtered, paginated SCIM ListResponse of users in orgID.
func (s *Service) ListUsers(ctx context.Context, orgID, filterStr string, startIndex, count int) (ListResponse, *Error) {
	users, err := s.store.ListUsers(ctx, orgID)
	if err != nil {
		return ListResponse{}, &Error{
			StatusCode: http.StatusInternalServerError,
			Detail:     "Failed to list SCIM users",
			Internal:   err,
		}
	}
	return filterAndPaginateList(
		users,
		filterStr,
		startIndex,
		count,
		func(u *domain.User) bool { return u != nil && u.OrgID == orgID },
		UserMatchesFilter,
		func(u *domain.User) UserResource { return s.ToUserResource(ctx, orgID, u) },
	)
}

// CreateUser provisions a new SCIM user within orgID after checking uniqueness
// and role-hierarchy constraints.
func (s *Service) CreateUser(ctx context.Context, orgID string, req UserRequest) (UserResource, *Error) {
	email := ExtractPrimaryEmail(req.Emails, req.UserName)
	if email == "" {
		return UserResource{}, &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidValue, Detail: "userName or emails.value is required"}
	}
	extID := strings.TrimSpace(req.ExternalID)

	if dupErr := s.checkUserUniqueness(ctx, orgID, email, extID); dupErr != nil {
		return UserResource{}, dupErr
	}

	active := true
	if req.Active != nil {
		active = *req.Active
	}
	role, roleErr := ResolveUserRole(req.Roles, auth.OperatorFromContext(ctx), nil, domain.RoleDeveloper, false)
	if roleErr != nil {
		return UserResource{}, roleErrorToSCIM(roleErr)
	}

	user := &domain.User{
		OrgID:             orgID,
		Email:             email,
		Name:              ExtractDisplayName(req.DisplayName, req.Name, email),
		Role:              role,
		SCIMExternalID:    extID,
		SCIMActive:        active,
		IsActive:          active,
		BudgetResetPeriod: domain.BudgetResetMonthly,
	}
	if err := s.store.CreateUser(ctx, user); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return UserResource{}, &Error{StatusCode: http.StatusConflict, SCIMType: ErrorTypeUniqueness, Detail: "user already exists in this organization"}
		}
		return UserResource{}, &Error{StatusCode: http.StatusBadRequest, Detail: err.Error()}
	}

	s.auditWithDiff(ctx, orgID, "scim.user.created", "user", user.ID, map[string]any{
		"email":            user.Email,
		"scim_external_id": user.SCIMExternalID,
		"scim_active":      user.SCIMActive,
	}, nil, user)
	return s.ToUserResource(ctx, orgID, user), nil
}

func (s *Service) checkUserUniqueness(ctx context.Context, orgID, email, extID string) *Error {
	if extID != "" {
		if scimRepo := s.capabilities().SCIM; scimRepo != nil {
			if existing, err := scimRepo.GetUserBySCIMExternalID(ctx, orgID, extID); err == nil && existing != nil {
				return &Error{StatusCode: http.StatusConflict, SCIMType: ErrorTypeUniqueness, Detail: fmt.Sprintf("user with externalId %q already exists", extID)}
			}
		}
	}
	existingUsers, err := s.store.ListUsers(ctx, orgID)
	if err != nil {
		return &Error{StatusCode: http.StatusInternalServerError, Detail: "Failed to list SCIM users", Internal: err}
	}
	for _, u := range existingUsers {
		if u == nil || u.OrgID != orgID {
			continue
		}
		if extID != "" && u.SCIMExternalID == extID {
			return &Error{StatusCode: http.StatusConflict, SCIMType: ErrorTypeUniqueness, Detail: fmt.Sprintf("user with externalId %q already exists", extID)}
		}
		if strings.EqualFold(u.Email, email) {
			return &Error{StatusCode: http.StatusConflict, SCIMType: ErrorTypeUniqueness, Detail: fmt.Sprintf("user with userName/email %q already exists", email)}
		}
	}
	return nil
}

// GetUser looks up a single SCIM user by ID or scim_external_id within orgID.
func (s *Service) GetUser(ctx context.Context, orgID, userID string) (UserResource, *Error) {
	user, err := s.lookupSCIMUser(ctx, orgID, strings.TrimSpace(userID))
	if err != nil {
		return UserResource{}, &Error{StatusCode: http.StatusNotFound, Detail: "User not found"}
	}
	return s.ToUserResource(ctx, orgID, user), nil
}

// ReplaceUser handles SCIM PUT /scim/v2/Users/{id}.
func (s *Service) ReplaceUser(ctx context.Context, orgID, userID string, req UserRequest) (UserResource, *Error) {
	existing, err := s.lookupSCIMUser(ctx, orgID, strings.TrimSpace(userID))
	if err != nil {
		return UserResource{}, &Error{StatusCode: http.StatusNotFound, Detail: "User not found"}
	}
	if mutErr := CanMutateUser(ctx, existing); mutErr != nil {
		return UserResource{}, mutErr
	}

	email := ExtractPrimaryEmail(req.Emails, req.UserName)
	if email == "" {
		return UserResource{}, &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidValue, Detail: "userName or emails.value is required"}
	}

	active := true
	if req.Active != nil {
		active = *req.Active
	}
	updated := *existing
	updated.Email = email
	updated.Name = ExtractDisplayName(req.DisplayName, req.Name, email)
	updated.SCIMExternalID = strings.TrimSpace(req.ExternalID)
	updated.SCIMActive = active
	updated.IsActive = active

	if len(req.Roles) > 0 {
		nextRole, roleErr := ResolveUserRole(req.Roles, auth.OperatorFromContext(ctx), existing, existing.Role, IsSelfTarget(ctx, existing))
		if roleErr != nil {
			return UserResource{}, roleErrorToSCIM(roleErr)
		}
		updated.Role = nextRole
	}

	if err := s.store.UpdateUser(ctx, &updated); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return UserResource{}, &Error{StatusCode: http.StatusConflict, SCIMType: ErrorTypeUniqueness, Detail: "user already exists in this organization"}
		}
		return UserResource{}, &Error{StatusCode: http.StatusBadRequest, Detail: err.Error()}
	}
	s.handleUserActiveTransition(ctx, orgID, existing, &updated)
	return s.ToUserResource(ctx, orgID, &updated), nil
}

// PatchUser applies RFC 7644 PATCH operations to a SCIM user.
func (s *Service) PatchUser(ctx context.Context, orgID, userID string, patch PatchRequest) (UserResource, *Error) {
	existing, err := s.lookupSCIMUser(ctx, orgID, strings.TrimSpace(userID))
	if err != nil {
		return UserResource{}, &Error{StatusCode: http.StatusNotFound, Detail: "User not found"}
	}
	if mutErr := CanMutateUser(ctx, existing); mutErr != nil {
		return UserResource{}, mutErr
	}

	isSelf := IsSelfTarget(ctx, existing)
	caller := auth.OperatorFromContext(ctx)
	updated := *existing
	for _, op := range patch.Operations {
		if patchErr := ApplyUserPatchOp(&updated, existing, op, caller, isSelf); patchErr != nil {
			if gwErr, ok := errors.AsType[*domain.GatewayError](patchErr); ok {
				return UserResource{}, &Error{StatusCode: gwErr.StatusCode, Detail: gwErr.Message}
			}
			return UserResource{}, &Error{StatusCode: http.StatusBadRequest, SCIMType: ErrorTypeInvalidValue, Detail: patchErr.Error()}
		}
	}

	if err := s.store.UpdateUser(ctx, &updated); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return UserResource{}, &Error{StatusCode: http.StatusConflict, SCIMType: ErrorTypeUniqueness, Detail: "user already exists in this organization"}
		}
		return UserResource{}, &Error{StatusCode: http.StatusBadRequest, Detail: err.Error()}
	}
	s.handleUserActiveTransition(ctx, orgID, existing, &updated)
	return s.ToUserResource(ctx, orgID, &updated), nil
}

// DeleteUser deprovisions a SCIM user, invalidating virtual keys and revoking sessions.
func (s *Service) DeleteUser(ctx context.Context, orgID, userID string) *Error {
	existing, err := s.lookupSCIMUser(ctx, orgID, strings.TrimSpace(userID))
	if err != nil {
		return &Error{StatusCode: http.StatusNotFound, Detail: "User not found"}
	}
	if mutErr := CanMutateUser(ctx, existing); mutErr != nil {
		return mutErr
	}

	updated := *existing
	updated.SCIMActive = false
	updated.IsActive = false
	if err := s.store.UpdateUser(ctx, &updated); err != nil {
		return &Error{StatusCode: http.StatusInternalServerError, Detail: "Failed to deprovision SCIM user", Internal: err}
	}
	s.revokeDeprovisionedUser(ctx, orgID, updated.ID)
	s.auditWithDiff(ctx, orgID, "scim.user.deprovisioned", "user", updated.ID, map[string]any{
		"email":            updated.Email,
		"scim_external_id": updated.SCIMExternalID,
		"scim_active":      false,
		"is_active":        false,
	}, existing, &updated)
	return nil
}

func (s *Service) revokeDeprovisionedUser(ctx context.Context, orgID, userID string) {
	if s.deps.AuthSvc != nil {
		s.deps.AuthSvc.InvalidateUserKeys(ctx, orgID, userID)
	}
	if s.deps.SessionMgr != nil {
		_ = s.deps.SessionMgr.RevokeAllUserSessions(ctx, userID)
	}
}

func (s *Service) handleUserActiveTransition(ctx context.Context, orgID string, prev, curr *domain.User) {
	if !curr.SCIMActive || !curr.IsActive {
		s.revokeDeprovisionedUser(ctx, orgID, curr.ID)
		s.auditWithDiff(ctx, orgID, "scim.user.deprovisioned", "user", curr.ID, map[string]any{
			"email":            curr.Email,
			"scim_external_id": curr.SCIMExternalID,
			"scim_active":      curr.SCIMActive,
			"is_active":        curr.IsActive,
		}, prev, curr)
		return
	}
	if prev != nil && (!prev.SCIMActive || !prev.IsActive) && curr.SCIMActive && curr.IsActive {
		if s.deps.AuthSvc != nil {
			s.deps.AuthSvc.InvalidateUserKeys(ctx, orgID, curr.ID)
		}
	}
	s.auditWithDiff(ctx, orgID, "scim.user.updated", "user", curr.ID, map[string]any{
		"email":            curr.Email,
		"scim_external_id": curr.SCIMExternalID,
		"scim_active":      curr.SCIMActive,
		"is_active":        curr.IsActive,
	}, prev, curr)
}

// ToUserResource converts a domain.User and its team memberships into a SCIM UserResource.
func (s *Service) ToUserResource(ctx context.Context, orgID string, u *domain.User) UserResource {
	groups := s.collectUserGroupRefs(ctx, orgID, u)

	var nameObj *Name
	if u.Name != "" {
		nameObj = &Name{Formatted: u.Name}
	}
	var emails []Email
	if u.Email != "" {
		emails = []Email{{Value: u.Email, Type: "work", Primary: true}}
	}
	return UserResource{
		Schemas:     []string{SchemaUser},
		ID:          u.ID,
		ExternalID:  u.SCIMExternalID,
		UserName:    u.Email,
		Name:        nameObj,
		DisplayName: u.Name,
		Emails:      emails,
		Active:      u.IsActive && u.SCIMActive,
		Groups:      groups,
		Roles:       []RoleRef{{Value: string(u.Role), Primary: true}},
		Meta: Meta{
			ResourceType: "User",
			Created:      FormatTime(u.CreatedAt),
			LastModified: FormatTime(u.UpdatedAt),
			Location:     "/scim/v2/Users/" + u.ID,
		},
	}
}

func (s *Service) collectUserGroupRefs(ctx context.Context, orgID string, u *domain.User) []GroupRef {
	var groups []GroupRef
	seenTeams := make(map[string]struct{})
	addTeam := func(teamID string) {
		if teamID == "" {
			return
		}
		if _, exists := seenTeams[teamID]; exists {
			return
		}
		seenTeams[teamID] = struct{}{}
		display := teamID
		if team, err := s.store.GetTeam(ctx, teamID); err == nil && team != nil && team.OrgID == orgID {
			display = team.Name
		}
		groups = append(groups, GroupRef{
			Value:   teamID,
			Display: display,
			Ref:     "/scim/v2/Groups/" + teamID,
		})
	}
	addTeam(u.TeamID)
	if pmRepo := s.capabilities().ProjectAndMembership; pmRepo != nil {
		if memberships, err := pmRepo.ListTeamMemberships(ctx, orgID, "", u.ID); err == nil {
			for _, m := range memberships {
				if m != nil {
					addTeam(m.TeamID)
				}
			}
		}
	}
	return groups
}

// ApplyUserPatchOp applies a single RFC 7644 PATCH operation to user u.
func ApplyUserPatchOp(u, existing *domain.User, op PatchOpDetail, caller *domain.OperatorContext, isSelf bool) error {
	opName := strings.ToLower(strings.TrimSpace(op.Op))
	if opName != PatchOpReplace && opName != PatchOpAdd && opName != PatchOpRemove {
		return fmt.Errorf("unsupported patch op %q", op.Op)
	}
	path := strings.TrimSpace(op.Path)
	if path == "" {
		return applyUserPatchObject(u, existing, op.Value, caller, isSelf)
	}
	return applyUserPatchPath(u, existing, opName, path, op.Value, caller, isSelf)
}

func applyUserPatchObject(u, existing *domain.User, raw json.RawMessage, caller *domain.OperatorContext, isSelf bool) error {
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return errors.New("invalid patch value object")
	}
	if err := applyUserPatchIdentityFields(u, body); err != nil {
		return err
	}
	if rawRoles, ok := body["roles"]; ok {
		return applyUserRolesJSON(u, existing, rawRoles, caller, isSelf)
	}
	return nil
}

func applyUserPatchIdentityFields(u *domain.User, body map[string]json.RawMessage) error {
	if rawActive, ok := body["active"]; ok {
		b, err := ParseBool(rawActive)
		if err != nil {
			return err
		}
		u.SCIMActive = b
		u.IsActive = b
	}
	if rawExt, ok := body["externalId"]; ok {
		var s string
		if err := json.Unmarshal(rawExt, &s); err != nil {
			return errors.New("invalid externalId")
		}
		u.SCIMExternalID = strings.TrimSpace(s)
	}
	if rawUserName, ok := body["userName"]; ok {
		var s string
		if err := json.Unmarshal(rawUserName, &s); err != nil || strings.TrimSpace(s) == "" {
			return errors.New("invalid userName")
		}
		u.Email = strings.TrimSpace(s)
	}
	if rawDisplay, ok := body["displayName"]; ok {
		var s string
		if err := json.Unmarshal(rawDisplay, &s); err != nil {
			return errors.New("invalid displayName")
		}
		u.Name = strings.TrimSpace(s)
	}
	if rawName, ok := body[attrName]; ok {
		if err := applyUserNameJSON(u, rawName); err != nil {
			return err
		}
	}
	if rawEmails, ok := body["emails"]; ok {
		if err := applyUserEmailsJSON(u, rawEmails); err != nil {
			return err
		}
	}
	return nil
}

func applyUserPatchPath(u, existing *domain.User, opName, path string, val json.RawMessage, caller *domain.OperatorContext, isSelf bool) error {
	lowerPath := strings.ToLower(path)
	switch {
	case lowerPath == "active":
		return applyUserPatchActive(u, opName, val)
	case lowerPath == "externalid":
		return applyUserPatchExternalID(u, opName, val)
	case lowerPath == "username" || lowerPath == "emails.value" || strings.HasPrefix(lowerPath, "emails["):
		return applyUserPatchEmail(u, lowerPath, val)
	case lowerPath == "displayname" || lowerPath == "name.formatted":
		return applyUserPatchDisplayName(u, val)
	case lowerPath == attrName:
		return applyUserNameJSON(u, val)
	case lowerPath == "emails":
		return applyUserEmailsJSON(u, val)
	case lowerPath == "roles":
		return applyUserRolesJSON(u, existing, val, caller, isSelf)
	default:
		return fmt.Errorf("unsupported patch path %q", path)
	}
}

func applyUserPatchActive(u *domain.User, opName string, val json.RawMessage) error {
	if opName == PatchOpRemove {
		u.SCIMActive = false
		u.IsActive = false
		return nil
	}
	b, err := ParseBool(val)
	if err != nil {
		return err
	}
	u.SCIMActive = b
	u.IsActive = b
	return nil
}

func applyUserPatchExternalID(u *domain.User, opName string, val json.RawMessage) error {
	if opName == PatchOpRemove {
		u.SCIMExternalID = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(val, &s); err != nil {
		return errors.New("invalid externalId")
	}
	u.SCIMExternalID = strings.TrimSpace(s)
	return nil
}

func applyUserPatchEmail(u *domain.User, lowerPath string, val json.RawMessage) error {
	var s string
	if err := json.Unmarshal(val, &s); err != nil || strings.TrimSpace(s) == "" {
		if lowerPath == "username" {
			return errors.New("invalid userName")
		}
		return errors.New("invalid email value")
	}
	u.Email = strings.TrimSpace(s)
	return nil
}

func applyUserPatchDisplayName(u *domain.User, val json.RawMessage) error {
	var s string
	if err := json.Unmarshal(val, &s); err != nil {
		return errors.New("invalid displayName")
	}
	u.Name = strings.TrimSpace(s)
	return nil
}

func applyUserNameJSON(u *domain.User, raw json.RawMessage) error {
	var n Name
	if err := json.Unmarshal(raw, &n); err != nil {
		return errors.New("invalid name")
	}
	if dn := ExtractDisplayName("", &n, ""); dn != "" {
		u.Name = dn
	}
	return nil
}

func applyUserEmailsJSON(u *domain.User, raw json.RawMessage) error {
	var emails []Email
	if err := json.Unmarshal(raw, &emails); err != nil {
		return errors.New("invalid emails")
	}
	if em := ExtractPrimaryEmail(emails, ""); em != "" {
		u.Email = em
	}
	return nil
}

func applyUserRolesJSON(u, existing *domain.User, raw json.RawMessage, caller *domain.OperatorContext, isSelf bool) error {
	var roles []RoleRef
	if err := json.Unmarshal(raw, &roles); err != nil {
		return errors.New("invalid roles")
	}
	nextRole, roleErr := ResolveUserRole(roles, caller, existing, u.Role, isSelf)
	if roleErr != nil {
		return roleErr
	}
	u.Role = nextRole
	return nil
}

// ExtractPrimaryEmail resolves the primary email from SCIM emails or falls back to userName.
func ExtractPrimaryEmail(emails []Email, userName string) string {
	for _, em := range emails {
		if em.Primary && strings.TrimSpace(em.Value) != "" {
			return strings.TrimSpace(em.Value)
		}
	}
	for _, em := range emails {
		if strings.TrimSpace(em.Value) != "" {
			return strings.TrimSpace(em.Value)
		}
	}
	return strings.TrimSpace(userName)
}

// ExtractDisplayName resolves a display name from displayName, Name, or fallback.
func ExtractDisplayName(displayName string, name *Name, fallback string) string {
	if strings.TrimSpace(displayName) != "" {
		return strings.TrimSpace(displayName)
	}
	if name != nil {
		if strings.TrimSpace(name.Formatted) != "" {
			return strings.TrimSpace(name.Formatted)
		}
		combined := strings.TrimSpace(strings.TrimSpace(name.GivenName) + " " + strings.TrimSpace(name.FamilyName))
		if combined != "" {
			return combined
		}
	}
	return strings.TrimSpace(fallback)
}

// ResolveUserRole validates role assignment against SCIM privilege hierarchy
// and self-role-change restrictions.
func ResolveUserRole(
	roles []RoleRef,
	caller *domain.OperatorContext,
	existing *domain.User,
	fallback domain.Role,
	isSelf bool,
) (domain.Role, error) {
	for _, r := range roles {
		candidate := domain.Role(strings.ToLower(strings.TrimSpace(r.Value)))
		if !isSupportedSCIMRole(candidate) {
			continue
		}
		if err := authorizeSCIMRoleAssignment(candidate, caller, existing, isSelf); err != nil {
			return "", err
		}
		return candidate, nil
	}
	if fallback != "" {
		return fallback, nil
	}
	return domain.RoleDeveloper, nil
}

func isSupportedSCIMRole(role domain.Role) bool {
	switch role {
	case domain.RolePlatformAdmin, domain.RoleOrgAdmin, domain.RoleOrgViewer,
		domain.RoleTeamAdmin, domain.RoleDeveloper, domain.RoleServiceAccount, domain.RoleViewer:
		return true
	default:
		return false
	}
}

func authorizeSCIMRoleAssignment(candidate domain.Role, caller *domain.OperatorContext, existing *domain.User, isSelf bool) error {
	if isSelf && (existing == nil || candidate != existing.Role) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "scim_self_role_change_forbidden",
			Message:    "SCIM callers cannot change their own role",
		}
	}
	if caller == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "scim_role_assignment_forbidden",
			Message:    "Authenticated SCIM operator context is required to assign roles",
		}
	}
	if existing != nil && candidate == existing.Role {
		return nil
	}
	if caller.Role == domain.OperatorRolePlatformAdmin {
		return nil
	}
	if UserRoleRank(candidate) >= OperatorRoleRank(caller.Role) {
		return &domain.GatewayError{
			StatusCode: http.StatusForbidden,
			Type:       domain.ErrorTypePermission,
			Code:       "scim_role_assignment_forbidden",
			Message:    fmt.Sprintf("SCIM caller with role %q cannot assign role %q", caller.Role, candidate),
		}
	}
	return nil
}

func roleErrorToSCIM(err error) *Error {
	if gwErr, ok := errors.AsType[*domain.GatewayError](err); ok {
		return &Error{StatusCode: gwErr.StatusCode, Detail: gwErr.Message}
	}
	return &Error{StatusCode: http.StatusForbidden, Detail: err.Error()}
}
