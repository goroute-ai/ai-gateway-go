package gateway

import (
	"context"
	"net/http"
	"net/url"
	"strings"
)

func adminListData[T any](ctx context.Context, c *Client, path string) ([]T, error) {
	res, err := doJSON[struct {
		Data []T `json:"data"`
	}](c, ctx, http.MethodGet, path, c.adminKey(), nil)
	if err != nil {
		return nil, err
	}
	return res.Data, nil
}

func appendOrgIDQuery(path, orgID string) string {
	if trimmed := strings.TrimSpace(orgID); trimmed != "" {
		return path + "?org_id=" + url.QueryEscape(trimmed)
	}
	return path
}

func resolveAdminOrgID(orgID string) string {
	if trimmed := strings.TrimSpace(orgID); trimmed != "" {
		return trimmed
	}
	return "org_default"
}

// CreateOrganization creates a new organization via `POST /admin/v1/organizations`.
func (c *Client) CreateOrganization(ctx context.Context, req OrganizationCreateRequest) (*OrganizationConfig, error) {
	return doJSON[OrganizationConfig](c, ctx, http.MethodPost, "/admin/v1/organizations", c.adminKey(), req)
}

// ListOrganizations lists organizations visible to the caller via `GET /admin/v1/organizations`.
func (c *Client) ListOrganizations(ctx context.Context) ([]OrganizationConfig, error) {
	return adminListData[OrganizationConfig](ctx, c, "/admin/v1/organizations")
}

// UpdateOrganization updates an organization's settings via `PUT /admin/v1/organizations/{orgID}`.
func (c *Client) UpdateOrganization(ctx context.Context, orgID string, req OrganizationUpdateRequest) (*OrganizationConfig, error) {
	return doJSON[OrganizationConfig](c, ctx, http.MethodPut, "/admin/v1/organizations/"+url.PathEscape(orgID), c.adminKey(), req)
}

// CreateTeam creates a new team via `POST /admin/v1/teams`.
func (c *Client) CreateTeam(ctx context.Context, req TeamCreateRequest) (*TeamConfig, error) {
	return doJSON[TeamConfig](c, ctx, http.MethodPost, "/admin/v1/teams", c.adminKey(), req)
}

// ListTeams lists teams (optionally filtered by org_id) via `GET /admin/v1/teams`.
func (c *Client) ListTeams(ctx context.Context, orgID string) ([]TeamConfig, error) {
	return adminListData[TeamConfig](ctx, c, appendOrgIDQuery("/admin/v1/teams", orgID))
}

// CreateUser creates a new user via `POST /admin/v1/users`.
func (c *Client) CreateUser(ctx context.Context, req UserCreateRequest) (*UserConfig, error) {
	return doJSON[UserConfig](c, ctx, http.MethodPost, "/admin/v1/users", c.adminKey(), req)
}

// ListUsers lists users (optionally filtered by org_id) via `GET /admin/v1/users`.
func (c *Client) ListUsers(ctx context.Context, orgID string) ([]UserConfig, error) {
	return adminListData[UserConfig](ctx, c, appendOrgIDQuery("/admin/v1/users", orgID))
}

// UpsertQuotaPolicy creates or updates a durable quota policy via `PUT /admin/v1/quotas`.
func (c *Client) UpsertQuotaPolicy(ctx context.Context, req QuotaPolicyRequest) (*QuotaPolicyConfig, error) {
	return doJSON[QuotaPolicyConfig](c, ctx, http.MethodPut, "/admin/v1/quotas", c.adminKey(), req)
}

// ListQuotaPolicies lists persisted quota policies matching filter via `GET /admin/v1/quotas`.
func (c *Client) ListQuotaPolicies(ctx context.Context, filter QuotaPolicyFilter) ([]QuotaPolicyConfig, error) {
	q := url.Values{}
	if v := strings.TrimSpace(filter.OrgID); v != "" {
		q.Set("org_id", v)
	}
	if v := strings.TrimSpace(filter.ScopeType); v != "" {
		q.Set("scope_type", v)
	}
	if v := strings.TrimSpace(filter.ScopeID); v != "" {
		q.Set("scope_id", v)
	}
	if v := strings.TrimSpace(filter.ModelPattern); v != "" {
		q.Set("model_pattern", v)
	}
	if filter.ActiveOnly {
		q.Set("active_only", "true")
	}
	path := "/admin/v1/quotas"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	return adminListData[QuotaPolicyConfig](ctx, c, path)
}

// DeleteQuotaPolicy removes a quota policy via `DELETE /admin/v1/quotas/{policyID}`.
func (c *Client) DeleteQuotaPolicy(ctx context.Context, policyID string) error {
	_, err := c.doRequest(ctx, http.MethodDelete, "/admin/v1/quotas/"+url.PathEscape(policyID), c.adminKey(), "", nil)
	return err
}

// SetOrgGuardrailPolicy configures an organization's Layer 0 guardrail policy via
// `POST /admin/v1/organizations/{orgID}/guardrails`. When orgID is empty, it defaults to "org_default".
func (c *Client) SetOrgGuardrailPolicy(ctx context.Context, orgID string, req OrgGuardrailPolicyRequest) (*OrgGuardrailPolicyConfig, error) {
	path := "/admin/v1/organizations/" + url.PathEscape(resolveAdminOrgID(orgID)) + "/guardrails"
	return doJSON[OrgGuardrailPolicyConfig](c, ctx, http.MethodPost, path, c.adminKey(), req)
}

// GetOrgGuardrailPolicy retrieves an organization's Layer 0 guardrail policy via
// `GET /admin/v1/organizations/{orgID}/guardrails`. When orgID is empty, it defaults to "org_default".
func (c *Client) GetOrgGuardrailPolicy(ctx context.Context, orgID string) (*OrgGuardrailPolicyConfig, error) {
	path := "/admin/v1/organizations/" + url.PathEscape(resolveAdminOrgID(orgID)) + "/guardrails"
	return doJSON[OrgGuardrailPolicyConfig](c, ctx, http.MethodGet, path, c.adminKey(), nil)
}

// UpsertEndUser creates or updates an end user budget and quota record via `PUT /admin/v1/end-users`.
func (c *Client) UpsertEndUser(ctx context.Context, req EndUserUpsertRequest) (*EndUserConfig, error) {
	return doJSON[EndUserConfig](c, ctx, http.MethodPut, "/admin/v1/end-users", c.adminKey(), req)
}

// ListEndUsers lists end user records matching filter via `GET /admin/v1/end-users`.
func (c *Client) ListEndUsers(ctx context.Context, filter EndUserFilter) ([]EndUserConfig, error) {
	q := url.Values{}
	if v := strings.TrimSpace(filter.OrgID); v != "" {
		q.Set("org_id", v)
	}
	if v := strings.TrimSpace(filter.EndUserID); v != "" {
		q.Set("end_user_id", v)
	}
	if filter.ActiveOnly {
		q.Set("active_only", "true")
	}
	path := "/admin/v1/end-users"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	return adminListData[EndUserConfig](ctx, c, path)
}

// GetEndUser retrieves an end user record by internal ID (or external end_user_id for
// org-scoped operators) via `GET /admin/v1/end-users/{id}`.
func (c *Client) GetEndUser(ctx context.Context, idOrExternal string) (*EndUserConfig, error) {
	return doJSON[EndUserConfig](c, ctx, http.MethodGet, "/admin/v1/end-users/"+url.PathEscape(idOrExternal), c.adminKey(), nil)
}

// DeleteEndUser deletes an end user record by internal ID (or external end_user_id for
// org-scoped operators) via `DELETE /admin/v1/end-users/{id}`.
func (c *Client) DeleteEndUser(ctx context.Context, idOrExternal string) error {
	_, err := c.doRequest(ctx, http.MethodDelete, "/admin/v1/end-users/"+url.PathEscape(idOrExternal), c.adminKey(), "", nil)
	return err
}
