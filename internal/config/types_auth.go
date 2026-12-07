package config

import "time"

// OIDCClaimMapping maps custom JWT claim paths to GoRoute identity fields.
type OIDCClaimMapping struct {
	UserID  string `yaml:"user_id,omitempty"`
	Email   string `yaml:"email,omitempty"`
	OrgID   string `yaml:"org_id,omitempty"`
	TeamIDs string `yaml:"team_ids,omitempty"`
	Role    string `yaml:"role,omitempty"`
	Groups  string `yaml:"groups,omitempty"`
	EndUser string `yaml:"end_user,omitempty"`
}

// GroupRoleMappingRule maps an IdP group or realm-role value to a GoRoute role.
type GroupRoleMappingRule struct {
	Group string `yaml:"group" json:"group"`
	Role  string `yaml:"role" json:"role"`
}

// OIDCIssuerConfig configures a single OIDC/JWT issuer for multi-issuer verification.
type OIDCIssuerConfig struct {
	Issuer                    string                 `yaml:"issuer"`
	Audience                  string                 `yaml:"audience,omitempty"`
	JWKSURL                   string                 `yaml:"jwks_url,omitempty"`
	DiscoveryURL              string                 `yaml:"discovery_url,omitempty"`
	Algorithms                []string               `yaml:"algorithms,omitempty"`
	AllowedEmailDomains       []string               `yaml:"allowed_email_domains,omitempty"`
	AllowUnverifiedEmail      bool                   `yaml:"allow_unverified_email,omitempty"`
	AllowPrivilegedRoleClaims bool                   `yaml:"allow_privileged_role_claims,omitempty"`
	ClaimMapping              OIDCClaimMapping       `yaml:"claim_mapping,omitempty"`
	GroupRoleMappings         []GroupRoleMappingRule `yaml:"group_role_mappings,omitempty"`
	RoleMappingStrategy       string                 `yaml:"role_mapping_strategy,omitempty"`
	GroupTeamMappings         map[string]string      `yaml:"group_team_mappings,omitempty"`
	AutoRegister              bool                   `yaml:"auto_register,omitempty"`
	DefaultOrgID              string                 `yaml:"default_org_id,omitempty"`
	AllowedOrgIDs             []string               `yaml:"allowed_org_ids,omitempty"`
	AllowOrgClaim             bool                   `yaml:"allow_org_claim,omitempty"`
	DefaultTeamID             string                 `yaml:"default_team_id,omitempty"`
	DefaultRole               string                 `yaml:"default_role,omitempty"`
}

// IntrospectionConfig configures OAuth 2.0 RFC 7662 token introspection or OIDC UserInfo verification.
type IntrospectionConfig struct {
	TokenInfoEndpoint         string        `yaml:"token_info_endpoint,omitempty"`
	Issuer                    string        `yaml:"issuer,omitempty"`
	Audience                  string        `yaml:"audience,omitempty"`
	DiscoveryURL              string        `yaml:"discovery_url,omitempty"`
	ClientID                  string        `yaml:"client_id,omitempty"`
	ClientSecret              string        `yaml:"client_secret,omitempty" redact:"secret"`
	Mode                      string        `yaml:"mode,omitempty"`
	UserIDField               string        `yaml:"user_id_field,omitempty"`
	EmailField                string        `yaml:"email_field,omitempty"`
	RoleField                 string        `yaml:"role_field,omitempty"`
	OrgIDField                string        `yaml:"org_id_field,omitempty"`
	TeamIDField               string        `yaml:"team_id_field,omitempty"`
	CacheTTL                  time.Duration `yaml:"cache_ttl,omitempty"`
	AutoRegister              bool          `yaml:"auto_register,omitempty"`
	AllowUnverifiedEmail      bool          `yaml:"allow_unverified_email,omitempty"`
	AllowPrivilegedRoleClaims bool          `yaml:"allow_privileged_role_claims,omitempty"`
	DefaultOrgID              string        `yaml:"default_org_id,omitempty"`
	AllowedOrgIDs             []string      `yaml:"allowed_org_ids,omitempty"`
	AllowOrgClaim             bool          `yaml:"allow_org_claim,omitempty"`
	DefaultTeamID             string        `yaml:"default_team_id,omitempty"`
	DefaultRole               string        `yaml:"default_role,omitempty"`
}

// SSOProviderConfig configures an interactive OIDC SSO identity provider for Control Plane and CLI login.
type SSOProviderConfig struct {
	ID                        string                 `yaml:"id,omitempty"`
	Name                      string                 `yaml:"name,omitempty"`
	Type                      string                 `yaml:"type,omitempty"`
	DisplayName               string                 `yaml:"display_name,omitempty"`
	ClientID                  string                 `yaml:"client_id"`
	ClientSecret              string                 `yaml:"client_secret,omitempty" redact:"secret"`
	Issuer                    string                 `yaml:"issuer,omitempty"`
	AuthorizationEndpoint     string                 `yaml:"authorization_endpoint,omitempty"`
	TokenEndpoint             string                 `yaml:"token_endpoint,omitempty"`
	JWKSURL                   string                 `yaml:"jwks_url,omitempty"`
	DiscoveryURL              string                 `yaml:"discovery_url,omitempty"`
	Scopes                    []string               `yaml:"scopes,omitempty"`
	RedirectURL               string                 `yaml:"redirect_url,omitempty"`
	AllowedEmailDomains       []string               `yaml:"allowed_email_domains,omitempty"`
	AllowUnverifiedEmail      bool                   `yaml:"allow_unverified_email,omitempty"`
	AllowPrivilegedRoleClaims bool                   `yaml:"allow_privileged_role_claims,omitempty"`
	AutoRegister              bool                   `yaml:"auto_register,omitempty"`
	DefaultOrgID              string                 `yaml:"default_org_id,omitempty"`
	AllowedOrgIDs             []string               `yaml:"allowed_org_ids,omitempty"`
	AllowOrgClaim             bool                   `yaml:"allow_org_claim,omitempty"`
	DefaultTeamID             string                 `yaml:"default_team_id,omitempty"`
	DefaultRole               string                 `yaml:"default_role,omitempty"`
	Algorithms                []string               `yaml:"algorithms,omitempty"`
	ClaimMapping              OIDCClaimMapping       `yaml:"claim_mapping,omitempty"`
	GroupRoleMappings         []GroupRoleMappingRule `yaml:"group_role_mappings,omitempty"`
	RoleMappingStrategy       string                 `yaml:"role_mapping_strategy,omitempty"`
	GroupTeamMappings         map[string]string      `yaml:"group_team_mappings,omitempty"`
	SyncRolesOnLogin          bool                   `yaml:"sync_roles_on_login,omitempty"`
}

// ExternalAuthorizerConfig configures an optional standalone HTTP Webhook or OPA REST API policy authorizer.
type ExternalAuthorizerConfig struct {
	Enabled    bool          `yaml:"enabled,omitempty"`
	Mode       string        `yaml:"mode,omitempty"`                        // "webhook" (default) or "opa"
	URL        string        `yaml:"url,omitempty" redact:"url"`            // HTTPS endpoint (SSRF-validated via network.Policy)
	Timeout    time.Duration `yaml:"timeout,omitempty"`                     // Default 500ms, max 5s
	FailMode   string        `yaml:"fail_mode,omitempty"`                   // "closed" (default) or "open"
	CacheTTL   time.Duration `yaml:"cache_ttl,omitempty"`                   // Optional short-lived L1 decision cache TTL
	AuthHeader string        `yaml:"auth_header,omitempty" redact:"secret"` // Optional Authorization header (supports os.environ/...)
	HMACSecret string        `yaml:"hmac_secret,omitempty" redact:"secret"` // Optional secret for X-GoRoute-Signature-256 (supports os.environ/...)
}

// AuditConfig configures administrative audit logging, retention, and optional SIEM export.
type AuditConfig struct {
	RetentionDays int                    `yaml:"retention_days,omitempty"` // 0 disables pruning
	SIEMWebhook   AuditSIEMWebhookConfig `yaml:"siem_webhook,omitempty"`
}

// AuditSIEMWebhookConfig configures async batched SIEM webhook delivery for audit records.
type AuditSIEMWebhookConfig struct {
	Enabled       bool          `yaml:"enabled,omitempty"`
	URL           string        `yaml:"url,omitempty" redact:"url"`
	Secret        string        `yaml:"secret,omitempty" redact:"secret"`      // Optional HMAC-SHA256 signing secret
	AuthHeader    string        `yaml:"auth_header,omitempty" redact:"secret"` // Optional Authorization header
	BatchSize     int           `yaml:"batch_size,omitempty"`
	FlushInterval time.Duration `yaml:"flush_interval,omitempty"`
	Timeout       time.Duration `yaml:"timeout,omitempty"`
	MaxQueueSize  int           `yaml:"max_queue_size,omitempty"`
}

// KeyRotationSinkConfig configures declarative external secret-manager synchronization
// for automated virtual key rotations.
type KeyRotationSinkConfig struct {
	Driver     string `yaml:"driver,omitempty"`                // "", "webhook", "vault_kv2"
	Address    string `yaml:"address,omitempty" redact:"url"`  // HTTPS endpoint for Webhook or Vault KV v2
	Mount      string `yaml:"mount,omitempty"`                 // Vault KV v2 mount name (default "secret")
	PathPrefix string `yaml:"path_prefix,omitempty"`           // Secret path prefix (default "goroute/virtual-keys")
	Token      string `yaml:"token,omitempty" redact:"secret"` // Vault/Webhook token (supports os.environ/...)
	Namespace  string `yaml:"namespace,omitempty"`             // Optional Vault namespace header
}

// AuthConfig configures virtual-key, OIDC/JWKS, SSO, introspection, and key rotation.
type AuthConfig struct {
	AllowAmbientCloudIAM            bool                     `yaml:"allow_ambient_cloud_iam,omitempty"`
	MasterAdminKey                  string                   `yaml:"master_admin_key" redact:"secret"`
	MasterEncryptionKey             string                   `yaml:"master_encryption_key" redact:"secret"` // 32-byte hex or raw string for AES-256-GCM KEK
	PreviousMasterEncryptionKeys    []string                 `yaml:"previous_master_encryption_keys,omitempty" redact:"omit"`
	AllowMasterKeyDataPlane         bool                     `yaml:"allow_master_key_data_plane"`
	EnableDataPlaneJWT              bool                     `yaml:"enable_data_plane_jwt"`
	CustomAPIKeyHeader              string                   `yaml:"custom_api_key_header"`
	RequireClientAppHeader          bool                     `yaml:"require_client_app_header,omitempty"`
	AllowViewerControlPlaneRead     bool                     `yaml:"allow_viewer_control_plane_read,omitempty"`
	JWTIssuer                       string                   `yaml:"jwt_issuer"`
	JWTAudience                     string                   `yaml:"jwt_audience"`
	OIDCJWKSURL                     string                   `yaml:"oidc_jwks_url"`
	OIDCIssuers                     []OIDCIssuerConfig       `yaml:"oidc_issuers,omitempty"`
	SSOProviders                    []SSOProviderConfig      `yaml:"sso_providers,omitempty"`
	Introspection                   IntrospectionConfig      `yaml:"introspection,omitempty"`
	DefaultOrgID                    string                   `yaml:"default_org_id"`
	DefaultVirtualKey               string                   `yaml:"default_virtual_key" redact:"secret"`
	L1CacheTTL                      time.Duration            `yaml:"l1_cache_ttl"`
	L2CacheTTL                      time.Duration            `yaml:"l2_cache_ttl"`
	KeyRotationDeliveryURL          string                   `yaml:"key_rotation_delivery_url,omitempty" redact:"url"`
	KeyRotationDeliveryToken        string                   `yaml:"key_rotation_delivery_token,omitempty" redact:"secret"`
	KeyRotationSink                 KeyRotationSinkConfig    `yaml:"key_rotation_sink,omitempty"`
	KeyRotationPollInterval         time.Duration            `yaml:"key_rotation_poll_interval,omitempty"`
	KeyRotationGracePeriod          time.Duration            `yaml:"key_rotation_grace_period,omitempty"`
	KeyExpiryAlertPollInterval      time.Duration            `yaml:"key_expiry_alert_poll_interval,omitempty"`
	SessionSecret                   string                   `yaml:"session_secret,omitempty" redact:"secret"`
	SessionTTL                      time.Duration            `yaml:"session_ttl,omitempty"`
	CLILoginDefaultTTL              time.Duration            `yaml:"cli_login_default_ttl,omitempty"`
	CLILoginMaxTTL                  time.Duration            `yaml:"cli_login_max_ttl,omitempty"`
	AuthStartRateLimitPerMin        int                      `yaml:"auth_start_rate_limit_per_min,omitempty"`
	AuthStartFailClosedOnRedisError bool                     `yaml:"auth_start_fail_closed_on_redis_error,omitempty"`
	AuthStartDegradedLimitPerMin    int                      `yaml:"auth_start_degraded_limit_per_min,omitempty"`
	PreAuthInvalidLimitPerMin       int                      `yaml:"pre_auth_invalid_limit_per_min,omitempty"`
	JITRequireMembership            *bool                    `yaml:"jit_require_membership,omitempty"`
	ExternalAuthorizer              ExternalAuthorizerConfig `yaml:"external_authorizer,omitempty"`
}

// JITRequireMembershipEnabled reports whether JIT provisioning requires issuer org authorization or membership.
// Defaults to true when unset.
func (a AuthConfig) JITRequireMembershipEnabled() bool {
	if a.JITRequireMembership == nil {
		return true
	}
	return *a.JITRequireMembership
}
