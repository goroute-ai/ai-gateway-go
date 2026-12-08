// Package auth implements virtual-key authentication, encrypted credential vault
// storage, operator RBAC, federated OIDC/JWT validation, OAuth2 token introspection,
// PKCE SSO sessions, SCIM v2 lifecycle synchronization, and key rotation.
//
// Virtual-key identity resolution fails closed across organization, project, team,
// and user lookups, cloning tri-state allowlists via slices.Clone to preserve
// nil (inherit) versus [] (deny all) semantics and returning HTTP 503
// *_policy_unavailable errors on transient storage failures.
package auth
