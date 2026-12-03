package auth_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
)

func newTestLoopbackPolicy(t *testing.T) *network.Policy {
	t.Helper()
	pol, err := network.NewPolicy(config.OutboundSSRFConfig{
		AllowPrivateNetworks: true,
		AllowInsecureHTTP:    true,
		AllowLoopbackHTTP:    true,
		AllowedSchemes:       []string{"http", "https"},
	})
	if err != nil {
		t.Fatalf("new network policy: %v", err)
	}
	return pol
}

func evaluateTestAuthzPolicy(reqObj map[string]any) bool {
	if reqObj["http_path"] == "/admin/v1/secrets" || reqObj["http_method"] == http.MethodDelete {
		return false
	}
	if meta, ok := reqObj["metadata"].(map[string]any); ok && meta["batch_item"] == "forbidden" {
		return false
	}
	idMap, ok := reqObj["identity"].(map[string]any)
	if !ok {
		return true
	}
	if idMap["delegated_team_id"] == "team_restricted" {
		return false
	}
	if pr, ok := idMap["principal"].(map[string]any); ok && pr["subject"] == "sub_blocked" {
		return false
	}
	if eps, ok := idMap["allowed_endpoints"].([]any); ok && len(eps) == 0 {
		return false
	}
	return true
}

func newPolicyTestServer(t *testing.T, mode string, calls *atomic.Int32, leakedSecret *atomic.Bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var raw map[string]any
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reqObj := raw
		if mode == "opa" {
			if inp, ok := raw["input"].(map[string]any); ok {
				reqObj = inp
			}
		}
		if opMap, ok := reqObj["operator"].(map[string]any); ok {
			if _, hasCSRF := opMap["csrf_token"]; hasCSRF {
				leakedSecret.Store(true)
			}
			if _, hasSess := opMap["session_id"]; hasSess {
				leakedSecret.Store(true)
			}
		}
		allow := evaluateTestAuthzPolicy(reqObj)
		w.Header().Set("Content-Type", "application/json")
		if mode == "opa" {
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"allow": allow}})
			return
		}
		_ = json.NewEncoder(w).Encode(auth.AuthzDecision{Allow: allow})
	}))
}

func TestExternalAuthorizer_CacheKeyCoversAllPolicyVisibleAttributes(t *testing.T) {
	ctx := context.Background()
	pol := newTestLoopbackPolicy(t)

	for _, mode := range []string{"webhook", "opa"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			var leakedSecret atomic.Bool
			srv := newPolicyTestServer(t, mode, &calls, &leakedSecret)
			defer srv.Close()

			ea, err := auth.NewExternalAuthorizer(auth.ExternalAuthorizerConfig{
				Mode:     mode,
				URL:      srv.URL,
				Timeout:  2 * time.Second,
				FailMode: "closed",
				CacheTTL: 1 * time.Minute,
			}, pol)
			if err != nil {
				t.Fatalf("NewExternalAuthorizer: %v", err)
			}

			baseReq := &auth.AuthzRequest{
				Operator: &domain.OperatorContext{
					ActorID:   "op_1",
					OrgID:     "org_1",
					Role:      domain.OperatorRoleOrgAdmin,
					SessionID: "sess-must-not-leak",
					CSRFToken: "csrf-must-not-leak",
				},
				Identity: &domain.IdentityContext{
					OrgID:            "org_1",
					VirtualKeyID:     "vk_1",
					Role:             domain.RoleDeveloper,
					AllowedEndpoints: []string{"/v1/*"},
					Principal: &domain.Principal{
						AuthMethod: "oidc",
						Issuer:     "https://idp.example.com",
						Subject:    "sub_allowed",
						RawClaims:  map[string]any{"dept": "eng"},
					},
				},
				Action:       auth.AuthzActionAdminRead,
				ResourceType: "admin_api",
				ResourceID:   "org_1",
				HTTPMethod:   http.MethodGet,
				HTTPPath:     "/admin/v1/keys",
				Metadata:     map[string]string{"batch_item": "ok"},
			}

			// 1. Prime cache with allowed request.
			dec, err := ea.Authorize(ctx, baseReq)
			if err != nil || !dec.Allow {
				t.Fatalf("initial allow failed: dec=%+v err=%v", dec, err)
			}
			// Identical repeat hits cache (no extra HTTP call).
			dec2, err := ea.Authorize(ctx, baseReq)
			if err != nil || !dec2.Allow {
				t.Fatalf("cached repeat failed: dec=%+v err=%v", dec2, err)
			}
			if got := calls.Load(); got != 1 {
				t.Fatalf("expected 1 upstream call after cache hit, got %d", got)
			}
			if leakedSecret.Load() {
				t.Fatal("external authorizer payload leaked Operator.SessionID or Operator.CSRFToken")
			}

			// Volatile usage counters are not policy identity and must not fragment the cache.
			spendReq := *baseReq
			spendIdentity := *baseReq.Identity
			spendIdentity.KeySpentMicros = 11
			spendIdentity.TeamSpentMicros = 22
			spendIdentity.ProjectSpentMicros = 33
			spendIdentity.TeamMemberSpentMicros = 44
			spendIdentity.UserSpentMicros = 55
			spendIdentity.OrgSpentMicros = 66
			spendReq.Identity = &spendIdentity
			if _, err := ea.Authorize(ctx, &spendReq); err != nil {
				t.Fatalf("spend-equivalent request failed: %v", err)
			}
			if got := calls.Load(); got != 1 {
				t.Fatalf("volatile spend counters fragmented cache; upstream calls=%d, want 1", got)
			}

			// 2. Varying any policy-visible attribute must NOT reuse the cached allow.
			variants := []struct {
				name   string
				mutate func(r *auth.AuthzRequest)
			}{
				{
					name: "different http_path",
					mutate: func(r *auth.AuthzRequest) {
						r.HTTPPath = "/admin/v1/secrets"
					},
				},
				{
					name: "different http_method",
					mutate: func(r *auth.AuthzRequest) {
						r.HTTPMethod = http.MethodDelete
					},
				},
				{
					name: "different metadata",
					mutate: func(r *auth.AuthzRequest) {
						r.Metadata = map[string]string{"batch_item": "forbidden"}
					},
				},
				{
					name: "different delegated_team_id",
					mutate: func(r *auth.AuthzRequest) {
						idCopy := *r.Identity
						idCopy.DelegatedTeamID = "team_restricted"
						r.Identity = &idCopy
					},
				},
				{
					name: "different verified principal subject",
					mutate: func(r *auth.AuthzRequest) {
						idCopy := *r.Identity
						prCopy := *r.Identity.Principal
						prCopy.Subject = "sub_blocked"
						idCopy.Principal = &prCopy
						r.Identity = &idCopy
					},
				},
				{
					name: "different effective allowlist",
					mutate: func(r *auth.AuthzRequest) {
						idCopy := *r.Identity
						idCopy.AllowedEndpoints = []string{}
						r.Identity = &idCopy
					},
				},
			}

			for _, v := range variants {
				t.Run(v.name, func(t *testing.T) {
					cp := *baseReq
					v.mutate(&cp)
					d, err := ea.Authorize(ctx, &cp)
					if err != nil {
						t.Fatalf("variant %s returned err: %v", v.name, err)
					}
					if d.Allow {
						t.Fatalf("variant %s reused cached allow instead of denying", v.name)
					}
				})
			}
		})
	}
}

func TestExternalAuthorizer_UncacheableNonSerializableClaimReturnsValidationError(t *testing.T) {
	ctx := context.Background()
	pol := newTestLoopbackPolicy(t)
	ea, err := auth.NewExternalAuthorizer(auth.ExternalAuthorizerConfig{
		Mode:     "webhook",
		URL:      "http://127.0.0.1:1/never-called",
		FailMode: "open", // even in fail_mode=open, invalid request serialization fails validation
		CacheTTL: time.Minute,
	}, pol)
	if err != nil {
		t.Fatalf("NewExternalAuthorizer: %v", err)
	}
	req := &auth.AuthzRequest{
		Action: auth.AuthzActionInference,
		Identity: &domain.IdentityContext{
			OrgID: "org_1",
			Principal: &domain.Principal{
				Subject:   "sub_1",
				RawClaims: map[string]any{"bad": func() {}},
			},
		},
	}
	_, err = ea.Authorize(ctx, req)
	if err == nil {
		t.Fatal("expected validation error for non-serializable RawClaims value, got nil")
	}
}
