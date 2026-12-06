package server

import (
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestLiveRouter_FullOpenAPIRouteParity(t *testing.T) {
	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "sk-gw-route-parity-admin"
	cfg.Auth.MasterEncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cfg.MCP.Enabled = true
	cfg.MCP.SubscriptionsListenActive = true
	cfg.A2A.Enabled = true
	cfg.A2A.EnableJSONRPC = true
	cfg.A2A.EnableHTTPJSON = true
	cfg.A2A.EnableSubscribePostCompat = true
	cfg.A2A.AllowLegacyCardDiscovery = true

	gw, err := New(cfg, storage.NewMemoryRepository(), nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = gw.Shutdown(t.Context())
	})

	liveOps := make(map[string]bool)
	err = chi.Walk(gw.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		normalized := normalizeRoutePattern(route)
		liveOps[strings.ToLower(method)+" "+normalized] = true
		return nil
	})
	require.NoError(t, err)
	require.NotEmpty(t, liveOps)

	gatewayOps := loadOpenAPIOperations(t, filepath.Join("docs", "openapi", "gateway.openapi.yaml"))
	mcpOps := loadOpenAPIOperations(t, filepath.Join("docs", "openapi", "mcp.openapi.yaml"))
	a2aOps := loadOpenAPIOperations(t, filepath.Join("docs", "openapi", "a2a.openapi.yaml"))
	scimOps := loadOpenAPIOperations(t, filepath.Join("docs", "openapi", "scim.openapi.yaml"))

	allSpecOps := assertAllSpecOpsMounted(t, liveOps, []namedOpenAPISpec{
		{name: "gateway.openapi.yaml", ops: gatewayOps},
		{name: "mcp.openapi.yaml", ops: mcpOps},
		{name: "a2a.openapi.yaml", ops: a2aOps},
		{name: "scim.openapi.yaml", ops: scimOps},
	})

	assertRouteGroupsDocumented(t, liveOps, gatewayOps, mcpOps, a2aOps, scimOps)

	nonOpenAPIAllowlist := buildNonOpenAPIAllowlist(t, liveOps, gatewayOps)
	assertNoUndocumentedLiveRoutes(t, liveOps, allSpecOps, nonOpenAPIAllowlist)
}

type namedOpenAPISpec struct {
	name string
	ops  map[string]bool
}

func assertAllSpecOpsMounted(t *testing.T, liveOps map[string]bool, specs []namedOpenAPISpec) map[string]bool {
	t.Helper()
	allSpecOps := make(map[string]bool)
	for _, spec := range specs {
		var stale []string
		for op := range spec.ops {
			allSpecOps[op] = true
			if !liveOps[op] {
				stale = append(stale, op)
			}
		}
		sort.Strings(stale)
		require.Empty(t, stale, "%s documents operations not mounted on live chi.Router", spec.name)
	}
	return allSpecOps
}

func assertRouteGroupsDocumented(t *testing.T, liveOps, gatewayOps, mcpOps, a2aOps, scimOps map[string]bool) {
	t.Helper()
	// Verify all 11 route groups are mounted and represented in their authoritative specs.
	groupChecks := []struct {
		name  string
		match func(route string) bool
		spec  map[string]bool
	}{
		{
			name: "/v1",
			match: func(route string) bool {
				return strings.HasPrefix(route, "/v1/") &&
					!strings.HasPrefix(route, "/v1/self/") &&
					!strings.HasPrefix(route, "/v1/goroute/mcp/")
			},
			spec: gatewayOps,
		},
		{
			name:  "/v1/self",
			match: func(route string) bool { return strings.HasPrefix(route, "/v1/self/") },
			spec:  gatewayOps,
		},
		{
			name:  "/v1/goroute/mcp",
			match: func(route string) bool { return strings.HasPrefix(route, "/v1/goroute/mcp/") },
			spec:  gatewayOps,
		},
		{
			name:  "/admin/v1",
			match: func(route string) bool { return strings.HasPrefix(route, "/admin/v1/") },
			spec:  gatewayOps,
		},
		{
			name:  "/auth",
			match: func(route string) bool { return strings.HasPrefix(route, "/auth/") },
			spec:  gatewayOps,
		},
		{
			name:  "/openai/v1",
			match: func(route string) bool { return strings.HasPrefix(route, "/openai/v1/") },
			spec:  gatewayOps,
		},
		{
			name:  "/anthropic/v1",
			match: func(route string) bool { return strings.HasPrefix(route, "/anthropic/v1/") },
			spec:  gatewayOps,
		},
		{
			name:  "/mcp",
			match: func(route string) bool { return route == "/mcp" || strings.HasPrefix(route, "/mcp/") },
			spec:  mcpOps,
		},
		{
			name:  "/mcp-rest",
			match: func(route string) bool { return strings.HasPrefix(route, "/mcp-rest/") },
			spec:  mcpOps,
		},
		{
			name: "/a2a/v1/agents/{agentSlug}",
			match: func(route string) bool {
				return route == "/.well-known/agent-card.json" ||
					route == "/.well-known/agent.json" ||
					route == "/a2a/v1/agents/{agentSlug}" ||
					strings.HasPrefix(route, "/a2a/v1/agents/{agentSlug}/")
			},
			spec: a2aOps,
		},
		{
			name:  "/scim/v2",
			match: func(route string) bool { return strings.HasPrefix(route, "/scim/v2/") },
			spec:  scimOps,
		},
	}

	for _, grp := range groupChecks {
		var matchedLive int
		var missingFromSpec []string
		for op := range liveOps {
			_, route, _ := strings.Cut(op, " ")
			if !grp.match(route) {
				continue
			}
			matchedLive++
			if !grp.spec[op] {
				missingFromSpec = append(missingFromSpec, op)
			}
		}
		sort.Strings(missingFromSpec)
		require.Positive(t, matchedLive, "expected live routes mounted for group %s", grp.name)
		require.Empty(t, missingFromSpec, "group %s has live routes missing from its OpenAPI spec", grp.name)
	}
}

func buildNonOpenAPIAllowlist(t *testing.T, liveOps, gatewayOps map[string]bool) map[string]bool {
	t.Helper()
	// Explicit non-OpenAPI allowlist: operational probes, embedded Operator UI, and
	// unversioned SDK compatibility aliases derived from /v1 minus explicit /v1-only exclusions (OQ-1).
	nonOpenAPIAllowlist := map[string]bool{
		"get /healthz": true,
		"get /readyz":  true,
		"get /metrics": true,
		"get /ui":      true,
		"get /ui/*":    true,
	}

	v1OnlyExclusions := map[string]bool{
		"get /v1/key/info":               true,
		"post /v1/messages/count_tokens": true,
	}

	var missingUnversioned []string
	for op := range gatewayOps {
		method, route, _ := strings.Cut(op, " ")
		if !strings.HasPrefix(route, "/v1/") ||
			strings.HasPrefix(route, "/v1/self/") ||
			strings.HasPrefix(route, "/v1/goroute/mcp/") {
			continue
		}
		aliasOp := method + " " + strings.TrimPrefix(route, "/v1")
		if v1OnlyExclusions[op] {
			require.False(t, liveOps[aliasOp], "expected /v1-only route %s NOT to be mounted unversioned as %s", op, aliasOp)
			continue
		}
		if !liveOps[aliasOp] {
			missingUnversioned = append(missingUnversioned, aliasOp)
		}
		nonOpenAPIAllowlist[aliasOp] = true
	}
	sort.Strings(missingUnversioned)
	require.Empty(t, missingUnversioned, "unversioned compatibility aliases drifted from /v1 core inference routes")
	return nonOpenAPIAllowlist
}

func assertNoUndocumentedLiveRoutes(t *testing.T, liveOps, allSpecOps, allowlist map[string]bool) {
	t.Helper()
	var undocumented []string
	for op := range liveOps {
		if !allSpecOps[op] && !allowlist[op] {
			undocumented = append(undocumented, op)
		}
	}
	sort.Strings(undocumented)
	require.Empty(t, undocumented, "live chi.Router exposes routes absent from OpenAPI specs and non-OpenAPI allowlist")
}

func normalizeRoutePattern(route string) string {
	if len(route) > 1 {
		return strings.TrimSuffix(route, "/")
	}
	return route
}

func loadOpenAPIOperations(t *testing.T, relPath string) map[string]bool {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "..", relPath),
		relPath,
	}
	var specPath string
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			specPath = c
			break
		}
	}
	require.NotEmpty(t, specPath, "could not locate OpenAPI spec %s", relPath)

	raw, err := os.ReadFile(specPath)
	require.NoError(t, err)

	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &doc))

	validMethods := map[string]bool{
		"get": true, "post": true, "put": true, "patch": true,
		"delete": true, "options": true, "head": true, "trace": true,
	}
	ops := make(map[string]bool)
	for route, methods := range doc.Paths {
		normalized := normalizeRoutePattern(route)
		for method := range methods {
			m := strings.ToLower(method)
			if validMethods[m] {
				ops[m+" "+normalized] = true
			}
		}
	}
	require.NotEmpty(t, ops, "expected operations in %s", relPath)
	return ops
}
