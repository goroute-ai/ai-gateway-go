package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

// TestAdminAuthOpenAPIContractReachability exercises every documented
// /admin/v1 and /auth operation through the live chi router. It fails when a
// documented route is not mounted or a mounted operation returns a server
// failure before authentication/validation.
func TestAdminAuthOpenAPIContractReachability(t *testing.T) {
	gw := newWiringServer(t, func(cfg *config.Config) {
		cfg.Auth.MasterAdminKey = "sk-gw-master-admin-contract-key-12345"
		cfg.Auth.MasterEncryptionKey = "contract-encryption-key-67890-abcdef"
		cfg.Auth.SessionSecret = "contract-session-secret-abcdef-123456"
	})
	routes := routeSet(gw)

	loader := openapi3.NewLoader()
	spec, err := loader.LoadFromFile("../../docs/openapi/gateway.openapi.yaml")
	if err != nil {
		t.Fatalf("load gateway OpenAPI spec: %v", err)
	}

	checked := 0
	for path, item := range spec.Paths.Map() {
		if !strings.HasPrefix(path, "/admin/v1") && !strings.HasPrefix(path, "/auth") {
			continue
		}
		for method := range item.Operations() {
			checked++
			routeKey := method + " " + path
			if !routes[routeKey] {
				t.Errorf("documented operation is not mounted: %s", routeKey)
				continue
			}
			req := httptest.NewRequest(method, contractRequestPath(path), strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+gw.cfg.Auth.MasterAdminKey)
			rec := httptest.NewRecorder()
			gw.Handler().ServeHTTP(rec, req)
			if rec.Code == http.StatusMethodNotAllowed || rec.Code >= http.StatusInternalServerError {
				t.Errorf("%s returned %d before handler validation", routeKey, rec.Code)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no /admin/v1 or /auth operations found in the OpenAPI spec")
	}
	if checked < 80 {
		t.Fatalf("admin/auth contract coverage unexpectedly small: %d operations", checked)
	}
}

func contractRequestPath(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			parts[i] = "contract-id"
		}
	}
	return strings.Join(parts, "/")
}
