//go:build noui

package ui_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/ui"
)

func TestUI_NoUIBuildStub(t *testing.T) {
	t.Parallel()

	if ui.ContentSecurityPolicy == "" {
		t.Fatal("ContentSecurityPolicy must stay populated in headless -tags noui builds")
	}

	fsys, err := ui.DistFS()
	if fsys != nil || !errors.Is(err, ui.ErrUIDisabled) {
		t.Fatalf("DistFS() = (%v, %v), want (nil, ErrUIDisabled)", fsys, err)
	}

	r := chi.NewRouter()
	ui.RegisterRoutes(r)
	for _, route := range []string{"/ui", "/ui/", "/ui/keys"} {
		req := httptest.NewRequest(http.MethodGet, route, nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want 404 under -tags noui", route, rec.Code)
		}
	}
}
