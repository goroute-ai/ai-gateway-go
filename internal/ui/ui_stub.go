//go:build noui

package ui

import (
	"io/fs"

	"github.com/go-chi/chi/v5"
)

// DistFS returns ErrUIDisabled when built with -tags noui.
func DistFS() (fs.FS, error) {
	return nil, ErrUIDisabled
}

// RegisterRoutes is a no-op when built with -tags noui so /ui routes return 404.
func RegisterRoutes(_ chi.Router) {}
