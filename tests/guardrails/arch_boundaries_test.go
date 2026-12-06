package guardrails_test

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const modulePrefix = "github.com/goroute-ai/ai-gateway-go/"

type goListPackage struct {
	ImportPath string   `json:"ImportPath"`
	Imports    []string `json:"Imports"`
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not locate repository go.mod")
		}
		dir = parent
	}
}

func loadInternalPackages(t *testing.T) map[string]goListPackage {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "go", "list", "-json", "./internal/...")
	cmd.Dir = findRepoRoot(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -json ./internal/... failed: %v\n%s", err, string(out))
	}

	pkgs := make(map[string]goListPackage)
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var pkg goListPackage
		if err := dec.Decode(&pkg); err != nil {
			if err == io.EOF {
				break
			}
			t.Fatalf("decode go list json: %v", err)
		}
		pkgs[pkg.ImportPath] = pkg
	}
	return pkgs
}

func mustGetPackage(t *testing.T, pkgs map[string]goListPackage, rel string) goListPackage {
	t.Helper()
	full := modulePrefix + rel
	pkg, ok := pkgs[full]
	if !ok {
		t.Fatalf("expected package %s to be present in go list output", full)
	}
	return pkg
}

func isStdlibImport(imp string) bool {
	firstSeg, _, _ := strings.Cut(imp, "/")
	return !strings.Contains(firstSeg, ".")
}

func hasImportPrefix(imp, prefix string) bool {
	return imp == prefix || strings.HasPrefix(imp, prefix+"/")
}

func assertForbiddenImports(t *testing.T, pkg goListPackage, rel string, forbidden []string) {
	t.Helper()
	for _, imp := range pkg.Imports {
		for _, denied := range forbidden {
			if hasImportPrefix(imp, denied) {
				t.Errorf("%s must not import %q (matches forbidden boundary %q)", rel, imp, denied)
			}
		}
	}
}

func TestArchitecturalImportBoundaries(t *testing.T) {
	t.Parallel()

	pkgs := loadInternalPackages(t)

	t.Run("internal/domain is pure stdlib without net/http", func(t *testing.T) {
		pkg := mustGetPackage(t, pkgs, "internal/domain")
		for _, imp := range pkg.Imports {
			if !isStdlibImport(imp) {
				t.Errorf("internal/domain must not import non-stdlib package %q", imp)
			}
			if hasImportPrefix(imp, "net/http") {
				t.Errorf("internal/domain must not import %q (move HTTP wire helpers to internal/httpx)", imp)
			}
		}
	})

	for _, leaf := range []string{"internal/requestctx", "internal/redaction"} {
		t.Run(leaf+" is pure stdlib leaf", func(t *testing.T) {
			pkg := mustGetPackage(t, pkgs, leaf)
			for _, imp := range pkg.Imports {
				if !isStdlibImport(imp) {
					t.Errorf("%s must only import Go stdlib, found %q", leaf, imp)
				}
			}
		})
	}

	forbiddenByPkg := map[string][]string{
		"internal/logger": {
			modulePrefix + "internal/auth",
			modulePrefix + "internal/observability",
			modulePrefix + "internal/storage",
			modulePrefix + "internal/server",
			modulePrefix + "internal/config",
		},
		"internal/validation": {
			modulePrefix + "internal/auth",
		},
		"internal/security/network": {
			modulePrefix + "internal/config",
		},
		"internal/adapter": {
			modulePrefix + "internal/config",
		},
		"internal/modelcatalog": {
			modulePrefix + "internal/config",
		},
		"internal/observability": {
			"github.com/go-chi/chi",
		},
		"internal/server": {
			"github.com/jackc/pgx",
		},
		"internal/storage": {
			modulePrefix + "internal/config",
		},
	}

	for rel, forbidden := range forbiddenByPkg {
		t.Run(rel+" forbidden imports", func(t *testing.T) {
			assertForbiddenImports(t, mustGetPackage(t, pkgs, rel), rel, forbidden)
		})
	}

	t.Run("internal/adapter subpackages must not import internal/config", func(t *testing.T) {
		adapterPrefix := modulePrefix + "internal/adapter/"
		found := 0
		for path, pkg := range pkgs {
			if !strings.HasPrefix(path, adapterPrefix) {
				continue
			}
			found++
			assertForbiddenImports(t, pkg, path, []string{modulePrefix + "internal/config"})
		}
		if found == 0 {
			t.Fatal("expected at least one internal/adapter subpackage")
		}
	})
}
