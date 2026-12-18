package guardrails_test

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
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

	for _, leaf := range []string{"internal/requestctx", "internal/redaction", "internal/runtimecfg", "internal/bufpool"} {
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
		"internal/config": {
			"github.com/jackc/pgx",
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

func collectHandlerFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	serverDir := filepath.Join(root, "internal", "server")
	matches, err := filepath.Glob(filepath.Join(serverDir, "handlers_*.go"))
	if err != nil {
		t.Fatalf("glob handlers_*.go: %v", err)
	}
	for _, m := range matches {
		if strings.HasSuffix(m, "_test.go") {
			continue
		}
		files = append(files, m)
	}
	httpAPIDir := filepath.Join(serverDir, "httpapi")
	if info, statErr := os.Stat(httpAPIDir); statErr == nil && info.IsDir() {
		walkErr := filepath.WalkDir(httpAPIDir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if !d.IsDir() && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
				files = append(files, path)
			}
			return nil
		})
		if walkErr != nil {
			t.Fatalf("walk internal/server/httpapi: %v", walkErr)
		}
	}
	return files
}

func storageImportAliases(file *ast.File) map[string]struct{} {
	aliases := map[string]struct{}{"storage": {}}
	storageImportPath := modulePrefix + "internal/storage"
	for _, imp := range file.Imports {
		if imp == nil || imp.Path == nil {
			continue
		}
		unquoted, err := strconv.Unquote(imp.Path.Value)
		if err != nil || unquoted != storageImportPath {
			continue
		}
		if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "_" && imp.Name.Name != "." {
			aliases[imp.Name.Name] = struct{}{}
		}
	}
	return aliases
}

func TestNoAdHocStorageTypeAssertionsInHandlers(t *testing.T) {
	t.Parallel()

	root := findRepoRoot(t)
	files := collectHandlerFiles(t, root)
	if len(files) == 0 {
		t.Fatal("expected at least one handler file under internal/server/handlers_*.go")
	}

	fset := token.NewFileSet()
	for _, filePath := range files {
		parsed, err := parser.ParseFile(fset, filePath, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", filePath, err)
		}
		aliases := storageImportAliases(parsed)
		ast.Inspect(parsed, func(n ast.Node) bool {
			assertExpr, ok := n.(*ast.TypeAssertExpr)
			if !ok || assertExpr.Type == nil {
				return true
			}
			target := assertExpr.Type
			for {
				star, isStar := target.(*ast.StarExpr)
				if !isStar {
					break
				}
				target = star.X
			}
			sel, ok := target.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkgIdent, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			if _, isStorage := aliases[pkgIdent.Name]; isStorage {
				pos := fset.Position(assertExpr.Pos())
				rel, relErr := filepath.Rel(root, filePath)
				if relErr != nil {
					rel = filePath
				}
				t.Errorf("%s:%d: ad-hoc storage type assertion .(%s.%s) is forbidden in HTTP handlers; use startup-resolved storage.Capabilities instead", rel, pos.Line, pkgIdent.Name, sel.Sel.Name)
			}
			return true
		})
	}
}

func TestNoDirectRepoCallsInServerHandlers(t *testing.T) {
	t.Parallel()

	root := findRepoRoot(t)
	files := collectHandlerFiles(t, root)
	if len(files) == 0 {
		t.Fatal("expected at least one handler file under internal/server/handlers_*.go")
	}

	fset := token.NewFileSet()
	for _, filePath := range files {
		parsed, err := parser.ParseFile(fset, filePath, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", filePath, err)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			inner, ok := sel.X.(*ast.SelectorExpr)
			if !ok || inner.Sel == nil || inner.Sel.Name != "repo" {
				return true
			}
			pos := fset.Position(sel.Pos())
			rel, relErr := filepath.Rel(root, filePath)
			if relErr != nil {
				rel = filePath
			}
			t.Errorf("%s:%d: direct persistence call *.repo.%s is forbidden in internal/server HTTP handlers; delegate through a domain service instead", rel, pos.Line, sel.Sel.Name)
			return true
		})
	}
}

func TestGatewayServerTopLevelFieldBudget(t *testing.T) {
	t.Parallel()

	const maxTopLevelFields = 24
	root := findRepoRoot(t)
	serverFile := filepath.Join(root, "internal", "server", "server.go")
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, serverFile, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", serverFile, err)
	}

	found := false
	for _, decl := range parsed.Decls {
		genDecl, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range genDecl.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || ts.Name == nil || ts.Name.Name != "GatewayServer" {
				continue
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok || st.Fields == nil {
				t.Fatal("GatewayServer must be a struct type")
			}
			found = true
			count := 0
			for _, f := range st.Fields.List {
				if len(f.Names) == 0 {
					count++
				} else {
					count += len(f.Names)
				}
			}
			if count > maxTopLevelFields {
				t.Errorf("GatewayServer has %d top-level fields (max %d); group cohesive runtime fields into embedded structs", count, maxTopLevelFields)
			}
		}
	}
	if !found {
		t.Fatal("GatewayServer struct declaration not found in internal/server/server.go")
	}
}
