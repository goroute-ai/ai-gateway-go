package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyArchitectureDocs_RepoParity(t *testing.T) {
	count, err := verifyArchitectureDocs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("expected repository architecture docs and ADRs to pass verification, got: %v", err)
	}
	if count != len(requiredADRRelPaths) {
		t.Fatalf("expected %d verified ADRs, got %d", len(requiredADRRelPaths), count)
	}
}

func TestVerifyArchitectureDocs_ValidationErrors(t *testing.T) {
	writeFixture := func(t *testing.T, archContent string, omitADR string) string {
		t.Helper()
		tmpDir := t.TempDir()
		archPath := filepath.Join(tmpDir, filepath.FromSlash(architectureDocRelPath))
		if err := os.MkdirAll(filepath.Dir(archPath), 0o750); err != nil {
			t.Fatalf("mkdir docs: %v", err)
		}
		if err := os.WriteFile(archPath, []byte(archContent), 0o600); err != nil {
			t.Fatalf("write ARCHITECTURE.md: %v", err)
		}
		for _, relPath := range requiredADRRelPaths {
			if relPath == omitADR {
				continue
			}
			full := filepath.Join(tmpDir, filepath.FromSlash(relPath))
			if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
				t.Fatalf("mkdir adr: %v", err)
			}
			if err := os.WriteFile(full, []byte("# ADR\n"), 0o600); err != nil {
				t.Fatalf("write ADR %s: %v", relPath, err)
			}
		}
		return tmpDir
	}

	var validArchBuilder strings.Builder
	validArchBuilder.WriteString("## 8. Architecture Status Matrix\n")
	for _, relPath := range requiredADRRelPaths {
		validArchBuilder.WriteString("- [")
		validArchBuilder.WriteString(relPath)
		validArchBuilder.WriteString("](./")
		validArchBuilder.WriteString(strings.TrimPrefix(relPath, "docs/"))
		validArchBuilder.WriteString(")\n")
	}
	validArch := validArchBuilder.String()

	t.Run("valid fixture passes", func(t *testing.T) {
		root := writeFixture(t, validArch, "")
		count, err := verifyArchitectureDocs(root)
		if err != nil {
			t.Fatalf("expected valid fixture to pass, got: %v", err)
		}
		if count != len(requiredADRRelPaths) {
			t.Fatalf("unexpected ADR count %d", count)
		}
	})

	t.Run("missing matrix section fails", func(t *testing.T) {
		root := writeFixture(t, "# Architecture\n", "")
		if _, err := verifyArchitectureDocs(root); err == nil || !strings.Contains(err.Error(), architectureMatrixTitle) {
			t.Fatalf("expected missing matrix error, got: %v", err)
		}
	})

	t.Run("missing ADR file fails", func(t *testing.T) {
		missing := requiredADRRelPaths[2]
		root := writeFixture(t, validArch, missing)
		if _, err := verifyArchitectureDocs(root); err == nil || !strings.Contains(err.Error(), missing) {
			t.Fatalf("expected missing ADR error for %s, got: %v", missing, err)
		}
	})

	t.Run("unreferenced ADR fails", func(t *testing.T) {
		unlinked := strings.ReplaceAll(validArch, strings.TrimPrefix(requiredADRRelPaths[4], "docs/"), "omitted")
		root := writeFixture(t, unlinked, "")
		if _, err := verifyArchitectureDocs(root); err == nil || !strings.Contains(err.Error(), "does not reference ADR") {
			t.Fatalf("expected unreferenced ADR error, got: %v", err)
		}
	})
}
