package main

import (
	"fmt"
	"os"
	"strings"
)

const (
	architectureDocRelPath  = "docs/ARCHITECTURE.md"
	architectureMatrixTitle = "Architecture Status Matrix"
)

var requiredADRRelPaths = []string{
	"docs/adr/0001-openapi-contract-strategy.md",
	"docs/adr/0002-postgres-repository-independence.md",
	"docs/adr/0003-server-application-service-extraction.md",
	"docs/adr/0004-inward-import-boundaries.md",
	"docs/adr/0005-quality-gate-ratchet.md",
}

// verifyArchitectureDocs checks that docs/ARCHITECTURE.md contains the
// Architecture Status Matrix and links to all committed ADR documents.
func verifyArchitectureDocs(rootDir string) (int, error) {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return 0, fmt.Errorf("open repository root %s: %w", rootDir, err)
	}
	defer func() { _ = root.Close() }()

	archBytes, err := root.ReadFile(architectureDocRelPath)
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", architectureDocRelPath, err)
	}
	archText := string(archBytes)
	if !strings.Contains(archText, architectureMatrixTitle) {
		return 0, fmt.Errorf("%s is missing the %q section", architectureDocRelPath, architectureMatrixTitle)
	}

	for _, relPath := range requiredADRRelPaths {
		data, err := root.ReadFile(relPath)
		if err != nil {
			return 0, fmt.Errorf("missing required ADR %s: %w", relPath, err)
		}
		if len(strings.TrimSpace(string(data))) == 0 {
			return 0, fmt.Errorf("required ADR %s is empty", relPath)
		}
		ref := strings.TrimPrefix(relPath, "docs/")
		if !strings.Contains(archText, ref) {
			return 0, fmt.Errorf("%s does not reference ADR %s", architectureDocRelPath, ref)
		}
	}

	return len(requiredADRRelPaths), nil
}
