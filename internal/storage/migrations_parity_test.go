package storage

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// legacyIrreversibleMigrations are forward migrations that predate the paired
// down-migration requirement and cannot be safely reversed without data loss.
var legacyIrreversibleMigrations = map[string]string{
	"0002_add_platform_modules": "legacy platform-module bootstrap migration shipped before paired down-migration policy",
}

// TestMigrationPairParity asserts that every forward migration has a matching
// down migration (except the documented legacy exception), that no orphan down
// migrations exist, and that transaction conventions match the migration runner.
//
//nolint:gocyclo // sequential lifecycle assertions are clearer inline.
func TestMigrationPairParity(t *testing.T) {
	t.Parallel()

	migrationsDir := filepath.Join("..", "..", "migrations")
	entries, err := os.ReadDir(migrationsDir)
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}

	ups := make(map[string]string)
	downs := make(map[string]string)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		switch {
		case strings.HasSuffix(name, ".up.sql"):
			ups[strings.TrimSuffix(name, ".up.sql")] = name
		case strings.HasSuffix(name, ".down.sql"):
			downs[strings.TrimSuffix(name, ".down.sql")] = name
		}
	}
	if len(ups) == 0 {
		t.Fatal("expected at least one forward migration")
	}

	var missingDowns []string
	for base := range ups {
		if _, ok := downs[base]; !ok {
			if _, legacy := legacyIrreversibleMigrations[base]; legacy {
				continue
			}
			missingDowns = append(missingDowns, base)
		}
	}
	sort.Strings(missingDowns)
	if len(missingDowns) > 0 {
		t.Fatalf("forward migrations without paired down migrations: %v", missingDowns)
	}

	var orphanDowns []string
	for base := range downs {
		if _, ok := ups[base]; !ok {
			orphanDowns = append(orphanDowns, base)
		}
	}
	sort.Strings(orphanDowns)
	if len(orphanDowns) > 0 {
		t.Fatalf("down migrations without a matching forward migration: %v", orphanDowns)
	}

	if _, exists := ups["0009_"]; exists {
		t.Fatal("migration 0009 is intentionally unused; do not add a 0009 migration")
	}
	for base := range ups {
		if strings.HasPrefix(base, "0009") {
			t.Fatalf("migration 0009 is intentionally unused; found %q", base)
		}
	}

	for base, name := range ups {
		if body := readMigrationFile(t, migrationsDir, name); strings.Contains(body, "BEGIN;") && !isLegacyTransactionMigration(base) {
			t.Errorf("%s must not wrap statements in BEGIN/COMMIT; the migration runner opens the transaction", name)
		}
	}
}

// isLegacyTransactionMigration reports migrations that shipped before the
// no-explicit-BEGIN forward-migration convention was enforced.
func isLegacyTransactionMigration(name string) bool {
	return name < "0022_"
}

func readMigrationFile(t *testing.T, dir, name string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("read migration %s: %v", name, err)
	}
	return string(body)
}
