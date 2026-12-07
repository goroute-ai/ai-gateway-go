package storage

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestMigrationPairParity asserts that every forward migration has a matching
// down migration, that no orphan down migrations exist, and that no migration
// wraps statements in explicit BEGIN/COMMIT transactions.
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

	for _, name := range ups {
		assertNoExplicitTransaction(t, migrationsDir, name)
	}
	for _, name := range downs {
		assertNoExplicitTransaction(t, migrationsDir, name)
	}
}

func assertNoExplicitTransaction(t *testing.T, dir, name string) {
	t.Helper()
	body := strings.ToUpper(readMigrationFile(t, dir, name))
	if strings.Contains(body, "BEGIN;") || strings.Contains(body, "COMMIT;") {
		t.Errorf("%s must not wrap statements in BEGIN;/COMMIT;; the migration runner controls transaction boundaries", name)
	}
}

func readMigrationFile(t *testing.T, dir, name string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("read migration %s: %v", name, err)
	}
	return string(body)
}
