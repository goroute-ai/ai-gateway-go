package storage

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/goroute-ai/ai-gateway-go/migrations"
)

func TestRunMigrations_ErrorsWithoutPoolOrDir(t *testing.T) {
	ctx := context.Background()

	if err := RunMigrations(ctx, nil, "0001_init.up.sql"); err == nil {
		t.Fatal("expected error when pool is nil in RunMigrations")
	}
	if err := RunMigrationsDir(ctx, nil, t.TempDir()); err == nil {
		t.Fatal("expected error when pool is nil in RunMigrationsDir")
	}
	if err := RunMigrationsDir(ctx, nil, filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected error when migrations dir does not exist")
	}
	if err := RunMigrationsFS(ctx, nil, nil); err == nil {
		t.Fatal("expected error when fsys is nil in RunMigrationsFS")
	}
	if err := RunMigrationsFS(ctx, nil, fstest.MapFS{}); err == nil {
		t.Fatal("expected error when pool is nil in RunMigrationsFS")
	}
	if err := RunMigrationsDirOrFS(ctx, nil, filepath.Join(t.TempDir(), "missing"), nil); err == nil {
		t.Fatal("expected error when migrations dir does not exist and fallback is nil")
	}
	if err := RunMigrationsDirOrFS(ctx, nil, filepath.Join(t.TempDir(), "missing"), migrations.UpFS); err == nil {
		t.Fatal("expected pool-nil error after falling back to embedded migrations FS")
	}
}

func TestEmbeddedMigrationsFS_MatchesDiskUpMigrations(t *testing.T) {
	diskEntries, err := os.ReadDir(filepath.Join("..", "..", "migrations"))
	if err != nil {
		t.Fatalf("read on-disk migrations dir: %v", err)
	}
	var diskUp []string
	for _, e := range diskEntries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".up.sql") {
			diskUp = append(diskUp, e.Name())
		}
	}
	sort.Strings(diskUp)

	embedEntries, err := fs.ReadDir(migrations.UpFS, ".")
	if err != nil {
		t.Fatalf("read embedded migrations fs: %v", err)
	}
	var embedUp []string
	for _, e := range embedEntries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".up.sql") {
			embedUp = append(embedUp, e.Name())
		}
	}
	sort.Strings(embedUp)

	if len(embedUp) == 0 {
		t.Fatal("expected non-empty embedded *.up.sql migrations")
	}
	if !slices.Equal(diskUp, embedUp) {
		t.Fatalf("embedded migrations mismatch disk: disk=%d embed=%d", len(diskUp), len(embedUp))
	}
}

func TestAdoptBaseline_ErrorsWithoutPoolOrSource(t *testing.T) {
	ctx := t.Context()

	if _, err := AdoptBaselineDir(ctx, nil, t.TempDir(), AdoptBaselineOptions{}); err == nil {
		t.Fatal("expected error when baseline file is missing in dir")
	}
	if _, err := AdoptBaselineDir(ctx, nil, filepath.Join(t.TempDir(), "missing"), AdoptBaselineOptions{}); err == nil {
		t.Fatal("expected error when migrations dir does not exist")
	}
	if _, err := AdoptBaselineDir(ctx, nil, filepath.Join("..", "..", "migrations"), AdoptBaselineOptions{}); err == nil {
		t.Fatal("expected error when pool is nil in AdoptBaselineDir")
	}
	if _, err := AdoptBaselineFS(ctx, nil, nil, AdoptBaselineOptions{}); err == nil {
		t.Fatal("expected error when fsys is nil in AdoptBaselineFS")
	}
	if _, err := AdoptBaselineFS(ctx, nil, fstest.MapFS{}, AdoptBaselineOptions{}); err == nil {
		t.Fatal("expected error when baseline file is missing in fsys")
	}
	if _, err := AdoptBaselineFS(ctx, nil, migrations.UpFS, AdoptBaselineOptions{}); err == nil {
		t.Fatal("expected error when pool is nil in AdoptBaselineFS")
	}
	if _, err := AdoptBaselineDirOrFS(ctx, nil, filepath.Join(t.TempDir(), "missing"), nil, AdoptBaselineOptions{}); err == nil {
		t.Fatal("expected error when migrations dir does not exist and fallback is nil")
	}
	if _, err := AdoptBaselineDirOrFS(ctx, nil, filepath.Join(t.TempDir(), "missing"), migrations.UpFS, AdoptBaselineOptions{}); err == nil {
		t.Fatal("expected pool-nil error after falling back to embedded migrations FS")
	}
}

func TestBuildStaticBaselineSnapshot_HasAll51Tables(t *testing.T) {
	snap := buildStaticBaselineSnapshot()
	if len(snap.tables) != 51 {
		t.Fatalf("expected 51 tables in static baseline manifest, got %d", len(snap.tables))
	}
	for tbl := range snap.tables {
		if len(snap.primaryKeys[tbl]) == 0 {
			t.Fatalf("table %s missing primary key in static manifest", tbl)
		}
		if len(snap.columns[tbl]) == 0 {
			t.Fatalf("table %s missing columns in static manifest", tbl)
		}
	}
}
