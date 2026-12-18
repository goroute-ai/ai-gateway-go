package main

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

func gzipForTest(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestVerifyEmbeddedMCPSchema_RepoParityAndDriftDetection(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..")
	mcpDir := filepath.Join(root, "docs", "specs", "mcp")
	embedDir := filepath.Join(root, "internal", "mcp", "spec", "schemas")

	entries, err := os.ReadDir(mcpDir)
	if err != nil {
		t.Fatalf("read %s: %v", mcpDir, err)
	}
	checked := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		ver := entry.Name()
		raw, err := os.ReadFile(filepath.Join(mcpDir, ver, "schema.yaml"))
		if err != nil {
			t.Fatalf("read schema.yaml %s: %v", ver, err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal %s: %v", ver, err)
		}
		if err := verifyEmbeddedMCPSchema(embedDir, ver, doc); err != nil {
			t.Fatalf("verifyEmbeddedMCPSchema(%s): %v", ver, err)
		}
		checked++
	}
	if checked != 5 {
		t.Fatalf("expected 5 MCP schema versions, checked %d", checked)
	}

	t.Run("rejects leftover legacy schema.yaml", func(t *testing.T) {
		tmp := t.TempDir()
		verDir := filepath.Join(tmp, "2026-07-28")
		if err := os.MkdirAll(verDir, 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(verDir, "schema.yaml"), []byte("{}"), 0o600); err != nil {
			t.Fatalf("write legacy schema.yaml: %v", err)
		}
		if err := verifyEmbeddedMCPSchema(tmp, "2026-07-28", map[string]any{}); err == nil {
			t.Fatal("expected error for leftover legacy schema.yaml")
		}
	})

	t.Run("rejects corrupt gzip schema.json.gz", func(t *testing.T) {
		tmp := t.TempDir()
		verDir := filepath.Join(tmp, "2026-07-28")
		if err := os.MkdirAll(verDir, 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(verDir, "schema.json.gz"), []byte("not-gzip"), 0o600); err != nil {
			t.Fatalf("write corrupt gz: %v", err)
		}
		if err := verifyEmbeddedMCPSchema(tmp, "2026-07-28", map[string]any{"type": "object"}); err == nil {
			t.Fatal("expected error for corrupt schema.json.gz")
		}
	})

	t.Run("rejects drifted canonical JSON inside valid gzip", func(t *testing.T) {
		tmp := t.TempDir()
		verDir := filepath.Join(tmp, "2026-07-28")
		if err := os.MkdirAll(verDir, 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		staleGZ := gzipForTest(t, []byte(`{"type":"string"}`))
		if err := os.WriteFile(filepath.Join(verDir, "schema.json.gz"), staleGZ, 0o600); err != nil {
			t.Fatalf("write stale gz: %v", err)
		}
		if err := verifyEmbeddedMCPSchema(tmp, "2026-07-28", map[string]any{"type": "object"}); err == nil {
			t.Fatal("expected parity mismatch error for drifted canonical JSON")
		}
	})
}
