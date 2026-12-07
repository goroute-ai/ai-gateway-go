package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyAndGenerateDocsGraph_RepoParity(t *testing.T) {
	stats, err := verifyAndGenerateDocsGraph(filepath.Join("..", ".."), false)
	if err != nil {
		t.Fatalf("expected repository Knowledge Graph verification to pass, got: %v", err)
	}
	if stats.Hubs != 6 {
		t.Fatalf("expected 6 domain hubs, got %d", stats.Hubs)
	}
	if stats.Nodes != 42 {
		t.Fatalf("expected 42 atomic leaf nodes, got %d", stats.Nodes)
	}
	if stats.Rules != 6 {
		t.Fatalf("expected 6 agent rules, got %d", stats.Rules)
	}
	if stats.Skills != 8 {
		t.Fatalf("expected 8 agent skills, got %d", stats.Skills)
	}
	if stats.GoPackages != 55 {
		t.Fatalf("expected 55 non-versioned Go packages, got %d", stats.GoPackages)
	}
	if stats.ADRs != len(requiredADRRelPaths) {
		t.Fatalf("expected %d verified ADRs, got %d", len(requiredADRRelPaths), stats.ADRs)
	}
	if stats.LinkFiles == 0 {
		t.Fatal("expected markdown link scanner to inspect repository markdown files")
	}
}

func writeFixtureFile(t *testing.T, rootDir, relPath, content string) {
	t.Helper()
	full := filepath.Join(rootDir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", relPath, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", relPath, err)
	}
}

func buildValidGraphFixture(t *testing.T) string {
	t.Helper()
	tmpDir := t.TempDir()

	writeFixtureFile(t, tmpDir, "go.mod", "module github.com/example/fixture\n\ngo 1.26.0\n")
	writeFixtureFile(t, tmpDir, "internal/domain/doc.go", "package domain\n")
	writeFixtureFile(t, tmpDir, "internal/server/server.go", "package server\n\nimport _ \"github.com/example/fixture/internal/domain\"\n")
	writeFixtureFile(t, tmpDir, "internal/mcp/spec/v20250326/gen.go", "package v20250326\n")
	writeFixtureFile(t, tmpDir, "internal/server/server_test.go", "package server\n")

	for _, relPath := range linkCheckFixedFiles {
		writeFixtureFile(t, tmpDir, relPath, "# Placeholder\n\nSee [docs](docs/README.md) or `./missing` inside inline code.\n")
	}
	// Subdirectory files need repo-relative paths that resolve from their parent directory.
	writeFixtureFile(t, tmpDir, "web/AGENTS.md", "# Web\n\nSee [root](../README.md).\n")
	writeFixtureFile(t, tmpDir, "migrations/AGENTS.md", "# Migrations\n\nSee [root](../README.md).\n")
	writeFixtureFile(t, tmpDir, "migrations/README.md", "# Migrations\n\nSee [root](../README.md).\n")
	writeFixtureFile(t, tmpDir, "pkg/gateway/AGENTS.md", "# SDK\n\nSee [root](../../README.md).\n")
	writeFixtureFile(t, tmpDir, "tests/verification/README.md", "# Verification\n\nSee [root](../../README.md).\n")
	writeFixtureFile(t, tmpDir, "tests/guardrails/README.md", "# Guardrails\n\nSee [root](../../README.md).\n")

	writeFixtureFile(t, tmpDir, ".agents/rules/00-core.md", `---
trigger: always_on
description: Core invariants for fixture tests.
---

# Core Rules
`)
	writeFixtureFile(t, tmpDir, ".agents/skills/fixture-skill/SKILL.md", `---
name: fixture-skill
description: Fixture procedural skill for unit testing.
---

# Fixture Skill
`)

	for _, relPath := range requiredADRRelPaths {
		writeFixtureFile(t, tmpDir, relPath, "# ADR\n\nAccepted.\n")
	}

	writeFixtureFile(t, tmpDir, docsRootRelPath, `---
id: docs-root
title: Fixture Knowledge Graph Root
kind: root
summary: Minimal test knowledge graph root.
children:
  - platform
---

# Root

See [Platform](./hubs/platform.md).
`)

	writeFixtureFile(t, tmpDir, "docs/hubs/platform.md", `---
id: platform
title: Platform Hub
kind: hub
summary: Core platform nodes for fixture testing.
children:
  - platform-topology
  - platform-architecture-status
---

# Platform Hub

- [Topology](../nodes/platform/topology.md)
- [Architecture Status](../nodes/platform/architecture-status.md)
`)

	writeFixtureFile(t, tmpDir, "docs/nodes/platform/topology.md", `---
id: platform-topology
title: System Topology
kind: architecture
hub: platform
summary: Core domain and server packages.
code_paths:
  - internal/domain
  - internal/server/server.go
tests:
  - internal/server/server_test.go
depends_on: []
related:
  - platform-architecture-status
rules:
  - .agents/rules/00-core.md
skills:
  - fixture-skill
source_of_truth:
  - internal/server/server.go
---

# System Topology

`+"```markdown\n[ignored](does-not-exist.md)\n```"+`
`)

	var archBody strings.Builder
	archBody.WriteString(`---
id: platform-architecture-status
title: Architecture Status Matrix
kind: standard
hub: platform
summary: Architecture status matrix and ADR links.
code_paths:
  - internal/domain/doc.go
tests:
  - internal/server/server_test.go
depends_on:
  - platform-topology
related: []
rules:
  - .agents/rules/00-core.md
skills:
  - fixture-skill
source_of_truth:
  - docs/adr/0001-openapi-contract-strategy.md
---

# Architecture Status Matrix

`)
	for _, relPath := range requiredADRRelPaths {
		ref := strings.TrimPrefix(relPath, "docs/")
		archBody.WriteString("- [")
		archBody.WriteString(ref)
		archBody.WriteString("](../../")
		archBody.WriteString(ref)
		archBody.WriteString(")\n")
	}
	writeFixtureFile(t, tmpDir, archStatusRelPath, archBody.String())

	return tmpDir
}

func TestVerifyAndGenerateDocsGraph_ValidFixture(t *testing.T) {
	root := buildValidGraphFixture(t)
	stats, err := verifyAndGenerateDocsGraph(root, false)
	if err != nil {
		t.Fatalf("expected valid fixture to pass, got: %v", err)
	}
	if stats.Hubs != 1 || stats.Nodes != 2 || stats.GoPackages != 2 || stats.ADRs != 5 {
		t.Fatalf("unexpected fixture stats: %+v", stats)
	}
}

func TestVerifyAndGenerateDocsGraph_ValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(t *testing.T, root string)
		wantErr string
	}{
		{
			name: "cycle in depends_on fails",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				writeFixtureFile(t, root, "docs/nodes/platform/topology.md", `---
id: platform-topology
title: System Topology
kind: architecture
hub: platform
summary: Core domain and server packages.
code_paths:
  - internal/domain
  - internal/server/server.go
depends_on:
  - platform-architecture-status
---

# System Topology
`)
			},
			wantErr: "cycle detected in depends_on graph",
		},
		{
			name: "orphan leaf node fails",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				writeFixtureFile(t, root, "docs/nodes/platform/orphan.md", `---
id: platform-orphan
title: Orphan Node
kind: reference
hub: platform
summary: Leaf not listed in hub children.
---

# Orphan
`)
			},
			wantErr: "orphan leaf node",
		},
		{
			name: "oversized leaf node fails",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				oversized := `---
id: platform-topology
title: System Topology
kind: architecture
hub: platform
summary: Core domain and server packages.
code_paths:
  - internal/domain
  - internal/server/server.go
---

# System Topology
` + strings.Repeat("a", maxLeafBytes+64) + "\n"
				writeFixtureFile(t, root, "docs/nodes/platform/topology.md", oversized)
			},
			wantErr: "exceeds hard budget",
		},
		{
			name: "broken relative markdown link fails",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				writeFixtureFile(t, root, "README.md", "# Readme\n\nBroken [link](./docs/DOES_NOT_EXIST.md).\n")
			},
			wantErr: "broken relative link",
		},
		{
			name: "missing ADR reference fails",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				archPath := filepath.Join(root, filepath.FromSlash(archStatusRelPath))
				raw, err := os.ReadFile(archPath)
				if err != nil {
					t.Fatalf("read arch status: %v", err)
				}
				omitted := strings.ReplaceAll(string(raw), "adr/0005-quality-gate-ratchet.md", "adr/0001-openapi-contract-strategy.md")
				writeFixtureFile(t, root, archStatusRelPath, omitted)
			},
			wantErr: "does not reference ADR",
		},
		{
			name: "missing code_paths file fails",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				writeFixtureFile(t, root, "docs/nodes/platform/topology.md", `---
id: platform-topology
title: System Topology
kind: architecture
hub: platform
summary: Core domain and server packages.
code_paths:
  - internal/domain
  - internal/server/missing_file.go
---

# System Topology
`)
			},
			wantErr: "code_paths path",
		},
		{
			name: "uncovered Go package fails",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				writeFixtureFile(t, root, "internal/orphanpkg/doc.go", "package orphanpkg\n")
			},
			wantErr: "uncovered Go packages",
		},
		{
			name: "skill name mismatch fails",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				writeFixtureFile(t, root, ".agents/skills/fixture-skill/SKILL.md", `---
name: wrong-name
description: Mismatched skill name.
---

# Wrong Name
`)
			},
			wantErr: "must match directory name",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := buildValidGraphFixture(t)
			tc.mutate(t, root)
			_, err := verifyAndGenerateDocsGraph(root, false)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}
}

func TestVerifyAndGenerateDocsGraph_DeterministicOutputs(t *testing.T) {
	root := buildValidGraphFixture(t)

	if _, err := verifyAndGenerateDocsGraph(root, true); err != nil {
		t.Fatalf("first generation failed: %v", err)
	}
	jsonFirst, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(graphJSONRelPath)))
	if err != nil {
		t.Fatalf("read first graph.json: %v", err)
	}
	mdFirst, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(graphMDRelPath)))
	if err != nil {
		t.Fatalf("read first graph.md: %v", err)
	}

	if _, err := verifyAndGenerateDocsGraph(root, true); err != nil {
		t.Fatalf("second generation failed: %v", err)
	}
	jsonSecond, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(graphJSONRelPath)))
	if err != nil {
		t.Fatalf("read second graph.json: %v", err)
	}
	mdSecond, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(graphMDRelPath)))
	if err != nil {
		t.Fatalf("read second graph.md: %v", err)
	}

	if !bytes.Equal(jsonFirst, jsonSecond) {
		t.Fatal("docs/graph.json output is not byte-identical across consecutive runs")
	}
	if !bytes.Equal(mdFirst, mdSecond) {
		t.Fatal("docs/graph.md output is not byte-identical across consecutive runs")
	}

	var parsed knowledgeGraph
	if err := json.Unmarshal(jsonFirst, &parsed); err != nil {
		t.Fatalf("generated graph.json is invalid JSON: %v", err)
	}
	if parsed.SchemaVersion != 1 || parsed.GeneratedBy != "cmd/specgen" {
		t.Fatalf("unexpected graph metadata: version=%d generated_by=%q", parsed.SchemaVersion, parsed.GeneratedBy)
	}
	if len(parsed.Hubs) != 1 {
		t.Fatalf("expected 1 hub in generated graph.json, got %d", len(parsed.Hubs))
	}
	if parsed.Stats.OrphanNodes != 0 || parsed.Stats.UncoveredPackages != 0 || parsed.Stats.BrokenLinks != 0 {
		t.Fatalf("expected zero truth stats, got %+v", parsed.Stats)
	}
	if parsed.Stats.GoPackages != 2 || len(parsed.GoPackages) != 2 {
		t.Fatalf("expected 2 Go packages in generated graph.json, got %+v", parsed.Stats)
	}
	if !strings.Contains(string(mdFirst), "Code generated by cmd/specgen; DO NOT EDIT.") {
		t.Fatal("generated graph.md is missing auto-generated banner")
	}
	if !strings.Contains(string(mdFirst), "```mermaid") {
		t.Fatal("generated graph.md is missing Mermaid diagram")
	}
}

func TestVerifyAndGenerateDocsGraph_ClaudeMirrors(t *testing.T) {
	root := buildValidGraphFixture(t)
	writeFixtureFile(t, root, ".agents/rules/10-go.md", `---
trigger: glob
globs: "**/*.go, go.mod"
description: Go rules for fixture.
---

# Go Rules
`)
	writeFixtureFile(t, root, ".agents/skills/fixture-skill/references/note.md", "# Note\n\nSee [skill](../SKILL.md).\n")
	writeFixtureFile(t, root, ".agents/skills/fixture-skill/scripts/run.sh", "#!/bin/sh\necho ok\n")
	writeFixtureFile(t, root, ".agents/skills/fixture-skill/scripts/__pycache__/cached.pyc", "bytecode")
	writeFixtureFile(t, root, ".agents/skills/fixture-skill/scripts/orphan.pyc", "bytecode")
	writeFixtureFile(t, root, ".agents/skills/fixture-skill/.DS_Store", "finder")

	if _, err := verifyAndGenerateDocsGraph(root, true); err != nil {
		t.Fatalf("verify/generate: %v", err)
	}

	rule := readFixtureFile(t, root, ".claude/rules/10-go.md")
	if !strings.Contains(rule, "paths:") || !strings.Contains(rule, "**/*.go") || !strings.Contains(rule, "go.mod") {
		t.Fatalf("claude rule frontmatter missing paths: %s", rule)
	}
	if !strings.Contains(rule, "Generated from .agents/rules/10-go.md") {
		t.Fatalf("claude rule missing generated header: %s", rule)
	}
	core := readFixtureFile(t, root, ".claude/rules/00-core.md")
	if strings.Contains(core, "paths:") {
		t.Fatalf("always_on rule must not gain paths: %s", core)
	}
	skill := readFixtureFile(t, root, ".claude/skills/fixture-skill/SKILL.md")
	if !strings.Contains(skill, "Generated from .agents/skills/fixture-skill/SKILL.md") {
		t.Fatalf("skill mirror missing generated header: %s", skill)
	}
	readFixtureFile(t, root, ".claude/skills/fixture-skill/references/note.md")
	readFixtureFile(t, root, ".claude/skills/fixture-skill/scripts/run.sh")
	for _, skipped := range []string{
		".claude/skills/fixture-skill/scripts/__pycache__",
		".claude/skills/fixture-skill/scripts/__pycache__/cached.pyc",
		".claude/skills/fixture-skill/scripts/orphan.pyc",
		".claude/skills/fixture-skill/.DS_Store",
	} {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(skipped))); !os.IsNotExist(err) {
			t.Fatalf("expected %s not to be copied into Claude mirror, stat err=%v", skipped, err)
		}
	}
}

func readFixtureFile(t *testing.T, rootDir, relPath string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(rootDir, filepath.FromSlash(relPath)))
	if err != nil {
		t.Fatalf("read %s: %v", relPath, err)
	}
	return string(raw)
}
