package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"gopkg.in/yaml.v3"
)

type openAPIDoc struct {
	OpenAPI string         `yaml:"openapi"`
	Info    map[string]any `yaml:"info"`
	Paths   map[string]any `yaml:"paths"`
	Comp    map[string]any `yaml:"components"`
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "nav" {
		os.Exit(runNavCommand(os.Args[2:], os.Stdout, os.Stderr))
	}

	rootDir := flag.String("root", ".", "Repository root directory")
	specsDir := flag.String("dir", "", "Custom specifications directory (defaults to docs/openapi)")
	flag.Parse()

	targetDir := filepath.Join(*rootDir, "docs", "openapi")
	if *specsDir != "" {
		targetDir = *specsDir
	}

	specs := []struct {
		Name string
		Path string
	}{
		{Name: "Gateway Unified Spec", Path: filepath.Join(targetDir, "gateway.openapi.yaml")},
		{Name: "OpenAI Official Spec", Path: filepath.Join(targetDir, "openai.openapi.yaml")},
		{Name: "Anthropic Official Spec", Path: filepath.Join(targetDir, "anthropic.openapi.yaml")},
		{Name: "Groq Official Spec", Path: filepath.Join(targetDir, "groq.openapi.yaml")},
		{Name: "OpenRouter Official Spec", Path: filepath.Join(targetDir, "openrouter.openapi.yaml")},
		{Name: "Ollama Official Spec", Path: filepath.Join(targetDir, "ollama.openapi.yaml")},
		{Name: "Gemini Official Spec", Path: filepath.Join(targetDir, "gemini.openapi.yaml")},
		{Name: "MCP Protocol Spec", Path: filepath.Join(targetDir, "mcp.openapi.yaml")},
		{Name: "A2A Protocol Spec", Path: filepath.Join(targetDir, "a2a.openapi.yaml")},
		{Name: "SCIM v2 Provisioning Spec", Path: filepath.Join(targetDir, "scim.openapi.yaml")},
	}

	for _, s := range specs {
		data, err := os.ReadFile(s.Path)
		if err != nil {
			logger.Error("specgen error reading spec", slog.String("spec", s.Name), slog.String("path", s.Path), slog.Any("error", err))
			os.Exit(1)
		}
		var doc openAPIDoc
		if err := yaml.Unmarshal(data, &doc); err != nil {
			logger.Error("specgen error parsing YAML", slog.String("spec", s.Name), slog.Any("error", err))
			os.Exit(1)
		}
		if doc.OpenAPI == "" || len(doc.Paths) == 0 {
			logger.Error("specgen invalid OpenAPI document", slog.String("spec", s.Name), slog.String("version", doc.OpenAPI), slog.Int("paths", len(doc.Paths)))
			os.Exit(1)
		}
		loader := openapi3.NewLoader()
		semanticDoc, err := loader.LoadFromFile(s.Path)
		if err != nil {
			logger.Error("specgen error loading OpenAPI document", slog.String("spec", s.Name), slog.Any("error", err))
			os.Exit(1)
		}
		if err := semanticDoc.Validate(
			context.Background(),
			openapi3.DisableExamplesValidation(),
			openapi3.DisableSchemaDefaultsValidation(),
		); err != nil {
			logger.Error("specgen semantic validation failed", slog.String("spec", s.Name), slog.Any("error", err))
			os.Exit(1)
		}
		if s.Name == "Gateway Unified Spec" {
			serverFile := filepath.Join(*rootDir, "internal", "server", "server.go")
			if err := checkDataPlaneRouteCoverage(serverFile, doc.Paths); err != nil {
				logger.Error("specgen route coverage failed", slog.Any("error", err))
				os.Exit(1)
			}
			logger.Info("Verified /v1, /v1/self, /v1/goroute/mcp, /admin/v1, /auth, /openai/v1, and /anthropic/v1 route/spec parity")
		}
		pathList := make([]string, 0, len(doc.Paths))
		for k := range doc.Paths {
			pathList = append(pathList, k)
		}
		sort.Strings(pathList)
		logger.Info("Validated OpenAPI specification", slog.String("spec", s.Name), slog.String("openapi", doc.OpenAPI), slog.Int("paths", len(pathList)))
	}

	// Validate all vendored MCP YAML schema releases and embedded parity
	mcpDir := filepath.Join(*rootDir, "docs", "specs", "mcp")
	embedMCPDir := filepath.Join(*rootDir, "internal", "mcp", "spec", "schemas")
	if entries, err := os.ReadDir(mcpDir); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			ver := entry.Name()
			mcpSchemaPath := filepath.Join(mcpDir, ver, "schema.yaml")
			mcpData, err := os.ReadFile(mcpSchemaPath)
			if err != nil {
				logger.Error("specgen error reading MCP YAML schema", slog.String("version", ver), slog.String("path", mcpSchemaPath), slog.Any("error", err))
				os.Exit(1)
			}
			var mcpSchema map[string]any
			if err := yaml.Unmarshal(mcpData, &mcpSchema); err != nil {
				logger.Error("specgen error parsing MCP YAML schema", slog.String("version", ver), slog.String("path", mcpSchemaPath), slog.Any("error", err))
				os.Exit(1)
			}
			defs, ok := mcpSchema["$defs"].(map[string]any)
			if !ok {
				defs, _ = mcpSchema["definitions"].(map[string]any)
			}
			if len(defs) == 0 {
				logger.Error("specgen error: MCP YAML schema contains zero definitions", slog.String("version", ver), slog.String("path", mcpSchemaPath))
				os.Exit(1)
			}
			if err := verifyEmbeddedMCPSchema(embedMCPDir, ver, mcpSchema); err != nil {
				logger.Error("specgen error: embedded MCP schema out of sync (run 'make specgen')", slog.String("version", ver), slog.String("docs_path", mcpSchemaPath), slog.Any("error", err))
				os.Exit(1)
			}
			logger.Info("Validated MCP Schema (gzip JSON)", slog.String("version", ver), slog.Int("definitions", len(defs)))
		}
	}

	// Verify A2A Protobuf generated code freshness against committed SHA-256 digests.
	a2aPbBytes, err := verifyA2AProtoDigests(*rootDir)
	if err != nil {
		logger.Error("specgen error: A2A protobuf digest verification failed", slog.Any("error", err))
		os.Exit(1)
	}
	logger.Info("Verified A2A v1.0 Protobuf (pb) SHA-256 digests", slog.Int64("bytes", a2aPbBytes))

	// Verify Knowledge Graph invariants, ADRs, markdown links, and Go package DAG,
	// and deterministically regenerate docs/graph.json and docs/graph.md.
	graphStats, err := verifyAndGenerateDocsGraph(*rootDir, true)
	if err != nil {
		logger.Error("specgen error: docs knowledge graph verification failed", slog.Any("error", err))
		os.Exit(1)
	}
	logger.Info(
		"Verified Knowledge Graph and generated docs/graph.json and docs/graph.md",
		slog.Int("hubs", graphStats.Hubs),
		slog.Int("nodes", graphStats.Nodes),
		slog.Int("rules", graphStats.Rules),
		slog.Int("skills", graphStats.Skills),
		slog.Int("go_packages", graphStats.GoPackages),
		slog.Int("adrs", graphStats.ADRs),
		slog.Int("link_files", graphStats.LinkFiles),
	)
}

const (
	a2aProtoRelPath  = "docs/specs/a2a/v1.0/a2a.proto"
	a2aPbRelPath     = "internal/a2a/pb/a2a.pb.go"
	a2aDigestRelPath = "docs/specs/a2a/v1.0/a2a.proto.sha256"
)

func verifyEmbeddedMCPSchema(embedMCPDir, ver string, mcpSchema map[string]any) error {
	root, err := os.OpenRoot(embedMCPDir)
	if err != nil {
		return fmt.Errorf("open embedded MCP schema dir %s: %w", embedMCPDir, err)
	}
	defer func() { _ = root.Close() }()

	for _, legacy := range []string{"schema.yaml", "schema.json"} {
		legacyRel := ver + "/" + legacy
		if _, statErr := root.Stat(legacyRel); statErr == nil {
			return fmt.Errorf("unexpected legacy embedded schema %s (run 'make specgen')", filepath.Join(embedMCPDir, ver, legacy))
		}
	}
	normalized, err := json.Marshal(mcpSchema)
	if err != nil {
		return fmt.Errorf("marshal canonical schema JSON: %w", err)
	}
	embedRel := ver + "/schema.json.gz"
	embedData, err := root.ReadFile(embedRel)
	if err != nil {
		return fmt.Errorf("read %s: %w", filepath.Join(embedMCPDir, ver, "schema.json.gz"), err)
	}
	gr, err := gzip.NewReader(bytes.NewReader(embedData))
	if err != nil {
		return fmt.Errorf("open gzip schema %s: %w", embedRel, err)
	}
	defer func() { _ = gr.Close() }()
	decompressed, err := io.ReadAll(gr)
	if err != nil {
		return fmt.Errorf("decompress embedded schema %s: %w", embedRel, err)
	}
	if !bytes.Equal(decompressed, normalized) {
		return fmt.Errorf("canonical JSON parity mismatch for %s (got %d bytes, want %d bytes)", embedRel, len(decompressed), len(normalized))
	}
	return nil
}

func verifyA2AProtoDigests(rootDir string) (int64, error) {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return 0, fmt.Errorf("open repository root %s: %w", rootDir, err)
	}
	defer func() { _ = root.Close() }()

	raw, err := root.ReadFile(a2aDigestRelPath)
	if err != nil {
		return 0, fmt.Errorf("read A2A digest manifest %s: %w", a2aDigestRelPath, err)
	}

	expected := make(map[string]string, 2)
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) != 2 {
			return 0, fmt.Errorf("malformed digest entry in %s: %q", a2aDigestRelPath, trimmed)
		}
		expected[fields[1]] = strings.ToLower(fields[0])
	}

	var pbBytes int64
	for _, relPath := range []string{a2aProtoRelPath, a2aPbRelPath} {
		wantDigest, ok := expected[relPath]
		if !ok || len(wantDigest) != 64 {
			return 0, fmt.Errorf("missing or invalid SHA-256 digest for %s in %s", relPath, a2aDigestRelPath)
		}
		data, err := root.ReadFile(relPath)
		if err != nil {
			return 0, fmt.Errorf("read %s: %w", relPath, err)
		}
		if len(data) == 0 {
			return 0, fmt.Errorf("%s is empty", relPath)
		}
		sum := sha256.Sum256(data)
		gotDigest := hex.EncodeToString(sum[:])
		if gotDigest != wantDigest {
			return 0, fmt.Errorf("SHA-256 mismatch for %s (got %s, manifest has %s); regenerate protobuf and refresh %s", relPath, gotDigest, wantDigest, a2aDigestRelPath)
		}
		if relPath == a2aPbRelPath {
			pbBytes = int64(len(data))
		}
	}
	return pbBytes, nil
}
