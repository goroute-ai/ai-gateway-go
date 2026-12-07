package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	docsRootRelPath         = "docs/README.md"
	archStatusRelPath       = "docs/nodes/platform/architecture-status.md"
	architectureMatrixTitle = "Architecture Status Matrix"
	graphJSONRelPath        = "docs/graph.json"
	graphMDRelPath          = "docs/graph.md"
	claudeRulesDir          = ".claude/rules"
	claudeSkillsDir         = ".claude/skills"
	defaultModulePath       = "github.com/goroute-ai/ai-gateway-go"

	agentMirrorHeader = "<!-- Generated from %s by make specgen; DO NOT EDIT. -->"

	maxHubBytes   = 3072
	maxHubLines   = 70
	maxLeafBytes  = 6144
	maxLeafLines  = 160
	maxRuleBytes  = 3072
	maxSkillBytes = 6144
)

var requiredADRRelPaths = []string{
	"docs/adr/0001-openapi-contract-strategy.md",
	"docs/adr/0002-postgres-repository-independence.md",
	"docs/adr/0003-server-application-service-extraction.md",
	"docs/adr/0004-inward-import-boundaries.md",
	"docs/adr/0005-quality-gate-ratchet.md",
}

var linkCheckFixedFiles = []string{
	"README.md",
	"AGENTS.md",
	"CLAUDE.md",
	"CONTRIBUTING.md",
	"SECURITY.md",
	"CHANGELOG.md",
	"web/AGENTS.md",
	"migrations/AGENTS.md",
	"pkg/gateway/AGENTS.md",
	"migrations/README.md",
	"tests/verification/README.md",
	"tests/guardrails/README.md",
}

var layer0Packages = map[string]struct{}{
	"internal/domain":     {},
	"internal/httpx":      {},
	"internal/redaction":  {},
	"internal/requestctx": {},
}

var layer2Prefixes = []string{
	"internal/a2a",
	"internal/admission",
	"internal/audit",
	"internal/batches",
	"internal/bootstrap",
	"internal/cache",
	"internal/controlplane",
	"internal/files",
	"internal/finops",
	"internal/guardrails",
	"internal/mcp",
	"internal/modelmgmt",
	"internal/orchestrator",
	"internal/router",
	"internal/scim",
}

var layer1ExplicitSubpackages = map[string]struct{}{
	"internal/a2a/pb":   {},
	"internal/mcp/spec": {},
}

type docsGraphStats struct {
	Hubs       int
	Nodes      int
	Rules      int
	Skills     int
	GoPackages int
	ADRs       int
	LinkFiles  int
}

type hubFrontmatter struct {
	ID       string   `yaml:"id"`
	Title    string   `yaml:"title"`
	Kind     string   `yaml:"kind"`
	Summary  string   `yaml:"summary"`
	Children []string `yaml:"children"`
}

type leafFrontmatter struct {
	ID            string   `yaml:"id"`
	Title         string   `yaml:"title"`
	Kind          string   `yaml:"kind"`
	Hub           string   `yaml:"hub"`
	Summary       string   `yaml:"summary"`
	CodePaths     []string `yaml:"code_paths"`
	Tests         []string `yaml:"tests"`
	DependsOn     []string `yaml:"depends_on"`
	Related       []string `yaml:"related"`
	Rules         []string `yaml:"rules"`
	Skills        []string `yaml:"skills"`
	SourceOfTruth []string `yaml:"source_of_truth"`
}

type ruleFrontmatter struct {
	Trigger     string `yaml:"trigger"`
	Globs       string `yaml:"globs"`
	Description string `yaml:"description"`
}

type skillFrontmatter struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
}

type knowledgeGraph struct {
	SchemaVersion int              `json:"schema_version"`
	GeneratedBy   string           `json:"generated_by"`
	Module        string           `json:"module"`
	Stats         graphStats       `json:"stats"`
	Hubs          []graphHub       `json:"hubs"`
	Nodes         []graphNode      `json:"nodes"`
	Rules         []graphRule      `json:"rules"`
	Skills        []graphSkill     `json:"skills"`
	GoPackages    []graphGoPackage `json:"go_packages"`
}

type graphHub struct {
	ID       string   `json:"id"`
	Path     string   `json:"path"`
	Title    string   `json:"title"`
	Summary  string   `json:"summary"`
	Children []string `json:"children"`
}

type graphStats struct {
	Hubs              int `json:"hubs"`
	Nodes             int `json:"nodes"`
	Rules             int `json:"rules"`
	Skills            int `json:"skills"`
	GoPackages        int `json:"go_packages"`
	ADRs              int `json:"adrs"`
	OrphanNodes       int `json:"orphan_nodes"`
	UncoveredPackages int `json:"uncovered_packages"`
	BrokenLinks       int `json:"broken_links"`
}

type graphNode struct {
	ID            string   `json:"id"`
	Path          string   `json:"path"`
	Title         string   `json:"title"`
	Kind          string   `json:"kind"`
	Hub           string   `json:"hub,omitempty"`
	Summary       string   `json:"summary"`
	Bytes         int      `json:"bytes"`
	Lines         int      `json:"lines"`
	TokensEst     int      `json:"tokens_est"`
	Children      []string `json:"children,omitempty"`
	CodePaths     []string `json:"code_paths,omitempty"`
	Tests         []string `json:"tests,omitempty"`
	DependsOn     []string `json:"depends_on,omitempty"`
	Related       []string `json:"related,omitempty"`
	Rules         []string `json:"rules,omitempty"`
	Skills        []string `json:"skills,omitempty"`
	SourceOfTruth []string `json:"source_of_truth,omitempty"`
}

type graphRule struct {
	Path        string `json:"path"`
	Trigger     string `json:"trigger"`
	Globs       string `json:"globs,omitempty"`
	Description string `json:"description"`
	Bytes       int    `json:"bytes"`
}

type graphSkill struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Description string `json:"description"`
	Bytes       int    `json:"bytes"`
}

type graphGoPackage struct {
	Pkg      string   `json:"pkg"`
	Layer    int      `json:"layer"`
	Files    int      `json:"files"`
	Imports  []string `json:"imports"`
	DocNodes []string `json:"doc_nodes"`
}

// verifyAndGenerateDocsGraph validates all 9 Knowledge Graph invariants across
// docs/, .agents/, ADRs, relative markdown links, and the live Go package DAG,
// and deterministically writes docs/graph.json and docs/graph.md when writeOutputs is true.
func verifyAndGenerateDocsGraph(rootDir string, writeOutputs bool) (docsGraphStats, error) {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return docsGraphStats{}, fmt.Errorf("open repository root %s: %w", rootDir, err)
	}
	defer func() { _ = root.Close() }()

	rootNode, hubs, err := loadRootAndHubs(root)
	if err != nil {
		return docsGraphStats{}, err
	}
	leaves, err := loadLeafNodes(root)
	if err != nil {
		return docsGraphStats{}, err
	}
	rules, err := loadAgentRules(root)
	if err != nil {
		return docsGraphStats{}, err
	}
	skills, skillSet, err := loadAgentSkills(root)
	if err != nil {
		return docsGraphStats{}, err
	}

	if err := validateGraphTopology(rootNode, hubs, leaves); err != nil {
		return docsGraphStats{}, err
	}
	if err := validateNodeReferences(root, leaves, skillSet); err != nil {
		return docsGraphStats{}, err
	}
	linkFiles, err := verifyMarkdownLinks(root, writeOutputs)
	if err != nil {
		return docsGraphStats{}, err
	}
	adrCount, err := verifyArchitectureStatusAndADRs(root)
	if err != nil {
		return docsGraphStats{}, err
	}

	modulePath := readModulePath(root)
	goPkgs, err := extractGoPackages(root, modulePath, leaves)
	if err != nil {
		return docsGraphStats{}, err
	}

	graph := buildKnowledgeGraph(modulePath, rootNode, hubs, leaves, rules, skills, goPkgs, adrCount)
	if writeOutputs {
		if err := writeGraphOutputs(root, graph); err != nil {
			return docsGraphStats{}, err
		}
		if err := writeAgentMirrors(root, rules, skills); err != nil {
			return docsGraphStats{}, err
		}
	}

	return docsGraphStats{
		Hubs:       len(hubs),
		Nodes:      len(leaves),
		Rules:      len(rules),
		Skills:     len(skills),
		GoPackages: len(goPkgs),
		ADRs:       adrCount,
		LinkFiles:  linkFiles,
	}, nil
}

func extractFrontmatter(raw []byte, relPath string) ([]byte, error) {
	fm, _, err := splitFrontmatter(raw, relPath)
	return fm, err
}

func splitFrontmatter(raw []byte, relPath string) ([]byte, []byte, error) {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if !strings.HasPrefix(text, "---\n") {
		return nil, nil, fmt.Errorf("%s: missing opening YAML frontmatter delimiter '---'", relPath)
	}
	rest := text[4:]
	for lineIdx, offset := 0, 0; offset <= len(rest); lineIdx++ {
		nl := strings.IndexByte(rest[offset:], '\n')
		var line string
		var next int
		if nl < 0 {
			line = rest[offset:]
			next = len(rest) + 1
		} else {
			line = rest[offset : offset+nl]
			next = offset + nl + 1
		}
		if strings.TrimSpace(line) == "---" {
			fm := []byte(rest[:offset])
			body := []byte(strings.TrimPrefix(rest[next:], "\n"))
			return fm, body, nil
		}
		if lineIdx > 200 {
			break
		}
		offset = next
	}
	return nil, nil, fmt.Errorf("%s: missing closing YAML frontmatter delimiter '---'", relPath)
}

func decodeStrictYAML(fmBytes []byte, out any, relPath string) error {
	dec := yaml.NewDecoder(bytes.NewReader(fmBytes))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("%s: invalid YAML frontmatter: %w", relPath, err)
	}
	return nil
}

func countLines(raw []byte) int {
	if len(raw) == 0 {
		return 0
	}
	n := bytes.Count(raw, []byte{'\n'})
	if raw[len(raw)-1] != '\n' {
		n++
	}
	return n
}

func estimateTokens(byteLen int) int {
	return (byteLen + 3) / 4
}

func checkBudget(relPath string, size, maxBytes, lines, maxLines int) error {
	if size > maxBytes {
		return fmt.Errorf("%s: size %d bytes exceeds hard budget of %d bytes", relPath, size, maxBytes)
	}
	if maxLines > 0 && lines > maxLines {
		return fmt.Errorf("%s: line count %d exceeds hard budget of %d lines", relPath, lines, maxLines)
	}
	return nil
}

func parseHubFile(root *os.Root, relPath, wantKind string) (graphNode, error) {
	raw, err := root.ReadFile(relPath)
	if err != nil {
		return graphNode{}, fmt.Errorf("read %s: %w", relPath, err)
	}
	lines := countLines(raw)
	if err := checkBudget(relPath, len(raw), maxHubBytes, lines, maxHubLines); err != nil {
		return graphNode{}, err
	}
	fmBytes, err := extractFrontmatter(raw, relPath)
	if err != nil {
		return graphNode{}, err
	}
	var fm hubFrontmatter
	if err := decodeStrictYAML(fmBytes, &fm, relPath); err != nil {
		return graphNode{}, err
	}
	if strings.TrimSpace(fm.ID) == "" || strings.TrimSpace(fm.Title) == "" ||
		strings.TrimSpace(fm.Summary) == "" || fm.Kind != wantKind {
		return graphNode{}, fmt.Errorf("%s: required frontmatter fields id, title, summary, and kind=%q must be set", relPath, wantKind)
	}
	if len(fm.Children) == 0 {
		return graphNode{}, fmt.Errorf("%s: children list must not be empty", relPath)
	}
	return graphNode{
		ID:        strings.TrimSpace(fm.ID),
		Path:      relPath,
		Title:     strings.TrimSpace(fm.Title),
		Kind:      fm.Kind,
		Summary:   strings.TrimSpace(fm.Summary),
		Bytes:     len(raw),
		Lines:     lines,
		TokensEst: estimateTokens(len(raw)),
		Children:  trimSlice(fm.Children),
	}, nil
}

func loadRootAndHubs(root *os.Root) (graphNode, []graphNode, error) {
	rootNode, err := parseHubFile(root, docsRootRelPath, "root")
	if err != nil {
		return graphNode{}, nil, err
	}

	hubPaths, err := collectMarkdownFiles(root, "docs/hubs")
	if err != nil {
		return graphNode{}, nil, err
	}
	if len(hubPaths) == 0 {
		return graphNode{}, nil, errors.New("docs/hubs: expected at least one domain hub markdown file")
	}

	hubs := make([]graphNode, 0, len(hubPaths))
	for _, relPath := range hubPaths {
		hub, err := parseHubFile(root, relPath, "hub")
		if err != nil {
			return graphNode{}, nil, err
		}
		hubs = append(hubs, hub)
	}
	return rootNode, hubs, nil
}

func loadLeafNodes(root *os.Root) ([]graphNode, error) {
	leafPaths, err := collectMarkdownFiles(root, "docs/nodes")
	if err != nil {
		return nil, err
	}
	if len(leafPaths) == 0 {
		return nil, errors.New("docs/nodes: expected at least one atomic leaf node markdown file")
	}

	leaves := make([]graphNode, 0, len(leafPaths))
	for _, relPath := range leafPaths {
		raw, err := root.ReadFile(relPath)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", relPath, err)
		}
		lines := countLines(raw)
		if err := checkBudget(relPath, len(raw), maxLeafBytes, lines, maxLeafLines); err != nil {
			return nil, err
		}
		fmBytes, err := extractFrontmatter(raw, relPath)
		if err != nil {
			return nil, err
		}
		var fm leafFrontmatter
		if err := decodeStrictYAML(fmBytes, &fm, relPath); err != nil {
			return nil, err
		}
		if strings.TrimSpace(fm.ID) == "" || strings.TrimSpace(fm.Title) == "" ||
			strings.TrimSpace(fm.Kind) == "" || strings.TrimSpace(fm.Hub) == "" ||
			strings.TrimSpace(fm.Summary) == "" {
			return nil, fmt.Errorf("%s: required leaf frontmatter fields id, title, kind, hub, and summary must be non-empty", relPath)
		}
		if fm.Kind == "root" || fm.Kind == "hub" {
			return nil, fmt.Errorf("%s: leaf node cannot use reserved kind %q", relPath, fm.Kind)
		}
		leaves = append(leaves, graphNode{
			ID:            strings.TrimSpace(fm.ID),
			Path:          relPath,
			Title:         strings.TrimSpace(fm.Title),
			Kind:          strings.TrimSpace(fm.Kind),
			Hub:           strings.TrimSpace(fm.Hub),
			Summary:       strings.TrimSpace(fm.Summary),
			Bytes:         len(raw),
			Lines:         lines,
			TokensEst:     estimateTokens(len(raw)),
			CodePaths:     sortUniqueSlice(fm.CodePaths),
			Tests:         sortUniqueSlice(fm.Tests),
			DependsOn:     sortUniqueSlice(fm.DependsOn),
			Related:       sortUniqueSlice(fm.Related),
			Rules:         sortUniqueSlice(fm.Rules),
			Skills:        sortUniqueSlice(fm.Skills),
			SourceOfTruth: sortUniqueSlice(fm.SourceOfTruth),
		})
	}
	return leaves, nil
}

func loadAgentRules(root *os.Root) ([]graphRule, error) {
	rulePaths, err := collectMarkdownFiles(root, ".agents/rules")
	if err != nil {
		return nil, err
	}
	if len(rulePaths) == 0 {
		return nil, errors.New(".agents/rules: expected at least one rule markdown file")
	}

	rules := make([]graphRule, 0, len(rulePaths))
	for _, relPath := range rulePaths {
		raw, err := root.ReadFile(relPath)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", relPath, err)
		}
		if err := checkBudget(relPath, len(raw), maxRuleBytes, 0, 0); err != nil {
			return nil, err
		}
		fmBytes, err := extractFrontmatter(raw, relPath)
		if err != nil {
			return nil, err
		}
		var fm ruleFrontmatter
		if err := decodeStrictYAML(fmBytes, &fm, relPath); err != nil {
			return nil, err
		}
		if strings.TrimSpace(fm.Description) == "" {
			return nil, fmt.Errorf("%s: rule description must be non-empty", relPath)
		}
		switch fm.Trigger {
		case "always_on":
		case "glob":
			if strings.TrimSpace(fm.Globs) == "" {
				return nil, fmt.Errorf("%s: glob-triggered rule must specify non-empty globs", relPath)
			}
		default:
			return nil, fmt.Errorf("%s: invalid rule trigger %q (must be 'always_on' or 'glob')", relPath, fm.Trigger)
		}
		rules = append(rules, graphRule{
			Path:        relPath,
			Trigger:     fm.Trigger,
			Globs:       strings.TrimSpace(fm.Globs),
			Description: strings.TrimSpace(fm.Description),
			Bytes:       len(raw),
		})
	}
	return rules, nil
}

func loadAgentSkills(root *os.Root) ([]graphSkill, map[string]struct{}, error) {
	var skillPaths []string
	err := fs.WalkDir(root.FS(), ".agents/skills", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() && path.Base(p) == "SKILL.md" {
			skillPaths = append(skillPaths, p)
		}
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("walk .agents/skills: %w", err)
	}
	if len(skillPaths) == 0 {
		return nil, nil, errors.New(".agents/skills: expected at least one SKILL.md file")
	}
	slices.Sort(skillPaths)

	skills := make([]graphSkill, 0, len(skillPaths))
	skillSet := make(map[string]struct{}, len(skillPaths))
	for _, relPath := range skillPaths {
		raw, err := root.ReadFile(relPath)
		if err != nil {
			return nil, nil, fmt.Errorf("read %s: %w", relPath, err)
		}
		if err := checkBudget(relPath, len(raw), maxSkillBytes, 0, 0); err != nil {
			return nil, nil, err
		}
		fmBytes, err := extractFrontmatter(raw, relPath)
		if err != nil {
			return nil, nil, err
		}
		var fm skillFrontmatter
		if err := decodeStrictYAML(fmBytes, &fm, relPath); err != nil {
			return nil, nil, err
		}
		dirName := path.Base(path.Dir(relPath))
		if strings.TrimSpace(fm.Name) != dirName {
			return nil, nil, fmt.Errorf("%s: skill frontmatter name %q must match directory name %q", relPath, fm.Name, dirName)
		}
		if strings.TrimSpace(fm.Description) == "" {
			return nil, nil, fmt.Errorf("%s: skill description must be non-empty", relPath)
		}
		skillSet[fm.Name] = struct{}{}
		skills = append(skills, graphSkill{
			Name:        fm.Name,
			Path:        relPath,
			Description: strings.TrimSpace(fm.Description),
			Bytes:       len(raw),
		})
	}
	return skills, skillSet, nil
}

func validateGraphTopology(rootNode graphNode, hubs, leaves []graphNode) error {
	nodesByID := make(map[string]graphNode, 1+len(hubs)+len(leaves))
	register := func(n graphNode) error {
		if prev, exists := nodesByID[n.ID]; exists {
			return fmt.Errorf("duplicate node ID %q in %s and %s", n.ID, prev.Path, n.Path)
		}
		nodesByID[n.ID] = n
		return nil
	}
	if err := register(rootNode); err != nil {
		return err
	}

	hubIDs := make(map[string]graphNode, len(hubs))
	for _, h := range hubs {
		if err := register(h); err != nil {
			return err
		}
		hubIDs[h.ID] = h
	}
	leafByID := make(map[string]graphNode, len(leaves))
	for _, l := range leaves {
		if err := register(l); err != nil {
			return err
		}
		leafByID[l.ID] = l
	}

	if err := validateRootHubParity(rootNode, hubIDs); err != nil {
		return err
	}
	if err := validateHubLeafParity(hubs, leaves, leafByID); err != nil {
		return err
	}
	if err := validateNodeEdges(leaves, nodesByID); err != nil {
		return err
	}
	return checkDependsOnAcyclic(nodesByID)
}

func validateRootHubParity(rootNode graphNode, hubIDs map[string]graphNode) error {
	seen := make(map[string]struct{}, len(rootNode.Children))
	for _, child := range rootNode.Children {
		if _, dup := seen[child]; dup {
			return fmt.Errorf("%s: duplicate hub child %q", rootNode.Path, child)
		}
		seen[child] = struct{}{}
		if _, ok := hubIDs[child]; !ok {
			return fmt.Errorf("%s: child %q does not match any hub in docs/hubs/", rootNode.Path, child)
		}
	}
	for id, h := range hubIDs {
		if _, ok := seen[id]; !ok {
			return fmt.Errorf("orphan hub %q (%s) is not listed in %s children", id, h.Path, rootNode.Path)
		}
	}
	return nil
}

func validateHubLeafParity(hubs, leaves []graphNode, leafByID map[string]graphNode) error {
	claimedBy := make(map[string]string, len(leaves))
	for _, h := range hubs {
		seen := make(map[string]struct{}, len(h.Children))
		for _, childID := range h.Children {
			if _, dup := seen[childID]; dup {
				return fmt.Errorf("%s: duplicate child %q", h.Path, childID)
			}
			seen[childID] = struct{}{}
			leaf, ok := leafByID[childID]
			if !ok {
				return fmt.Errorf("%s: child %q does not resolve to any leaf node in docs/nodes/", h.Path, childID)
			}
			if prevHub, claimed := claimedBy[childID]; claimed {
				return fmt.Errorf("leaf node %q is claimed by both hubs %q and %q", childID, prevHub, h.ID)
			}
			if leaf.Hub != h.ID {
				return fmt.Errorf("%s: lists child %q whose frontmatter hub is %q", h.Path, childID, leaf.Hub)
			}
			claimedBy[childID] = h.ID
		}
	}
	for _, l := range leaves {
		if _, ok := claimedBy[l.ID]; !ok {
			return fmt.Errorf("orphan leaf node %q (%s) with hub %q is not listed in its hub's children", l.ID, l.Path, l.Hub)
		}
	}
	return nil
}

func validateNodeEdges(leaves []graphNode, nodesByID map[string]graphNode) error {
	for _, l := range leaves {
		for _, dep := range l.DependsOn {
			if dep == l.ID {
				return fmt.Errorf("%s: node %q cannot depend on itself", l.Path, l.ID)
			}
			if _, ok := nodesByID[dep]; !ok {
				return fmt.Errorf("%s: depends_on target %q does not exist", l.Path, dep)
			}
		}
		for _, rel := range l.Related {
			if rel == l.ID {
				return fmt.Errorf("%s: node %q cannot list itself in related", l.Path, l.ID)
			}
			if _, ok := nodesByID[rel]; !ok {
				return fmt.Errorf("%s: related target %q does not exist", l.Path, rel)
			}
		}
	}
	return nil
}

func checkDependsOnAcyclic(nodesByID map[string]graphNode) error {
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	ids := make([]string, 0, len(nodesByID))
	for id := range nodesByID {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	color := make(map[string]int, len(ids))
	stack := make([]string, 0, 16)

	var dfs func(id string) error
	dfs = func(id string) error {
		color[id] = visiting
		stack = append(stack, id)
		for _, dep := range nodesByID[id].DependsOn {
			switch color[dep] {
			case visiting:
				cycle := append(slices.Clone(stack), dep)
				return fmt.Errorf("cycle detected in depends_on graph: %s", strings.Join(cycle, " -> "))
			case unvisited:
				if err := dfs(dep); err != nil {
					return err
				}
			}
		}
		stack = stack[:len(stack)-1]
		color[id] = visited
		return nil
	}

	for _, id := range ids {
		if color[id] == unvisited {
			if err := dfs(id); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateNodeReferences(root *os.Root, leaves []graphNode, skillSet map[string]struct{}) error {
	for _, l := range leaves {
		groups := []struct {
			field string
			paths []string
		}{
			{field: "code_paths", paths: l.CodePaths},
			{field: "tests", paths: l.Tests},
			{field: "rules", paths: l.Rules},
			{field: "source_of_truth", paths: l.SourceOfTruth},
		}
		for _, g := range groups {
			for _, ref := range g.paths {
				if err := verifyRepoPathExists(root, ref); err != nil {
					return fmt.Errorf("%s: %s path %q does not exist: %w", l.Path, g.field, ref, err)
				}
			}
		}
		for _, skill := range l.Skills {
			if _, ok := skillSet[skill]; !ok {
				return fmt.Errorf("%s: skill %q does not exist under .agents/skills/%s/SKILL.md", l.Path, skill, skill)
			}
		}
	}
	return nil
}

func verifyRepoPathExists(root *os.Root, relPath string) error {
	cleaned := path.Clean(strings.TrimPrefix(strings.ReplaceAll(relPath, "\\", "/"), "./"))
	if cleaned == "" || cleaned == "." || strings.HasPrefix(cleaned, "/") || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Errorf("invalid repo-relative path %q", relPath)
	}
	if _, err := root.Stat(cleaned); err != nil {
		return err
	}
	return nil
}

func verifyArchitectureStatusAndADRs(root *os.Root) (int, error) {
	archBytes, err := root.ReadFile(archStatusRelPath)
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", archStatusRelPath, err)
	}
	archText := string(archBytes)
	if !strings.Contains(archText, architectureMatrixTitle) {
		return 0, fmt.Errorf("%s is missing the %q section", archStatusRelPath, architectureMatrixTitle)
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
			return 0, fmt.Errorf("%s does not reference ADR %s", archStatusRelPath, ref)
		}
	}
	return len(requiredADRRelPaths), nil
}

func verifyMarkdownLinks(root *os.Root, allowPendingGraphOutputs bool) (int, error) {
	seen := make(map[string]struct{}, 96)
	files := make([]string, 0, 96)
	addFile := func(p string) {
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			files = append(files, p)
		}
	}

	for _, p := range linkCheckFixedFiles {
		addFile(p)
	}
	docsFiles, err := collectMarkdownFiles(root, "docs")
	if err != nil {
		return 0, err
	}
	for _, p := range docsFiles {
		if p == graphMDRelPath {
			continue
		}
		addFile(p)
	}
	agentFiles, err := collectMarkdownFiles(root, ".agents")
	if err != nil {
		return 0, err
	}
	for _, p := range agentFiles {
		addFile(p)
	}
	slices.Sort(files)

	for _, relPath := range files {
		if err := checkFileMarkdownLinks(root, relPath, allowPendingGraphOutputs); err != nil {
			return 0, err
		}
	}
	return len(files), nil
}

func checkFileMarkdownLinks(root *os.Root, relPath string, allowPendingGraphOutputs bool) error {
	raw, err := root.ReadFile(relPath)
	if err != nil {
		return fmt.Errorf("read markdown file %s: %w", relPath, err)
	}
	baseDir := path.Dir(relPath)
	inFence := false
	lineNo := 0
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		lineNo++
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		for _, rawTarget := range extractMarkdownLinks(stripInlineCode(line)) {
			target := normalizeLinkTarget(rawTarget)
			if target == "" {
				continue
			}
			resolved := path.Clean(path.Join(baseDir, target))
			if resolved == ".." || strings.HasPrefix(resolved, "../") {
				return fmt.Errorf("%s:%d: relative link %q escapes repository root", relPath, lineNo, rawTarget)
			}
			if allowPendingGraphOutputs && (resolved == graphJSONRelPath || resolved == graphMDRelPath) {
				continue
			}
			if _, statErr := root.Stat(resolved); statErr != nil {
				return fmt.Errorf("%s:%d: broken relative link %q (resolved: %s): %w", relPath, lineNo, rawTarget, resolved, statErr)
			}
		}
	}
	return nil
}

func stripInlineCode(line string) string {
	var b strings.Builder
	b.Grow(len(line))
	for i := 0; i < len(line); {
		if line[i] != '`' {
			b.WriteByte(line[i])
			i++
			continue
		}
		ticks := 0
		for i+ticks < len(line) && line[i+ticks] == '`' {
			ticks++
		}
		delim := line[i : i+ticks]
		closeIdx := strings.Index(line[i+ticks:], delim)
		if closeIdx < 0 {
			b.WriteString(delim)
			i += ticks
			continue
		}
		i += ticks + closeIdx + ticks
	}
	return b.String()
}

func extractMarkdownLinks(line string) []string {
	var targets []string
	for i := 0; i < len(line); {
		openBracket := strings.IndexByte(line[i:], '[')
		if openBracket < 0 {
			break
		}
		pos := i + openBracket
		closeBracket := strings.IndexByte(line[pos+1:], ']')
		if closeBracket < 0 {
			break
		}
		afterBracket := pos + 1 + closeBracket + 1
		if afterBracket >= len(line) || line[afterBracket] != '(' {
			i = pos + 1
			continue
		}
		closeParen := strings.IndexByte(line[afterBracket+1:], ')')
		if closeParen < 0 {
			break
		}
		targets = append(targets, line[afterBracket+1:afterBracket+1+closeParen])
		i = afterBracket + 1 + closeParen + 1
	}
	return targets
}

func normalizeLinkTarget(raw string) string {
	target := strings.TrimSpace(raw)
	if target == "" {
		return ""
	}
	if strings.HasPrefix(target, "<") {
		if end := strings.IndexByte(target, '>'); end > 1 {
			target = target[1:end]
		}
	} else if fields := strings.Fields(target); len(fields) > 0 {
		target = fields[0]
	}
	lower := strings.ToLower(target)
	if strings.HasPrefix(target, "#") ||
		strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "mailto:") ||
		strings.HasPrefix(lower, "tel:") ||
		strings.HasPrefix(lower, "data:") {
		return ""
	}
	target, _, _ = strings.Cut(target, "#")
	target, _, _ = strings.Cut(target, "?")
	return strings.TrimSpace(target)
}

func readModulePath(root *os.Root) string {
	raw, err := root.ReadFile("go.mod")
	if err != nil {
		return defaultModulePath
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if mod, ok := strings.CutPrefix(trimmed, "module "); ok {
			if cleaned := strings.TrimSpace(mod); cleaned != "" {
				return cleaned
			}
		}
	}
	return defaultModulePath
}

func collectGoPackageFiles(root *os.Root) (map[string][]string, error) {
	pkgFiles := make(map[string][]string, 64)
	for _, topDir := range []string{"cmd", "internal", "pkg"} {
		if _, err := root.Stat(topDir); err != nil {
			continue
		}
		err := fs.WalkDir(root.FS(), topDir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if shouldSkipGoDir(p) {
					return fs.SkipDir
				}
				return nil
			}
			name := d.Name()
			if strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
				dir := path.Dir(p)
				pkgFiles[dir] = append(pkgFiles[dir], p)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walk Go packages under %s: %w", topDir, err)
		}
	}
	return pkgFiles, nil
}

func parsePackageImports(root *os.Root, fset *token.FileSet, pkg, modPrefix string, files []string) ([]string, error) {
	importSet := make(map[string]struct{}, 8)
	for _, relFile := range files {
		src, err := root.ReadFile(relFile)
		if err != nil {
			return nil, fmt.Errorf("read Go source %s: %w", relFile, err)
		}
		parsed, err := parser.ParseFile(fset, relFile, src, parser.ImportsOnly)
		if err != nil {
			return nil, fmt.Errorf("parse imports in %s: %w", relFile, err)
		}
		for _, imp := range parsed.Imports {
			impPath, unqErr := strconv.Unquote(imp.Path.Value)
			if unqErr != nil {
				continue
			}
			relImp, intra := strings.CutPrefix(impPath, modPrefix)
			if !intra || relImp == pkg || isVersionedMCPSpec(relImp) {
				continue
			}
			importSet[relImp] = struct{}{}
		}
	}
	imports := make([]string, 0, len(importSet))
	for imp := range importSet {
		imports = append(imports, imp)
	}
	slices.Sort(imports)
	return imports, nil
}

func extractGoPackages(root *os.Root, modulePath string, leaves []graphNode) ([]graphGoPackage, error) {
	pkgFiles, err := collectGoPackageFiles(root)
	if err != nil {
		return nil, err
	}

	pkgNames := make([]string, 0, len(pkgFiles))
	for pkg := range pkgFiles {
		pkgNames = append(pkgNames, pkg)
	}
	slices.Sort(pkgNames)

	modPrefix := modulePath + "/"
	fset := token.NewFileSet()
	result := make([]graphGoPackage, 0, len(pkgNames))
	var uncovered []string

	for _, pkg := range pkgNames {
		files := pkgFiles[pkg]
		slices.Sort(files)
		imports, err := parsePackageImports(root, fset, pkg, modPrefix, files)
		if err != nil {
			return nil, err
		}
		docNodes := coveringDocNodes(pkg, leaves)
		if len(docNodes) == 0 {
			uncovered = append(uncovered, pkg)
		}
		result = append(result, graphGoPackage{
			Pkg:      pkg,
			Layer:    classifyPackageLayer(pkg),
			Files:    len(files),
			Imports:  imports,
			DocNodes: docNodes,
		})
	}

	if len(uncovered) > 0 {
		return nil, fmt.Errorf("uncovered Go packages with zero Knowledge Graph doc nodes: %s", strings.Join(uncovered, ", "))
	}
	return result, nil
}

func shouldSkipGoDir(relDir string) bool {
	base := path.Base(relDir)
	if base == "testdata" || strings.HasPrefix(base, ".") {
		return true
	}
	return isVersionedMCPSpec(relDir)
}

func isVersionedMCPSpec(pkg string) bool {
	return strings.Contains(pkg, "/spec/v20")
}

func classifyPackageLayer(pkg string) int {
	if strings.HasPrefix(pkg, "cmd/") || strings.HasPrefix(pkg, "pkg/") || pkg == "internal/server" {
		return 3
	}
	if _, ok := layer0Packages[pkg]; ok {
		return 0
	}
	if _, ok := layer1ExplicitSubpackages[pkg]; ok {
		return 1
	}
	for _, prefix := range layer2Prefixes {
		if pkg == prefix || strings.HasPrefix(pkg, prefix+"/") {
			return 2
		}
	}
	return 1
}

func coveringDocNodes(pkg string, leaves []graphNode) []string {
	var matched []string
	for _, leaf := range leaves {
		if packageCoveredByNode(pkg, leaf) {
			matched = append(matched, leaf.ID)
		}
	}
	slices.Sort(matched)
	return matched
}

func packageCoveredByNode(pkg string, node graphNode) bool {
	for _, entry := range node.CodePaths {
		cleaned := strings.TrimSuffix(strings.TrimPrefix(entry, "./"), "/")
		if cleaned == pkg || path.Dir(cleaned) == pkg {
			return true
		}
	}
	return false
}

func buildKnowledgeGraph(
	modulePath string,
	rootNode graphNode,
	hubs, leaves []graphNode,
	rules []graphRule,
	skills []graphSkill,
	goPkgs []graphGoPackage,
	adrCount int,
) knowledgeGraph {
	allNodes := make([]graphNode, 0, 1+len(hubs)+len(leaves))
	rootNode.Children = sortUniqueSlice(rootNode.Children)
	allNodes = append(allNodes, rootNode)
	for _, h := range hubs {
		h.Children = sortUniqueSlice(h.Children)
		allNodes = append(allNodes, h)
	}
	allNodes = append(allNodes, leaves...)
	slices.SortFunc(allNodes, func(a, b graphNode) int {
		return cmp.Compare(a.ID, b.ID)
	})

	sortedRules := slices.Clone(rules)
	slices.SortFunc(sortedRules, func(a, b graphRule) int {
		return cmp.Compare(a.Path, b.Path)
	})
	sortedSkills := slices.Clone(skills)
	slices.SortFunc(sortedSkills, func(a, b graphSkill) int {
		return cmp.Compare(a.Name, b.Name)
	})
	sortedPkgs := slices.Clone(goPkgs)
	slices.SortFunc(sortedPkgs, func(a, b graphGoPackage) int {
		return cmp.Compare(a.Pkg, b.Pkg)
	})

	sortedHubs := slices.Clone(hubs)
	slices.SortFunc(sortedHubs, func(a, b graphNode) int {
		return cmp.Compare(a.ID, b.ID)
	})
	graphHubs := make([]graphHub, 0, len(sortedHubs))
	for _, hub := range sortedHubs {
		graphHubs = append(graphHubs, graphHub{
			ID:       hub.ID,
			Path:     hub.Path,
			Title:    hub.Title,
			Summary:  hub.Summary,
			Children: sortUniqueSlice(hub.Children),
		})
	}

	return knowledgeGraph{
		SchemaVersion: 1,
		GeneratedBy:   "cmd/specgen",
		Module:        modulePath,
		Stats: graphStats{
			Hubs:              len(hubs),
			Nodes:             len(leaves),
			Rules:             len(sortedRules),
			Skills:            len(sortedSkills),
			GoPackages:        len(sortedPkgs),
			ADRs:              adrCount,
			OrphanNodes:       0,
			UncoveredPackages: 0,
			BrokenLinks:       0,
		},
		Hubs:       graphHubs,
		Nodes:      allNodes,
		Rules:      sortedRules,
		Skills:     sortedSkills,
		GoPackages: sortedPkgs,
	}
}

func writeGraphOutputs(root *os.Root, g knowledgeGraph) error {
	jsonBytes, err := renderGraphJSON(g)
	if err != nil {
		return fmt.Errorf("render %s: %w", graphJSONRelPath, err)
	}
	if err := root.WriteFile(graphJSONRelPath, jsonBytes, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", graphJSONRelPath, err)
	}

	mdBytes := renderGraphMarkdown(g)
	if err := root.WriteFile(graphMDRelPath, mdBytes, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", graphMDRelPath, err)
	}
	return nil
}

func writeAgentMirrors(root *os.Root, rules []graphRule, skills []graphSkill) error {
	if err := root.RemoveAll(claudeRulesDir); err != nil {
		return fmt.Errorf("remove %s: %w", claudeRulesDir, err)
	}
	if err := root.RemoveAll(claudeSkillsDir); err != nil {
		return fmt.Errorf("remove %s: %w", claudeSkillsDir, err)
	}
	if err := root.MkdirAll(claudeRulesDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", claudeRulesDir, err)
	}
	if err := root.MkdirAll(claudeSkillsDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", claudeSkillsDir, err)
	}
	for _, rule := range rules {
		if err := writeClaudeRule(root, rule); err != nil {
			return err
		}
	}
	for _, skill := range skills {
		if err := copyClaudeSkill(root, skill); err != nil {
			return err
		}
	}
	return nil
}

func writeClaudeRule(root *os.Root, rule graphRule) error {
	raw, err := root.ReadFile(rule.Path)
	if err != nil {
		return fmt.Errorf("read %s: %w", rule.Path, err)
	}
	_, body, err := splitFrontmatter(raw, rule.Path)
	if err != nil {
		return err
	}
	var b strings.Builder
	if rule.Trigger == "glob" {
		paths := splitGlobs(rule.Globs)
		if len(paths) == 0 {
			return fmt.Errorf("%s: glob-triggered rule has no paths", rule.Path)
		}
		fm, marshalErr := yaml.Marshal(struct {
			Paths []string `yaml:"paths"`
		}{Paths: paths})
		if marshalErr != nil {
			return fmt.Errorf("%s: marshal Claude rule frontmatter: %w", rule.Path, marshalErr)
		}
		b.WriteString("---\n")
		b.Write(fm)
		b.WriteString("---\n")
	}
	fmt.Fprintf(&b, agentMirrorHeader, rule.Path)
	b.WriteString("\n")
	b.Write(body)
	dst := path.Join(claudeRulesDir, path.Base(rule.Path))
	if err := root.WriteFile(dst, []byte(b.String()), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", dst, err)
	}
	return nil
}

func splitGlobs(globs string) []string {
	parts := strings.Split(globs, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func shouldSkipSkillAsset(name string, isDir bool) bool {
	if isDir {
		return name == "__pycache__"
	}
	return name == ".DS_Store" || strings.HasSuffix(name, ".pyc")
}

func copyClaudeSkill(root *os.Root, skill graphSkill) error {
	srcDir := path.Dir(skill.Path)
	dstDir := path.Join(claudeSkillsDir, skill.Name)
	if err := root.MkdirAll(dstDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", dstDir, err)
	}
	return fs.WalkDir(root.FS(), srcDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(p, srcDir), "/")
		dst := dstDir
		if rel != "" {
			dst = path.Join(dstDir, rel)
		}
		if d.IsDir() {
			if rel == "" {
				return nil
			}
			if shouldSkipSkillAsset(d.Name(), true) {
				return fs.SkipDir
			}
			if err := root.MkdirAll(dst, 0o755); err != nil {
				return fmt.Errorf("create %s: %w", dst, err)
			}
			return nil
		}
		if shouldSkipSkillAsset(d.Name(), false) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("stat %s: %w", p, err)
		}
		raw, err := root.ReadFile(p)
		if err != nil {
			return fmt.Errorf("read %s: %w", p, err)
		}
		if path.Base(p) == "SKILL.md" {
			fm, body, splitErr := splitFrontmatter(raw, p)
			if splitErr != nil {
				return splitErr
			}
			var b strings.Builder
			b.WriteString("---\n")
			b.Write(fm)
			b.WriteString("---\n")
			fmt.Fprintf(&b, agentMirrorHeader, p)
			b.WriteString("\n")
			b.Write(body)
			raw = []byte(b.String())
		}
		mode := info.Mode().Perm()
		if mode == 0 {
			mode = 0o644
		}
		if err := root.WriteFile(dst, raw, mode); err != nil {
			return fmt.Errorf("write %s: %w", dst, err)
		}
		return nil
	})
}

func renderGraphJSON(g knowledgeGraph) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(g); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func renderGraphMarkdown(g knowledgeGraph) []byte {
	var b strings.Builder
	b.WriteString("<!-- Code generated by cmd/specgen; DO NOT EDIT. Run 'make specgen' to regenerate. -->\n\n")
	b.WriteString("# GoRoute AI Gateway — Knowledge Graph Index\n\n")
	fmt.Fprintf(
		&b,
		"Machine-verified index of **%d** domain hubs, **%d** atomic leaf nodes, **%d** rules, **%d** skills, **%d** Go packages, and **%d** ADRs.\n\n",
		g.Stats.Hubs, g.Stats.Nodes, g.Stats.Rules, g.Stats.Skills, g.Stats.GoPackages, g.Stats.ADRs,
	)

	writeHubMermaid(&b, g.Nodes)
	writeLayerMermaid(&b, g.GoPackages)
	writeNodeIndexTable(&b, g.Nodes)
	return []byte(b.String())
}

func writeHubMermaid(b *strings.Builder, nodes []graphNode) {
	b.WriteString("## Knowledge Graph Hubs\n\n```mermaid\nflowchart LR\n")
	b.WriteString("    root[\"docs/README.md (Root)\"]\n")
	for _, n := range nodes {
		if n.Kind != "hub" {
			continue
		}
		mermaidID := "hub_" + strings.ReplaceAll(n.ID, "-", "_")
		fmt.Fprintf(b, "    %s[\"%s (%d nodes)\"]\n", mermaidID, n.ID, len(n.Children))
		fmt.Fprintf(b, "    root --> %s\n", mermaidID)
	}
	b.WriteString("```\n\n")
}

func writeLayerMermaid(b *strings.Builder, pkgs []graphGoPackage) {
	var counts [4]int
	for _, p := range pkgs {
		if p.Layer >= 0 && p.Layer < len(counts) {
			counts[p.Layer]++
		}
	}
	b.WriteString("## Go Architecture Layers\n\n```mermaid\nflowchart TB\n")
	fmt.Fprintf(b, "    L3[\"Layer 3: Composition, Transport & Public SDK (%d pkgs)\"]\n", counts[3])
	fmt.Fprintf(b, "    L2[\"Layer 2: Application Services & Engines (%d pkgs)\"]\n", counts[2])
	fmt.Fprintf(b, "    L1[\"Layer 1: Infrastructure, Adapters & Security Leaves (%d pkgs)\"]\n", counts[1])
	fmt.Fprintf(b, "    L0[\"Layer 0: Pure-Stdlib Core Contracts (%d pkgs)\"]\n", counts[0])
	b.WriteString("    L3 --> L2 --> L1 --> L0\n```\n\n")
}

func writeNodeIndexTable(b *strings.Builder, nodes []graphNode) {
	b.WriteString("## Node Token-Budget Index\n\n")
	b.WriteString("| ID | Kind | Hub | Path | Bytes | Lines | ~Tokens |\n")
	b.WriteString("| :--- | :--- | :--- | :--- | ---: | ---: | ---: |\n")
	for _, n := range nodes {
		hubCol := n.Hub
		if hubCol == "" {
			hubCol = "-"
		}
		relLink := "./" + strings.TrimPrefix(n.Path, "docs/")
		fmt.Fprintf(
			b,
			"| `%s` | `%s` | `%s` | [%s](%s) | %d | %d | %d |\n",
			n.ID, n.Kind, hubCol, n.Path, relLink, n.Bytes, n.Lines, n.TokensEst,
		)
	}
}

func collectMarkdownFiles(root *os.Root, dir string) ([]string, error) {
	var files []string
	err := fs.WalkDir(root.FS(), dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".md") {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk markdown files under %s: %w", dir, err)
	}
	slices.Sort(files)
	return files, nil
}

func trimSlice(in []string) []string {
	out := make([]string, 0, len(in))
	for _, item := range in {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func sortUniqueSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	slices.Sort(out)
	return out
}
