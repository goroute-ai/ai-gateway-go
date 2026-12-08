package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func buildTestNavGraph() knowledgeGraph {
	return knowledgeGraph{
		Nodes: []graphNode{
			{
				ID:        "routing-reliability",
				Path:      "docs/nodes/routing/reliability.md",
				Title:     "Reliability",
				Kind:      "architecture",
				Hub:       "routing-and-providers",
				Summary:   "Circuit breakers and fallbacks.",
				TokensEst: 100,
				CodePaths: []string{"internal/router/reliability.go"},
				Tests:     []string{"internal/router/reliability_test.go"},
				Rules:     []string{"AGENTS.md"},
				Skills:    []string{"goroute-go-review"},
				Related:   []string{"routing-filters"},
			},
			{
				ID:        "routing-filters",
				Path:      "docs/nodes/routing/filters.md",
				Title:     "Filters",
				Kind:      "architecture",
				Hub:       "routing-and-providers",
				Summary:   "Filters and load balancing.",
				TokensEst: 200,
				CodePaths: []string{"internal/router"},
				Rules:     []string{"AGENTS.md"},
			},
			{
				ID:        "platform-codebase-map",
				Path:      "docs/nodes/platform/codebase-map.md",
				Title:     "Codebase Map",
				Kind:      "reference",
				Hub:       "platform",
				Summary:   "Package ownership map.",
				TokensEst: 300,
				CodePaths: []string{"internal/router"},
				Rules:     []string{"AGENTS.md"},
				Skills:    []string{"goroute-navigate"},
			},
		},
		GoPackages: []graphGoPackage{
			{
				Pkg:      "internal/router",
				Layer:    2,
				Files:    28,
				Imports:  []string{"internal/domain"},
				DocNodes: []string{"routing-reliability", "routing-filters"},
			},
			{
				Pkg:      "internal/server",
				Layer:    3,
				Files:    20,
				Imports:  []string{"internal/router"},
				DocNodes: []string{"platform-codebase-map"},
			},
			{
				Pkg:      "internal/domain",
				Layer:    0,
				Files:    5,
				Imports:  []string{},
				DocNodes: []string{"platform-codebase-map"},
			},
		},
	}
}

func writeTestNavGraph(t *testing.T, graph knowledgeGraph) string {
	t.Helper()
	graphPath := filepath.Join(t.TempDir(), "graph.json")
	raw, err := json.Marshal(graph)
	if err != nil {
		t.Fatalf("marshal graph: %v", err)
	}
	if err := os.WriteFile(graphPath, raw, 0o600); err != nil {
		t.Fatalf("write graph: %v", err)
	}
	return graphPath
}

func runTestNavCLI(graphPath string, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	fullArgs := append([]string{"--graph", graphPath}, args...)
	code := runNavCommand(fullArgs, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func runTestNavJSON(t *testing.T, graphPath string, args ...string) (navJSONPayload, string) {
	t.Helper()
	code, stdout, stderr := runTestNavCLI(graphPath, append([]string{"--json"}, args...)...)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%q)", code, stderr)
	}
	var payload navJSONPayload
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatalf("unmarshal nav json: %v\nstdout=%s", err, stdout)
	}
	return payload, stderr
}

func TestNavMatchRank(t *testing.T) {
	t.Parallel()
	if got := matchNavRank("internal/router/a.go", "internal/router/a.go"); got != 3 {
		t.Fatalf("exact match rank = %d, want 3", got)
	}
	if got := matchNavRank("internal/router/a.go", "internal/router"); got != 2 {
		t.Fatalf("entry-parent rank = %d, want 2", got)
	}
	if got := matchNavRank("internal/router", "internal/router/a.go"); got != 1 {
		t.Fatalf("query-parent rank = %d, want 1", got)
	}
	if got := matchNavRank("internal/router/a.go", "internal/storage"); got != 0 {
		t.Fatalf("unrelated rank = %d, want 0", got)
	}
}

func TestNavExactFileBeatsDirectoryPrefix(t *testing.T) {
	t.Parallel()
	graphPath := writeTestNavGraph(t, buildTestNavGraph())
	payload, _ := runTestNavJSON(t, graphPath, "--file", "internal/router/reliability.go")

	if payload.MatchKind != "exact" {
		t.Fatalf("match_kind = %q, want exact", payload.MatchKind)
	}
	if len(payload.Matched) != 1 || payload.Matched[0].ID != "routing-reliability" {
		t.Fatalf("matched = %+v, want [routing-reliability]", payload.Matched)
	}
	if len(payload.Neighbors) != 0 {
		t.Fatalf("expected 0 neighbors, got %d", len(payload.Neighbors))
	}
	if len(payload.Matched[0].Tests) != 0 {
		t.Fatalf("expected tests omitted by default, got %v", payload.Matched[0].Tests)
	}
	if len(payload.GoPackages) != 1 || payload.GoPackages[0].Pkg != "internal/router" {
		t.Fatalf("go_packages = %+v, want [internal/router]", payload.GoPackages)
	}
}

func TestNavPrefixMatchesAreCapped(t *testing.T) {
	t.Parallel()
	graphPath := writeTestNavGraph(t, buildTestNavGraph())
	payload, _ := runTestNavJSON(t, graphPath, "--file", "internal/router/unknown.go")

	if payload.MatchKind != "prefix" {
		t.Fatalf("match_kind = %q, want prefix", payload.MatchKind)
	}
	if len(payload.Matched) > navMatchLimit {
		t.Fatalf("matched count %d exceeds limit %d", len(payload.Matched), navMatchLimit)
	}
	for _, n := range payload.Matched {
		if n.ID != "routing-filters" && n.ID != "platform-codebase-map" {
			t.Fatalf("unexpected prefix match %q", n.ID)
		}
	}
}

func TestNavDirectoryQueryIncludesChildren(t *testing.T) {
	t.Parallel()
	graphPath := writeTestNavGraph(t, buildTestNavGraph())
	payload, _ := runTestNavJSON(t, graphPath, "--file", "internal/router")

	if payload.MatchKind != "exact" {
		t.Fatalf("match_kind = %q, want exact", payload.MatchKind)
	}
	if len(payload.Matched) > navMatchLimit {
		t.Fatalf("matched count %d exceeds limit %d", len(payload.Matched), navMatchLimit)
	}
	ids := make([]string, 0, len(payload.Matched))
	for _, n := range payload.Matched {
		ids = append(ids, n.ID)
	}
	if !slices.Contains(ids, "routing-reliability") {
		t.Fatalf("expected routing-reliability in %v", ids)
	}
}

func TestNavHopsAreBounded(t *testing.T) {
	t.Parallel()
	graphPath := writeTestNavGraph(t, buildTestNavGraph())
	payload, _ := runTestNavJSON(t, graphPath, "--file", "internal/router/reliability.go", "--hops", "1", "--limit", "1")

	if len(payload.Neighbors) != 1 || payload.Neighbors[0].Node.ID != "routing-filters" {
		t.Fatalf("neighbors = %+v, want [routing-filters]", payload.Neighbors)
	}
}

func TestNavTestsAreOptIn(t *testing.T) {
	t.Parallel()
	graphPath := writeTestNavGraph(t, buildTestNavGraph())
	payload, _ := runTestNavJSON(t, graphPath, "--file", "internal/router/reliability.go", "--tests")

	want := []string{"internal/router/reliability_test.go"}
	if !slices.Equal(payload.Matched[0].Tests, want) || !slices.Equal(payload.Tests, want) {
		t.Fatalf("tests mismatch: node=%v top=%v", payload.Matched[0].Tests, payload.Tests)
	}
}

func TestNavTopicRespectsLimit(t *testing.T) {
	t.Parallel()
	graphPath := writeTestNavGraph(t, buildTestNavGraph())
	payload, _ := runTestNavJSON(t, graphPath, "--topic", "circuit breakers", "--limit", "1")

	if len(payload.Matched) != 1 || payload.Matched[0].ID != "routing-reliability" {
		t.Fatalf("topic matched = %+v, want [routing-reliability]", payload.Matched)
	}
}

func TestNavPkgRdepsReportsImporters(t *testing.T) {
	t.Parallel()
	graphPath := writeTestNavGraph(t, buildTestNavGraph())
	payload, _ := runTestNavJSON(t, graphPath, "--pkg", "internal/router", "--rdeps")

	if len(payload.GoPackages) != 1 || payload.GoPackages[0].Pkg != "internal/router" {
		t.Fatalf("go_packages = %+v", payload.GoPackages)
	}
	if !slices.Contains(payload.ReverseDependents["internal/router"], "internal/server") {
		t.Fatalf("expected internal/server in reverse_dependents: %+v", payload.ReverseDependents)
	}
}

func TestNavPkgRdepsCompactOutputAvoidsFalseTokenWarning(t *testing.T) {
	t.Parallel()
	graph := buildTestNavGraph()
	for i := range graph.Nodes {
		graph.Nodes[i].TokensEst = 2000
	}
	graphPath := writeTestNavGraph(t, graph)

	payload, stderr := runTestNavJSON(t, graphPath, "--pkg", "internal/router", "--rdeps")
	if payload.TokensEst > 2000 {
		t.Fatalf("compact tokens_est = %d, want <= 2000", payload.TokensEst)
	}
	if payload.Warning != nil || stderr != "" {
		t.Fatalf("unexpected warning=%v stderr=%q", payload.Warning, stderr)
	}

	code, stdout, textStderr := runTestNavCLI(graphPath, "--pkg", "internal/router", "--rdeps")
	if code != 0 || !strings.Contains(stdout, "compact list") || strings.Contains(textStderr, "WARNING:") {
		t.Fatalf("unexpected text output: code=%d stdout=%q stderr=%q", code, stdout, textStderr)
	}
}

func TestNavPkgHopsCompactHeaderExcludesNeighborTokens(t *testing.T) {
	t.Parallel()
	graph := buildTestNavGraph()
	graph.Nodes[0].TokensEst = 1000
	graph.Nodes[1].TokensEst = 3000
	graph.GoPackages[0].DocNodes = []string{"routing-reliability"}
	graphPath := writeTestNavGraph(t, graph)

	payload, _ := runTestNavJSON(t, graphPath, "--pkg", "internal/router", "--hops", "1")
	if payload.TokensEst <= 3000 || payload.Warning == nil {
		t.Fatalf("expected tokens > 3000 with warning, got tokens=%d warning=%v", payload.TokensEst, payload.Warning)
	}

	code, stdout, textStderr := runTestNavCLI(graphPath, "--pkg", "internal/router", "--hops", "1")
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	header, _, _ := strings.Cut(stdout, "\n")
	if !strings.Contains(header, "compact list ~") {
		t.Fatalf("expected compact list header, got %q", header)
	}
	if strings.Contains(header, fmt.Sprintf("~%dt", payload.TokensEst)) {
		t.Fatalf("compact header must exclude neighbor tokens: %q", header)
	}
	if !strings.Contains(stdout, "NEIGHBORS (hops<=1, 1 nodes, ~3000 tokens):") {
		t.Fatalf("missing neighbor summary in stdout: %s", stdout)
	}
	if !strings.Contains(textStderr, "WARNING:") {
		t.Fatalf("expected token warning on stderr, got %q", textStderr)
	}
}

func TestNavTextOutputDefaultsAndOptInTests(t *testing.T) {
	t.Parallel()
	graphPath := writeTestNavGraph(t, buildTestNavGraph())

	code, stdout, _ := runTestNavCLI(graphPath, "--file", "internal/router/reliability.go")
	if code != 0 || !strings.Contains(stdout, "MATCHED NODES (1") ||
		strings.Contains(stdout, "NEIGHBORS") || strings.Contains(stdout, "TESTS:") {
		t.Fatalf("unexpected default text output: code=%d stdout=%s", code, stdout)
	}

	code, stdout, _ = runTestNavCLI(graphPath, "--file", "internal/router/reliability.go", "--tests")
	if code != 0 || !strings.Contains(stdout, "TESTS:") || !strings.Contains(stdout, "internal/router/reliability_test.go") {
		t.Fatalf("unexpected opt-in tests output: code=%d stdout=%s", code, stdout)
	}
}

func TestNavErrorHandling(t *testing.T) {
	t.Parallel()
	graphPath := writeTestNavGraph(t, buildTestNavGraph())

	if code, _, _ := runTestNavCLI(graphPath); code != 2 {
		t.Fatalf("missing selector exit code = %d, want 2", code)
	}
	if code, _, _ := runTestNavCLI(filepath.Join(t.TempDir(), "missing.json"), "--file", "a.go"); code != 1 {
		t.Fatalf("missing graph exit code = %d, want 1", code)
	}
}
