package main

import (
	"cmp"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const (
	navMatchLimit         = 3
	navDefaultLimit       = 5
	navTokenWarnThreshold = 2500
	navDefaultGraphPath   = "docs/graph.json"
)

type navOptions struct {
	file    string
	pkg     string
	topic   string
	hops    int
	limit   int
	tests   bool
	asJSON  bool
	verbose bool
	rdeps   bool
	graph   string
}

type navNeighbor struct {
	Depth int
	Node  graphNode
}

type navNodePayload struct {
	ID        string   `json:"id"`
	Path      string   `json:"path"`
	Title     string   `json:"title"`
	Kind      string   `json:"kind"`
	Hub       string   `json:"hub"`
	Summary   string   `json:"summary"`
	TokensEst int      `json:"tokens_est"`
	CodePaths []string `json:"code_paths"`
	Rules     []string `json:"rules"`
	Skills    []string `json:"skills"`
	Tests     []string `json:"tests,omitempty"`
}

type navNeighborPayload struct {
	Hop  int            `json:"hop"`
	Node navNodePayload `json:"node"`
}

type navQueryMeta struct {
	File  *string `json:"file"`
	Pkg   *string `json:"pkg"`
	Topic *string `json:"topic"`
	Hops  int     `json:"hops"`
	Limit int     `json:"limit"`
}

type navJSONPayload struct {
	Query                navQueryMeta         `json:"query"`
	MatchKind            string               `json:"match_kind"`
	Matched              []navNodePayload     `json:"matched"`
	Neighbors            []navNeighborPayload `json:"neighbors"`
	Rules                []string             `json:"rules"`
	Skills               []string             `json:"skills"`
	Tests                []string             `json:"tests"`
	CodePaths            []string             `json:"code_paths"`
	GoPackages           []graphGoPackage     `json:"go_packages"`
	ReverseDependents    map[string][]string  `json:"reverse_dependents"`
	ReverseDocDependents map[string][]string  `json:"reverse_doc_dependents"`
	TokensEst            int                  `json:"tokens_est"`
	Warning              *string              `json:"warning"`
}

type navEmptyJSONPayload struct {
	Matched   []navNodePayload     `json:"matched"`
	Neighbors []navNeighborPayload `json:"neighbors"`
	TokensEst int                  `json:"tokens_est"`
}

type navQueryResult struct {
	opts          navOptions
	matchKind     string
	matchedNodes  []graphNode
	matchedIDs    []string
	matchedPkgs   []string
	neighbors     []navNeighbor
	pkgMap        map[string]graphGoPackage
	rules         []string
	skills        []string
	tests         []string
	codePaths     []string
	reversePkg    map[string][]string
	reverseNodes  map[string][]string
	compactPkg    bool
	compactTokens int
	directTokens  int
	hopTokens     int
	totalTokens   int
	warning       string
}

func runNavCommand(args []string, stdout, stderr io.Writer) int {
	opts, err := parseNavFlags(args, stderr)
	if err != nil {
		return 2
	}
	if opts.file == "" && opts.pkg == "" && opts.topic == "" {
		_, _ = fmt.Fprintln(stderr, "Specify at least one of --file, --pkg, or --topic (use --help for usage).")
		return 2
	}
	if opts.limit < 1 {
		opts.limit = 1
	}

	graphPath := findNavGraphPath(opts.graph)
	graph, err := loadNavGraph(graphPath, opts.graph)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}

	res := executeNavQuery(graph, opts)
	if len(res.matchedNodes) == 0 && len(res.matchedPkgs) == 0 {
		if opts.asJSON {
			enc, _ := json.Marshal(navEmptyJSONPayload{
				Matched:   []navNodePayload{},
				Neighbors: []navNeighborPayload{},
				TokensEst: 0,
			})
			_, _ = fmt.Fprintln(stdout, string(enc))
		} else {
			_, _ = fmt.Fprintln(stdout, "No matching nodes or packages found.")
		}
		return 0
	}

	if opts.asJSON {
		if err := renderNavJSON(stdout, res); err != nil {
			_, _ = fmt.Fprintf(stderr, "Failed to encode JSON output: %v\n", err)
			return 1
		}
		return 0
	}

	renderNavText(stdout, stderr, res)
	return 0
}

func parseNavFlags(args []string, stderr io.Writer) (navOptions, error) {
	var opts navOptions
	fs := flag.NewFlagSet("nav", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.file, "file", "", "Repo-relative file or directory path to look up.")
	fs.StringVar(&opts.pkg, "pkg", "", "Go package path (e.g. internal/domain) to inspect.")
	fs.StringVar(&opts.topic, "topic", "", "Case-insensitive keyword search across nodes.")
	fs.IntVar(&opts.hops, "hops", 0, "Neighbor traversal depth along depends_on/related edges (default: 0).")
	fs.IntVar(&opts.limit, "limit", navDefaultLimit, "Maximum matched nodes and neighbors to print (default: 5).")
	fs.BoolVar(&opts.tests, "tests", false, "Include test paths for matched nodes (opt-in).")
	fs.BoolVar(&opts.asJSON, "json", false, "Emit machine-readable JSON instead of text.")
	fs.BoolVar(&opts.verbose, "verbose", false, "Print full summaries for all matched and neighbor nodes.")
	fs.BoolVar(&opts.rdeps, "rdeps", false, "Show reverse dependents (blast radius) for matched Go packages and doc nodes.")
	fs.StringVar(&opts.graph, "graph", navDefaultGraphPath, "Path to generated graph.json (default: docs/graph.json).")
	if err := fs.Parse(args); err != nil {
		return navOptions{}, err
	}
	return opts, nil
}

func findNavGraphPath(explicit string) string {
	if info, err := os.Stat(explicit); err == nil && !info.IsDir() {
		return explicit
	}
	if !filepath.IsAbs(explicit) {
		if cwd, err := os.Getwd(); err == nil {
			dir := cwd
			for {
				parent := filepath.Dir(dir)
				if parent == dir {
					break
				}
				probe := filepath.Join(parent, explicit)
				if info, statErr := os.Stat(probe); statErr == nil && !info.IsDir() {
					return probe
				}
				dir = parent
			}
		}
	}
	return explicit
}

func loadNavGraph(graphPath, requested string) (knowledgeGraph, error) {
	info, err := os.Stat(graphPath)
	if err != nil || info.IsDir() {
		return knowledgeGraph{}, fmt.Errorf("graph file not found at '%s' (run 'make specgen' to generate docs/graph.json)", requested)
	}
	absPath, err := filepath.Abs(graphPath)
	if err != nil {
		return knowledgeGraph{}, fmt.Errorf("failed to resolve knowledge graph '%s': %w", graphPath, err)
	}
	root, err := os.OpenRoot(filepath.Dir(absPath))
	if err != nil {
		return knowledgeGraph{}, fmt.Errorf("failed to read knowledge graph '%s': %w (run 'make specgen' to regenerate docs/graph.json)", graphPath, err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(filepath.Base(absPath))
	if err != nil {
		return knowledgeGraph{}, fmt.Errorf("failed to read knowledge graph '%s': %w (run 'make specgen' to regenerate docs/graph.json)", graphPath, err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(trimmed, "{") {
		return knowledgeGraph{}, fmt.Errorf("malformed knowledge graph '%s': expected a JSON object (run 'make specgen' to regenerate docs/graph.json)", graphPath)
	}
	var graph knowledgeGraph
	if err := json.Unmarshal(raw, &graph); err != nil {
		return knowledgeGraph{}, fmt.Errorf("failed to read knowledge graph '%s': %w (run 'make specgen' to regenerate docs/graph.json)", graphPath, err)
	}
	return graph, nil
}

func normalizeNavRel(raw string) string {
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	cleaned = strings.TrimPrefix(cleaned, "./")
	return strings.TrimRight(cleaned, "/")
}

func matchNavRank(query, entry string) int {
	q := normalizeNavRel(query)
	e := normalizeNavRel(entry)
	if q == "" || e == "" {
		return 0
	}
	if q == e {
		return 3
	}
	if strings.HasPrefix(q, e+"/") {
		return 2
	}
	if strings.HasPrefix(e, q+"/") {
		return 1
	}
	return 0
}

type scoredNavNode struct {
	rank int
	id   string
}

func rankNavFileMatches(nodes []graphNode, query string, limit int) ([]string, string) {
	scored := make([]scoredNavNode, 0, len(nodes))
	for _, node := range nodes {
		if node.ID == "" {
			continue
		}
		best := bestNodeMatchRank(node, query)
		if best > 0 {
			scored = append(scored, scoredNavNode{rank: best, id: node.ID})
		}
	}

	var exact []string
	for _, item := range scored {
		if item.rank == 3 {
			exact = append(exact, item.id)
		}
	}
	if len(exact) > 0 {
		if path.Ext(normalizeNavRel(query)) != "" {
			return exact[:min(len(exact), navMatchLimit)], "exact"
		}
		dirIDs := slices.Clone(exact)
		for _, item := range scored {
			if item.rank == 1 && !slices.Contains(dirIDs, item.id) {
				dirIDs = append(dirIDs, item.id)
			}
		}
		capLimit := min(navMatchLimit, limit)
		return dirIDs[:min(len(dirIDs), capLimit)], "exact"
	}

	slices.SortFunc(scored, func(a, b scoredNavNode) int {
		if c := cmp.Compare(b.rank, a.rank); c != 0 {
			return c
		}
		return cmp.Compare(a.id, b.id)
	})
	capLimit := min(navMatchLimit, limit)
	out := make([]string, 0, min(len(scored), capLimit))
	for _, item := range scored {
		if len(out) >= capLimit {
			break
		}
		out = append(out, item.id)
	}
	return out, "prefix"
}

func bestNodeMatchRank(node graphNode, query string) int {
	best := matchNavRank(query, node.Path)
	for _, list := range [][]string{node.CodePaths, node.Tests, node.SourceOfTruth} {
		for _, item := range list {
			if r := matchNavRank(query, item); r > best {
				best = r
			}
		}
	}
	return best
}

func expandNavHops(seedIDs []string, nodesByID map[string]graphNode, maxHops, limit int) []navNeighbor {
	if maxHops <= 0 || limit <= 0 {
		return nil
	}
	visited := make(map[string]struct{}, len(seedIDs))
	type queueItem struct {
		id    string
		depth int
	}
	queue := make([]queueItem, 0, len(seedIDs))
	for _, id := range seedIDs {
		visited[id] = struct{}{}
		queue = append(queue, queueItem{id: id, depth: 0})
	}

	neighbors := make([]navNeighbor, 0, limit)
	for len(queue) > 0 && len(neighbors) < limit {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= maxHops {
			continue
		}
		node, ok := nodesByID[cur.id]
		if !ok {
			continue
		}
		edges := make([]string, 0, len(node.DependsOn)+len(node.Related))
		edges = append(edges, node.DependsOn...)
		edges = append(edges, node.Related...)
		for _, targetID := range edges {
			if _, seen := visited[targetID]; seen {
				continue
			}
			targetNode, exists := nodesByID[targetID]
			if !exists {
				continue
			}
			visited[targetID] = struct{}{}
			neighbors = append(neighbors, navNeighbor{Depth: cur.depth + 1, Node: targetNode})
			queue = append(queue, queueItem{id: targetID, depth: cur.depth + 1})
			if len(neighbors) >= limit {
				break
			}
		}
	}
	return neighbors
}

func buildNavReversePkgMap(goPackages []graphGoPackage) map[string][]string {
	rdeps := make(map[string][]string, len(goPackages))
	for _, pkg := range goPackages {
		for _, imp := range pkg.Imports {
			rdeps[imp] = append(rdeps[imp], pkg.Pkg)
		}
	}
	for k := range rdeps {
		slices.Sort(rdeps[k])
	}
	return rdeps
}

func buildNavReverseNodeMap(nodes []graphNode) map[string][]string {
	rdeps := make(map[string][]string, len(nodes))
	for _, node := range nodes {
		for _, dep := range node.DependsOn {
			rdeps[dep] = append(rdeps[dep], node.ID)
		}
	}
	for k := range rdeps {
		slices.Sort(rdeps[k])
	}
	return rdeps
}

func inferNavGoPkg(filePath string, pkgMap map[string]graphGoPackage) string {
	norm := normalizeNavRel(filePath)
	if _, ok := pkgMap[norm]; ok {
		return norm
	}
	parent := path.Dir(norm)
	if _, ok := pkgMap[parent]; ok {
		return parent
	}
	return ""
}

func executeNavQuery(graph knowledgeGraph, opts navOptions) navQueryResult {
	nodesByID := make(map[string]graphNode, len(graph.Nodes))
	for _, n := range graph.Nodes {
		if n.ID != "" {
			nodesByID[n.ID] = n
		}
	}
	pkgMap := make(map[string]graphGoPackage, len(graph.GoPackages))
	for _, p := range graph.GoPackages {
		if p.Pkg != "" {
			pkgMap[p.Pkg] = p
		}
	}

	var matchedIDs, matchedPkgs []string
	var matchKind string
	addNode := func(id string) {
		if _, ok := nodesByID[id]; ok && !slices.Contains(matchedIDs, id) {
			matchedIDs = append(matchedIDs, id)
		}
	}
	addPkg := func(name string) {
		if _, ok := pkgMap[name]; ok && !slices.Contains(matchedPkgs, name) {
			matchedPkgs = append(matchedPkgs, name)
		}
	}

	if opts.file != "" {
		matchKind = matchNavFile(graph.Nodes, pkgMap, opts.file, opts.limit, &matchedIDs, addNode, addPkg)
	}
	if opts.pkg != "" {
		matchNavPkg(pkgMap, opts.pkg, opts.limit, &matchedPkgs, addPkg, addNode)
	}
	if opts.topic != "" {
		matchNavTopic(graph.Nodes, opts.topic, opts.limit, addNode)
	}

	res := navQueryResult{
		opts:        opts,
		matchKind:   matchKind,
		matchedIDs:  matchedIDs,
		matchedPkgs: matchedPkgs,
		pkgMap:      pkgMap,
	}
	if len(matchedIDs) == 0 && len(matchedPkgs) == 0 {
		return res
	}

	hops := max(0, opts.hops)
	res.neighbors = expandNavHops(matchedIDs, nodesByID, hops, opts.limit)
	res.matchedNodes = make([]graphNode, 0, len(matchedIDs))
	for _, id := range matchedIDs {
		res.matchedNodes = append(res.matchedNodes, nodesByID[id])
	}

	populateNavAggregates(&res, graph)
	return res
}

func matchNavFile(
	nodes []graphNode,
	pkgMap map[string]graphGoPackage,
	file string,
	limit int,
	matchedIDs *[]string,
	addNode func(string),
	addPkg func(string),
) string {
	queryFile := normalizeNavRel(file)
	fileIDs, kind := rankNavFileMatches(nodes, queryFile, limit)
	for _, id := range fileIDs {
		addNode(id)
	}
	if owningPkg := inferNavGoPkg(queryFile, pkgMap); owningPkg != "" {
		addPkg(owningPkg)
		if len(*matchedIDs) == 0 {
			for i, id := range pkgMap[owningPkg].DocNodes {
				if i >= navMatchLimit {
					break
				}
				addNode(id)
			}
		}
	}
	return kind
}

func matchNavPkg(
	pkgMap map[string]graphGoPackage,
	rawPkg string,
	limit int,
	matchedPkgs *[]string,
	addPkg func(string),
	addNode func(string),
) {
	queryPkg := normalizeNavRel(rawPkg)
	var candidates []string
	if _, ok := pkgMap[queryPkg]; ok {
		candidates = []string{queryPkg}
	} else {
		names := make([]string, 0, len(pkgMap))
		for name := range pkgMap {
			if strings.Contains(name, queryPkg) {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		candidates = names
	}
	for i, name := range candidates {
		if i >= limit {
			break
		}
		addPkg(name)
	}
	for _, name := range *matchedPkgs {
		for i, id := range pkgMap[name].DocNodes {
			if i >= limit {
				break
			}
			addNode(id)
		}
	}
}

func matchNavTopic(nodes []graphNode, topic string, limit int, addNode func(string)) {
	terms := strings.Fields(strings.ToLower(topic))
	var hits []string
	for _, node := range nodes {
		haystack := strings.ToLower(strings.Join([]string{
			node.ID,
			node.Title,
			node.Summary,
			node.Hub,
			strings.Join(node.CodePaths, " "),
			strings.Join(node.Skills, " "),
		}, " "))
		matched := true
		for _, term := range terms {
			if !strings.Contains(haystack, term) {
				matched = false
				break
			}
		}
		if matched {
			hits = append(hits, node.ID)
		}
	}
	for i, id := range hits {
		if i >= limit {
			break
		}
		addNode(id)
	}
}

func populateNavAggregates(res *navQueryResult, graph knowledgeGraph) {
	res.rules = collectUniqueSorted(res.matchedNodes, func(n graphNode) []string { return n.Rules })
	res.skills = collectUniqueSorted(res.matchedNodes, func(n graphNode) []string { return n.Skills })
	res.tests = collectUniqueSorted(res.matchedNodes, func(n graphNode) []string { return n.Tests })
	res.codePaths = collectUniqueSorted(res.matchedNodes, func(n graphNode) []string { return n.CodePaths })

	for _, n := range res.matchedNodes {
		res.directTokens += n.TokensEst
	}
	for _, nb := range res.neighbors {
		res.hopTokens += nb.Node.TokensEst
	}
	res.compactPkg = res.opts.pkg != "" && res.opts.file == "" && res.opts.topic == "" && !res.opts.verbose
	if res.opts.rdeps {
		res.reversePkg = buildNavReversePkgMap(graph.GoPackages)
		res.reverseNodes = buildNavReverseNodeMap(graph.Nodes)
	}
	if res.compactPkg {
		res.compactTokens = estimateCompactPkgTokens(res)
		res.totalTokens = res.compactTokens + res.hopTokens
	} else {
		res.totalTokens = res.directTokens + res.hopTokens
	}
	if res.totalTokens > navTokenWarnThreshold {
		res.warning = fmt.Sprintf(
			"estimated %d tokens; rerun with --hops 0 or --limit %d for a narrower view",
			res.totalTokens,
			max(1, res.opts.limit/2),
		)
	}
}

func estimateCompactPkgTokens(res *navQueryResult) int {
	ids := make([]string, 0, len(res.matchedNodes))
	for _, n := range res.matchedNodes {
		ids = append(ids, n.ID)
	}
	parts := []string{
		strings.Join(ids, ", "),
		strings.Join(res.rules, ", "),
		strings.Join(res.skills, ", "),
		strings.Join(res.matchedPkgs, ", "),
	}
	if res.opts.rdeps {
		for _, pkg := range res.matchedPkgs {
			parts = append(parts, strings.Join(res.reversePkg[pkg], ", "))
		}
		for _, id := range res.matchedIDs {
			parts = append(parts, strings.Join(res.reverseNodes[id], ", "))
		}
	}
	totalLen := 0
	for _, part := range parts {
		totalLen += len(part)
	}
	return max(1, totalLen/4+32)
}

func collectUniqueSorted(nodes []graphNode, getter func(graphNode) []string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, n := range nodes {
		for _, item := range getter(n) {
			if _, ok := seen[item]; ok {
				continue
			}
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	slices.Sort(out)
	return out
}

func nonNilSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func toNavNodePayload(n graphNode, includeTests bool) navNodePayload {
	p := navNodePayload{
		ID:        n.ID,
		Path:      n.Path,
		Title:     n.Title,
		Kind:      n.Kind,
		Hub:       n.Hub,
		Summary:   n.Summary,
		TokensEst: n.TokensEst,
		CodePaths: nonNilSlice(n.CodePaths),
		Rules:     nonNilSlice(n.Rules),
		Skills:    nonNilSlice(n.Skills),
	}
	if includeTests {
		p.Tests = nonNilSlice(n.Tests)
	}
	return p
}

func optStringPtr(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}

func renderNavJSON(stdout io.Writer, res navQueryResult) error {
	matched := make([]navNodePayload, 0, len(res.matchedNodes))
	for _, n := range res.matchedNodes {
		matched = append(matched, toNavNodePayload(n, res.opts.tests))
	}
	neighbors := make([]navNeighborPayload, 0, len(res.neighbors))
	for _, nb := range res.neighbors {
		neighbors = append(neighbors, navNeighborPayload{
			Hop:  nb.Depth,
			Node: toNavNodePayload(nb.Node, res.opts.tests),
		})
	}
	goPkgs := make([]graphGoPackage, 0, len(res.matchedPkgs))
	for _, name := range res.matchedPkgs {
		p := res.pkgMap[name]
		p.Imports = nonNilSlice(p.Imports)
		p.DocNodes = nonNilSlice(p.DocNodes)
		goPkgs = append(goPkgs, p)
	}

	revPkg := make(map[string][]string)
	revDocs := make(map[string][]string)
	if res.opts.rdeps {
		for _, name := range res.matchedPkgs {
			revPkg[name] = nonNilSlice(res.reversePkg[name])
		}
		for _, id := range res.matchedIDs {
			revDocs[id] = nonNilSlice(res.reverseNodes[id])
		}
	}

	testsOut := []string{}
	if res.opts.tests {
		testsOut = nonNilSlice(res.tests)
	}

	payload := navJSONPayload{
		Query: navQueryMeta{
			File:  optStringPtr(res.opts.file),
			Pkg:   optStringPtr(res.opts.pkg),
			Topic: optStringPtr(res.opts.topic),
			Hops:  res.opts.hops,
			Limit: res.opts.limit,
		},
		MatchKind:            res.matchKind,
		Matched:              matched,
		Neighbors:            neighbors,
		Rules:                nonNilSlice(res.rules),
		Skills:               nonNilSlice(res.skills),
		Tests:                testsOut,
		CodePaths:            nonNilSlice(res.codePaths),
		GoPackages:           goPkgs,
		ReverseDependents:    revPkg,
		ReverseDocDependents: revDocs,
		TokensEst:            res.totalTokens,
		Warning:              optStringPtr(res.warning),
	}
	enc, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, string(enc))
	return err
}

func printNavNodeSummary(w io.Writer, node graphNode, prefix string) {
	_, _ = fmt.Fprintf(
		w,
		"%s [%s] %s (%s, hub=%s, ~%dt): %s\n",
		prefix, node.ID, node.Path, node.Kind, node.Hub, node.TokensEst, node.Summary,
	)
}

func renderNavText(stdout, stderr io.Writer, res navQueryResult) {
	if len(res.matchedNodes) > 0 {
		if res.compactPkg {
			ids := make([]string, 0, len(res.matchedNodes))
			for _, n := range res.matchedNodes {
				ids = append(ids, n.ID)
			}
			_, _ = fmt.Fprintf(
				stdout,
				"MATCHED NODES (%d, compact list ~%dt; ~%dt if all read):\n  %s\n",
				len(res.matchedNodes), res.compactTokens, res.directTokens, strings.Join(ids, ", "),
			)
		} else {
			_, _ = fmt.Fprintf(stdout, "MATCHED NODES (%d, ~%d tokens):\n", len(res.matchedNodes), res.directTokens)
			for _, n := range res.matchedNodes {
				printNavNodeSummary(stdout, n, "-")
			}
		}
	}

	if len(res.neighbors) > 0 {
		_, _ = fmt.Fprintf(stdout, "\nNEIGHBORS (hops<=%d, %d nodes, ~%d tokens):\n", res.opts.hops, len(res.neighbors), res.hopTokens)
		for _, nb := range res.neighbors {
			if res.opts.verbose {
				printNavNodeSummary(stdout, nb.Node, fmt.Sprintf("  [hop %d]", nb.Depth))
			} else {
				_, _ = fmt.Fprintf(stdout, "  [hop %d] [%s] %s\n", nb.Depth, nb.Node.ID, nb.Node.Path)
			}
		}
	}

	renderNavMetadataLines(stdout, res)
	renderNavPackagesAndRdeps(stdout, res)

	if res.warning != "" {
		_, _ = fmt.Fprintf(stderr, "\nWARNING: %s\n", res.warning)
	}
}

func renderNavMetadataLines(stdout io.Writer, res navQueryResult) {
	if len(res.rules) > 0 {
		_, _ = fmt.Fprintf(stdout, "\nRULES: %s\n", strings.Join(res.rules, ", "))
	}
	if len(res.skills) > 0 {
		_, _ = fmt.Fprintf(stdout, "SKILLS: %s\n", strings.Join(res.skills, ", "))
	}
	if len(res.tests) > 0 && res.opts.tests {
		_, _ = fmt.Fprintf(stdout, "TESTS: %s\n", strings.Join(res.tests, ", "))
	}
	if len(res.codePaths) > 0 && (res.opts.topic != "" || res.opts.verbose) {
		shown := res.codePaths
		suffix := ""
		if len(shown) > 12 {
			shown = shown[:12]
			suffix = " ..."
		}
		_, _ = fmt.Fprintf(stdout, "CODE PATHS: %s%s\n", strings.Join(shown, ", "), suffix)
	}
}

func renderNavPackagesAndRdeps(stdout io.Writer, res navQueryResult) {
	if len(res.matchedPkgs) > 0 {
		_, _ = fmt.Fprintf(stdout, "\nGO PACKAGES (%d):\n", len(res.matchedPkgs))
		for _, name := range res.matchedPkgs {
			pkg := res.pkgMap[name]
			_, _ = fmt.Fprintf(stdout, "- %s (layer=%d, files=%d, imports=%d)\n", name, pkg.Layer, pkg.Files, len(pkg.Imports))
			if res.opts.rdeps {
				importers := res.reversePkg[name]
				val := "none"
				if len(importers) > 0 {
					val = strings.Join(importers, ", ")
				}
				_, _ = fmt.Fprintf(stdout, "  reverse_dependents (%d): %s\n", len(importers), val)
			}
		}
	}

	if res.opts.rdeps && len(res.matchedIDs) > 0 {
		var lines []string
		for _, id := range res.matchedIDs {
			if deps := res.reverseNodes[id]; len(deps) > 0 {
				lines = append(lines, fmt.Sprintf("- %s <- %s", id, strings.Join(deps, ", ")))
			}
		}
		if len(lines) > 0 {
			_, _ = fmt.Fprintln(stdout, "\nREVERSE DOC DEPENDENTS:")
			for _, line := range lines {
				_, _ = fmt.Fprintln(stdout, line)
			}
		}
	}
}
