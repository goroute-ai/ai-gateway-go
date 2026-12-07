"""Unit tests for the knowledge-graph query CLI."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / ".agents/skills/goroute-navigate/scripts/query_graph.py"

SPEC = importlib.util.spec_from_file_location("query_graph", SCRIPT)
if SPEC is None or SPEC.loader is None:  # pragma: no cover - import guard
    raise RuntimeError(f"unable to load {SCRIPT}")
QUERY_GRAPH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(QUERY_GRAPH)


def build_graph() -> dict:
    """Return a small deterministic graph covering exact, prefix, and rdeps paths."""
    return {
        "nodes": [
            {
                "id": "routing-reliability",
                "path": "docs/nodes/routing/reliability.md",
                "title": "Reliability",
                "kind": "architecture",
                "hub": "routing-and-providers",
                "summary": "Circuit breakers and fallbacks.",
                "tokens_est": 100,
                "code_paths": ["internal/router/reliability.go"],
                "tests": ["internal/router/reliability_test.go"],
                "rules": ["AGENTS.md"],
                "skills": ["goroute-go-review"],
                "depends_on": [],
                "related": ["routing-filters"],
            },
            {
                "id": "routing-filters",
                "path": "docs/nodes/routing/filters.md",
                "title": "Filters",
                "kind": "architecture",
                "hub": "routing-and-providers",
                "summary": "Filters and load balancing.",
                "tokens_est": 200,
                "code_paths": ["internal/router"],
                "tests": [],
                "rules": ["AGENTS.md"],
                "skills": [],
                "depends_on": [],
                "related": [],
            },
            {
                "id": "platform-codebase-map",
                "path": "docs/nodes/platform/codebase-map.md",
                "title": "Codebase Map",
                "kind": "reference",
                "hub": "platform",
                "summary": "Package ownership map.",
                "tokens_est": 300,
                "code_paths": ["internal/router"],
                "tests": [],
                "rules": ["AGENTS.md"],
                "skills": ["goroute-navigate"],
                "depends_on": [],
                "related": [],
            },
        ],
        "go_packages": [
            {
                "pkg": "internal/router",
                "layer": 2,
                "files": 28,
                "imports": ["internal/domain"],
                "doc_nodes": ["routing-reliability", "routing-filters"],
            },
            {
                "pkg": "internal/server",
                "layer": 3,
                "files": 20,
                "imports": ["internal/router"],
                "doc_nodes": ["platform-codebase-map"],
            },
            {
                "pkg": "internal/domain",
                "layer": 0,
                "files": 5,
                "imports": [],
                "doc_nodes": ["platform-codebase-map"],
            },
        ],
    }


class QueryGraphTests(unittest.TestCase):
    """Exercise matching, budget defaults, and JSON output."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.graph_path = Path(self.temp_dir.name) / "graph.json"
        self.graph_path.write_text(json.dumps(build_graph()), encoding="utf-8")

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def run_cli(self, *args: str) -> tuple[int, str, str]:
        """Run the CLI with an explicit graph path and captured streams."""
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = QUERY_GRAPH.main(["--graph", str(self.graph_path), *args])
        return code, stdout.getvalue(), stderr.getvalue()

    def run_json(self, *args: str) -> tuple[dict, str]:
        """Run the CLI in JSON mode and return the parsed payload and stderr."""
        code, stdout, stderr = self.run_cli("--json", *args)
        self.assertEqual(code, 0, msg=stderr)
        return json.loads(stdout), stderr

    def test_match_rank(self) -> None:
        self.assertEqual(QUERY_GRAPH.match_rank("internal/router/a.go", "internal/router/a.go"), 3)
        self.assertEqual(QUERY_GRAPH.match_rank("internal/router/a.go", "internal/router"), 2)
        self.assertEqual(QUERY_GRAPH.match_rank("internal/router", "internal/router/a.go"), 1)
        self.assertIsNone(QUERY_GRAPH.match_rank("internal/router/a.go", "internal/storage"))

    def test_exact_file_beats_directory_prefix(self) -> None:
        payload, _ = self.run_json("--file", "internal/router/reliability.go")
        self.assertEqual(payload["match_kind"], "exact")
        self.assertEqual([node["id"] for node in payload["matched"]], ["routing-reliability"])
        self.assertEqual(payload["neighbors"], [])
        self.assertNotIn("tests", payload["matched"][0])
        self.assertEqual(payload["go_packages"][0]["pkg"], "internal/router")

    def test_prefix_matches_are_capped(self) -> None:
        payload, _ = self.run_json("--file", "internal/router/unknown.go")
        self.assertEqual(payload["match_kind"], "prefix")
        self.assertLessEqual(len(payload["matched"]), QUERY_GRAPH.MATCH_LIMIT)
        ids = {node["id"] for node in payload["matched"]}
        self.assertTrue(ids <= {"routing-filters", "platform-codebase-map"})

    def test_directory_query_includes_children(self) -> None:
        payload, _ = self.run_json("--file", "internal/router")
        self.assertEqual(payload["match_kind"], "exact")
        self.assertLessEqual(len(payload["matched"]), QUERY_GRAPH.MATCH_LIMIT)
        self.assertIn("routing-reliability", {node["id"] for node in payload["matched"]})

    def test_hops_are_bounded(self) -> None:
        payload, _ = self.run_json(
            "--file", "internal/router/reliability.go", "--hops", "1", "--limit", "1"
        )
        self.assertEqual(len(payload["neighbors"]), 1)
        self.assertEqual(payload["neighbors"][0]["node"]["id"], "routing-filters")

    def test_tests_are_opt_in(self) -> None:
        payload, _ = self.run_json("--file", "internal/router/reliability.go", "--tests")
        self.assertEqual(payload["matched"][0]["tests"], ["internal/router/reliability_test.go"])
        self.assertEqual(payload["tests"], ["internal/router/reliability_test.go"])

    def test_topic_respects_limit(self) -> None:
        payload, _ = self.run_json("--topic", "circuit breakers", "--limit", "1")
        self.assertEqual(len(payload["matched"]), 1)
        self.assertEqual(payload["matched"][0]["id"], "routing-reliability")

    def test_pkg_rdeps_reports_importers(self) -> None:
        payload, _ = self.run_json("--pkg", "internal/router", "--rdeps")
        self.assertEqual(payload["go_packages"][0]["pkg"], "internal/router")
        self.assertIn("internal/server", payload["reverse_dependents"]["internal/router"])

    def test_pkg_rdeps_compact_output_avoids_false_token_warning(self) -> None:
        graph = build_graph()
        for node in graph["nodes"]:
            node["tokens_est"] = 2000
        self.graph_path.write_text(json.dumps(graph), encoding="utf-8")

        payload, stderr = self.run_json("--pkg", "internal/router", "--rdeps")
        self.assertLessEqual(payload["tokens_est"], 2000)
        self.assertIsNone(payload["warning"])
        self.assertEqual(stderr, "")

        code, stdout, text_stderr = self.run_cli("--pkg", "internal/router", "--rdeps")
        self.assertEqual(code, 0)
        self.assertIn("compact list", stdout)
        self.assertNotIn("WARNING:", text_stderr)

    def test_pkg_hops_compact_header_excludes_neighbor_tokens(self) -> None:
        graph = build_graph()
        graph["nodes"][0]["tokens_est"] = 1000
        graph["nodes"][1]["tokens_est"] = 3000
        graph["go_packages"][0]["doc_nodes"] = ["routing-reliability"]
        self.graph_path.write_text(json.dumps(graph), encoding="utf-8")

        payload, _ = self.run_json("--pkg", "internal/router", "--hops", "1")
        self.assertGreater(payload["tokens_est"], 3000)
        self.assertIsNotNone(payload["warning"])

        code, stdout, text_stderr = self.run_cli("--pkg", "internal/router", "--hops", "1")
        self.assertEqual(code, 0)
        header = stdout.splitlines()[0]
        self.assertIn("compact list ~", header)
        self.assertNotIn(f"~{payload['tokens_est']}t", header)
        self.assertIn("NEIGHBORS (hops<=1, 1 nodes, ~3000 tokens):", stdout)
        self.assertIn("WARNING:", text_stderr)

    def test_text_output_defaults_to_zero_hops(self) -> None:
        code, stdout, _ = self.run_cli("--file", "internal/router/reliability.go")
        self.assertEqual(code, 0)
        self.assertIn("MATCHED NODES (1", stdout)
        self.assertNotIn("NEIGHBORS", stdout)
        self.assertNotIn("TESTS:", stdout)

    def test_text_output_opt_in_tests(self) -> None:
        code, stdout, _ = self.run_cli("--file", "internal/router/reliability.go", "--tests")
        self.assertEqual(code, 0)
        self.assertIn("TESTS:", stdout)
        self.assertIn("internal/router/reliability_test.go", stdout)


if __name__ == "__main__":
    unittest.main()
