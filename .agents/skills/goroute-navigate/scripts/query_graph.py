#!/usr/bin/env python3
"""Low-token query helper for GoRoute's Atomic Knowledge Graph (docs/graph.json)."""

from __future__ import annotations

import argparse
from collections import deque
import json
from pathlib import Path
import sys
from typing import Any


def find_graph_path(explicit: str) -> Path:
    """Resolve graph path from CWD or nearest parent directory containing it."""
    candidate = Path(explicit)
    if candidate.is_file():
        return candidate
    if not candidate.is_absolute():
        for parent in Path.cwd().parents:
            probe = parent / candidate
            if probe.is_file():
                return probe
    return candidate


def normalize_rel(raw: str) -> str:
    """Normalize a repo-relative path for consistent matching."""
    cleaned = raw.strip().replace("\\", "/")
    if cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.rstrip("/")


def path_matches(query: str, entry: str) -> bool:
    """Check exact, prefix, or package-directory containment match."""
    q = normalize_rel(query)
    e = normalize_rel(entry)
    if not q or not e:
        return False
    return q == e or q.startswith(e + "/") or e.startswith(q + "/")


def expand_hops(
    seed_ids: list[str],
    nodes_by_id: dict[str, dict[str, Any]],
    max_hops: int,
) -> list[tuple[int, dict[str, Any]]]:
    """Run BFS along depends_on and related edges up to max_hops."""
    if max_hops <= 0:
        return []
    visited = set(seed_ids)
    queue: deque[tuple[str, int]] = deque((nid, 0) for nid in seed_ids)
    neighbors: list[tuple[int, dict[str, Any]]] = []
    while queue:
        current_id, depth = queue.popleft()
        if depth >= max_hops:
            continue
        node = nodes_by_id.get(current_id)
        if not node:
            continue
        edges = list(node.get("depends_on") or []) + list(node.get("related") or [])
        for target_id in edges:
            if target_id in visited or target_id not in nodes_by_id:
                continue
            visited.add(target_id)
            neighbors.append((depth + 1, nodes_by_id[target_id]))
            queue.append((target_id, depth + 1))
    return neighbors


def build_reverse_pkg_map(go_packages: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Build reverse import adjacency map (pkg -> sorted list of importers)."""
    rdeps: dict[str, list[str]] = {}
    for pkg in go_packages:
        name = pkg.get("pkg", "")
        for imp in pkg.get("imports") or []:
            rdeps.setdefault(imp, []).append(name)
    for k in rdeps:
        rdeps[k].sort()
    return rdeps


def build_reverse_node_map(nodes: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Build reverse doc-dependency map (node_id -> nodes depending on it)."""
    rdeps: dict[str, list[str]] = {}
    for node in nodes:
        nid = node.get("id", "")
        for dep in node.get("depends_on") or []:
            rdeps.setdefault(dep, []).append(nid)
    for k in rdeps:
        rdeps[k].sort()
    return rdeps


def infer_go_pkg(file_path: str, pkg_map: dict[str, dict[str, Any]]) -> str | None:
    """Find the owning Go package for a file or directory path."""
    norm = normalize_rel(file_path)
    if norm in pkg_map:
        return norm
    parent = str(Path(norm).parent).replace("\\", "/")
    if parent in pkg_map:
        return parent
    return None


def print_node_summary(node: dict[str, Any], prefix: str = "-") -> None:
    """Print a single compact node line."""
    tokens = node.get("tokens_est", 0)
    print(
        f"{prefix} [{node.get('id')}] {node.get('path')} "
        f"({node.get('kind')}, hub={node.get('hub')}, ~{tokens}t): "
        f"{node.get('summary', '')}"
    )


def parse_args(argv: list[str]) -> argparse.Namespace:
    """Parse CLI flags."""
    parser = argparse.ArgumentParser(
        description="Query GoRoute's Atomic Knowledge Graph (docs/graph.json) for minimal-token context."
    )
    parser.add_argument("--file", help="Repo-relative file or directory path to look up.")
    parser.add_argument("--pkg", help="Go package path (e.g. internal/domain) to inspect.")
    parser.add_argument("--topic", help="Case-insensitive keyword search across nodes.")
    parser.add_argument(
        "--hops",
        type=int,
        default=1,
        help="Neighbor traversal depth along depends_on/related edges (default: 1).",
    )
    parser.add_argument(
        "--rdeps",
        action="store_true",
        help="Show reverse dependents (blast radius) for matched Go packages and doc nodes.",
    )
    parser.add_argument(
        "--graph",
        default="docs/graph.json",
        help="Path to generated graph.json (default: docs/graph.json).",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    """Execute graph lookup and print compact token-budgeted context."""
    args = parse_args(argv)
    if not any([args.file, args.pkg, args.topic]):
        print("Specify at least one of --file, --pkg, or --topic (use --help for usage).", file=sys.stderr)
        return 2

    graph_path = find_graph_path(args.graph)
    if not graph_path.is_file():
        print(
            f"Graph file not found at '{args.graph}'. Run 'make specgen' to generate docs/graph.json.",
            file=sys.stderr,
        )
        return 1

    try:
        with graph_path.open("r", encoding="utf-8") as fh:
            graph = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(
            f"Failed to read knowledge graph '{graph_path}': {exc}. Run 'make specgen' to regenerate docs/graph.json.",
            file=sys.stderr,
        )
        return 1

    if not isinstance(graph, dict):
        print(
            f"Malformed knowledge graph '{graph_path}': expected a JSON object. Run 'make specgen' to regenerate docs/graph.json.",
            file=sys.stderr,
        )
        return 1

    nodes: list[dict[str, Any]] = graph.get("nodes") or []
    go_packages: list[dict[str, Any]] = graph.get("go_packages") or []
    nodes_by_id = {n["id"]: n for n in nodes if "id" in n}
    pkg_map = {p["pkg"]: p for p in go_packages if "pkg" in p}

    matched_ids: list[str] = []
    matched_pkgs: list[str] = []

    def add_node(nid: str) -> None:
        if nid in nodes_by_id and nid not in matched_ids:
            matched_ids.append(nid)

    def add_pkg(pkg_name: str) -> None:
        if pkg_name in pkg_map and pkg_name not in matched_pkgs:
            matched_pkgs.append(pkg_name)

    if args.file:
        qfile = normalize_rel(args.file)
        for node in nodes:
            fields = (
                [node.get("path", "")]
                + list(node.get("code_paths") or [])
                + list(node.get("tests") or [])
                + list(node.get("source_of_truth") or [])
            )
            if any(path_matches(qfile, item) for item in fields):
                add_node(node["id"])
        owning_pkg = infer_go_pkg(qfile, pkg_map)
        if owning_pkg:
            add_pkg(owning_pkg)
            for nid in pkg_map[owning_pkg].get("doc_nodes") or []:
                add_node(nid)

    if args.pkg:
        qpkg = normalize_rel(args.pkg)
        if qpkg in pkg_map:
            add_pkg(qpkg)
        else:
            for pname in sorted(pkg_map):
                if qpkg in pname:
                    add_pkg(pname)
        for pname in matched_pkgs:
            for nid in pkg_map[pname].get("doc_nodes") or []:
                add_node(nid)

    if args.topic:
        terms = [t for t in args.topic.lower().split() if t]
        for node in nodes:
            haystack = " ".join(
                [
                    str(node.get("id", "")),
                    str(node.get("title", "")),
                    str(node.get("summary", "")),
                    str(node.get("hub", "")),
                    " ".join(node.get("code_paths") or []),
                    " ".join(node.get("skills") or []),
                ]
            ).lower()
            if all(term in haystack for term in terms):
                add_node(node["id"])

    if not matched_ids and not matched_pkgs:
        print("No matching nodes or packages found.")
        return 0

    neighbors = expand_hops(matched_ids, nodes_by_id, max(0, args.hops))
    matched_nodes = [nodes_by_id[nid] for nid in matched_ids]

    if matched_nodes:
        direct_tokens = sum(int(n.get("tokens_est", 0)) for n in matched_nodes)
        print(f"MATCHED NODES ({len(matched_nodes)}, ~{direct_tokens} tokens):")
        for node in matched_nodes:
            print_node_summary(node)

    if neighbors:
        hop_tokens = sum(int(n.get("tokens_est", 0)) for _, n in neighbors)
        print(f"\nNEIGHBORS (hops<={args.hops}, {len(neighbors)} nodes, ~{hop_tokens} tokens):")
        for depth, node in neighbors:
            print_node_summary(node, prefix=f"  [hop {depth}]")

    rules = sorted({r for n in matched_nodes for r in (n.get("rules") or [])})
    skills = sorted({s for n in matched_nodes for s in (n.get("skills") or [])})
    tests = sorted({t for n in matched_nodes for t in (n.get("tests") or [])})
    code_paths = sorted({c for n in matched_nodes for c in (n.get("code_paths") or [])})

    if rules:
        print("\nRULES: " + ", ".join(rules))
    if skills:
        print("SKILLS: " + ", ".join(skills))
    if tests:
        print("TESTS: " + ", ".join(tests))
    if code_paths and args.topic:
        print("CODE PATHS: " + ", ".join(code_paths[:12]) + (" ..." if len(code_paths) > 12 else ""))

    if matched_pkgs:
        rpkg_map = build_reverse_pkg_map(go_packages) if args.rdeps else {}
        print(f"\nGO PACKAGES ({len(matched_pkgs)}):")
        for pname in matched_pkgs:
            p = pkg_map[pname]
            imports = p.get("imports") or []
            print(
                f"- {pname} (layer={p.get('layer')}, files={p.get('files')}, "
                f"imports={len(imports)})"
            )
            if args.rdeps:
                importers = rpkg_map.get(pname, [])
                print(f"  reverse_dependents ({len(importers)}): " + (", ".join(importers) if importers else "none"))

    if args.rdeps and matched_ids:
        rnode_map = build_reverse_node_map(nodes)
        dep_lines = []
        for nid in matched_ids:
            rnodes = rnode_map.get(nid, [])
            if rnodes:
                dep_lines.append(f"- {nid} <- {', '.join(rnodes)}")
        if dep_lines:
            print("\nREVERSE DOC DEPENDENTS:")
            for line in dep_lines:
                print(line)

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
