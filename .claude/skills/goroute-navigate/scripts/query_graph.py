#!/usr/bin/env python3
"""Low-token query helper for GoRoute's Atomic Knowledge Graph (docs/graph.json)."""

from __future__ import annotations

import argparse
from collections import deque
import json
from pathlib import Path
import sys
from typing import Any

MATCH_LIMIT = 3
DEFAULT_LIMIT = 5
TOKEN_WARN_THRESHOLD = 2500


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


def match_rank(query: str, entry: str) -> int | None:
    """Rank a path match: 3 exact, 2 entry is a parent, 1 query is a parent."""
    q = normalize_rel(query)
    e = normalize_rel(entry)
    if not q or not e:
        return None
    if q == e:
        return 3
    if q.startswith(e + "/"):
        return 2
    if e.startswith(q + "/"):
        return 1
    return None


def rank_file_matches(
    nodes: list[dict[str, Any]], query: str, limit: int
) -> tuple[list[str], str]:
    """Return exact matches first, otherwise the most specific prefix matches."""
    scored: list[tuple[int, str]] = []
    for node in nodes:
        fields = (
            [node.get("path", "")]
            + list(node.get("code_paths") or [])
            + list(node.get("tests") or [])
            + list(node.get("source_of_truth") or [])
        )
        ranks = [match_rank(query, item) for item in fields]
        best = max((rank for rank in ranks if rank), default=None)
        if best is not None and "id" in node:
            scored.append((best, str(node["id"])))

    exact = [node_id for rank, node_id in scored if rank == 3]
    if exact:
        if Path(normalize_rel(query)).suffix:
            return exact[:MATCH_LIMIT], "exact"
        directory_ids = exact + [
            node_id
            for rank, node_id in scored
            if rank == 1 and node_id not in exact
        ]
        return directory_ids[: min(MATCH_LIMIT, limit)], "exact"

    scored.sort(key=lambda item: (-item[0], item[1]))
    return [node_id for _, node_id in scored][: min(MATCH_LIMIT, limit)], "prefix"


def expand_hops(
    seed_ids: list[str],
    nodes_by_id: dict[str, dict[str, Any]],
    max_hops: int,
    limit: int,
) -> list[tuple[int, dict[str, Any]]]:
    """Run bounded BFS along depends_on and related edges."""
    if max_hops <= 0 or limit <= 0:
        return []
    visited = set(seed_ids)
    queue: deque[tuple[str, int]] = deque((node_id, 0) for node_id in seed_ids)
    neighbors: list[tuple[int, dict[str, Any]]] = []
    while queue and len(neighbors) < limit:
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
            if len(neighbors) >= limit:
                break
    return neighbors


def build_reverse_pkg_map(go_packages: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Build reverse import adjacency map (pkg -> sorted list of importers)."""
    rdeps: dict[str, list[str]] = {}
    for pkg in go_packages:
        name = pkg.get("pkg", "")
        for imp in pkg.get("imports") or []:
            rdeps.setdefault(imp, []).append(name)
    for key in rdeps:
        rdeps[key].sort()
    return rdeps


def build_reverse_node_map(nodes: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Build reverse doc-dependency map (node_id -> nodes depending on it)."""
    rdeps: dict[str, list[str]] = {}
    for node in nodes:
        node_id = node.get("id", "")
        for dep in node.get("depends_on") or []:
            rdeps.setdefault(dep, []).append(node_id)
    for key in rdeps:
        rdeps[key].sort()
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


def node_payload(node: dict[str, Any], include_tests: bool) -> dict[str, Any]:
    """Return a compact machine-readable node payload."""
    payload: dict[str, Any] = {
        "id": node.get("id"),
        "path": node.get("path"),
        "title": node.get("title"),
        "kind": node.get("kind"),
        "hub": node.get("hub"),
        "summary": node.get("summary"),
        "tokens_est": node.get("tokens_est", 0),
        "code_paths": node.get("code_paths") or [],
        "rules": node.get("rules") or [],
        "skills": node.get("skills") or [],
    }
    if include_tests:
        payload["tests"] = node.get("tests") or []
    return payload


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
        default=0,
        help="Neighbor traversal depth along depends_on/related edges (default: 0).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_LIMIT,
        help=f"Maximum matched nodes and neighbors to print (default: {DEFAULT_LIMIT}).",
    )
    parser.add_argument(
        "--tests",
        action="store_true",
        help="Include test paths for matched nodes (opt-in).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON instead of text.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print full summaries for all matched and neighbor nodes.",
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

    args.limit = max(1, args.limit)

    graph_path = find_graph_path(args.graph)
    if not graph_path.is_file():
        print(
            f"Graph file not found at '{args.graph}'. Run 'make specgen' to generate docs/graph.json.",
            file=sys.stderr,
        )
        return 1

    try:
        with graph_path.open("r", encoding="utf-8") as handle:
            graph = json.load(handle)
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
    nodes_by_id = {node["id"]: node for node in nodes if "id" in node}
    pkg_map = {pkg["pkg"]: pkg for pkg in go_packages if "pkg" in pkg}

    matched_ids: list[str] = []
    matched_pkgs: list[str] = []
    match_kind = ""

    def add_node(node_id: str) -> None:
        if node_id in nodes_by_id and node_id not in matched_ids:
            matched_ids.append(node_id)

    def add_pkg(pkg_name: str) -> None:
        if pkg_name in pkg_map and pkg_name not in matched_pkgs:
            matched_pkgs.append(pkg_name)

    if args.file:
        query_file = normalize_rel(args.file)
        file_ids, match_kind = rank_file_matches(nodes, query_file, args.limit)
        for node_id in file_ids:
            add_node(node_id)
        owning_pkg = infer_go_pkg(query_file, pkg_map)
        if owning_pkg:
            add_pkg(owning_pkg)
            if not matched_ids:
                for node_id in (pkg_map[owning_pkg].get("doc_nodes") or [])[:MATCH_LIMIT]:
                    add_node(node_id)

    if args.pkg:
        query_pkg = normalize_rel(args.pkg)
        if query_pkg in pkg_map:
            candidates = [query_pkg]
        else:
            candidates = [name for name in sorted(pkg_map) if query_pkg in name]
        for pkg_name in candidates[: args.limit]:
            add_pkg(pkg_name)
        for pkg_name in matched_pkgs:
            for node_id in (pkg_map[pkg_name].get("doc_nodes") or [])[: args.limit]:
                add_node(node_id)

    if args.topic:
        terms = [term for term in args.topic.lower().split() if term]
        topic_ids: list[str] = []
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
                topic_ids.append(str(node["id"]))
        for node_id in topic_ids[: args.limit]:
            add_node(node_id)

    if not matched_ids and not matched_pkgs:
        if args.json:
            print(json.dumps({"matched": [], "neighbors": [], "tokens_est": 0}))
        else:
            print("No matching nodes or packages found.")
        return 0

    neighbors = expand_hops(matched_ids, nodes_by_id, max(0, args.hops), args.limit)
    matched_nodes = [nodes_by_id[node_id] for node_id in matched_ids]

    rules = sorted({rule for node in matched_nodes for rule in (node.get("rules") or [])})
    skills = sorted({skill for node in matched_nodes for skill in (node.get("skills") or [])})
    tests = sorted({test for node in matched_nodes for test in (node.get("tests") or [])})
    code_paths = sorted({code for node in matched_nodes for code in (node.get("code_paths") or [])})

    direct_tokens = sum(int(node.get("tokens_est", 0)) for node in matched_nodes)
    hop_tokens = sum(int(node.get("tokens_est", 0)) for _, node in neighbors)
    compact_pkg_mode = bool(args.pkg and not args.file and not args.topic and not args.verbose)
    reverse_pkg = build_reverse_pkg_map(go_packages) if args.rdeps else {}
    reverse_nodes = build_reverse_node_map(nodes) if args.rdeps else {}
    compact_tokens = 0

    if compact_pkg_mode:
        compact_parts = [
            ", ".join(str(node.get("id", "")) for node in matched_nodes),
            ", ".join(rules),
            ", ".join(skills),
            ", ".join(matched_pkgs),
        ]
        if args.rdeps:
            compact_parts.extend(
                ", ".join(reverse_pkg.get(pkg_name, [])) for pkg_name in matched_pkgs
            )
            compact_parts.extend(
                ", ".join(reverse_nodes.get(node_id, [])) for node_id in matched_ids
            )
        compact_tokens = max(1, sum(len(part) for part in compact_parts) // 4 + 32)
        total_tokens = compact_tokens + hop_tokens
    else:
        total_tokens = direct_tokens + hop_tokens

    warning = ""
    if total_tokens > TOKEN_WARN_THRESHOLD:
        warning = (
            f"estimated {total_tokens} tokens; rerun with --hops 0 or "
            f"--limit {max(1, args.limit // 2)} for a narrower view"
        )

    if args.json:
        payload: dict[str, Any] = {
            "query": {
                "file": args.file,
                "pkg": args.pkg,
                "topic": args.topic,
                "hops": args.hops,
                "limit": args.limit,
            },
            "match_kind": match_kind,
            "matched": [node_payload(node, args.tests) for node in matched_nodes],
            "neighbors": [
                {"hop": depth, "node": node_payload(node, args.tests)}
                for depth, node in neighbors
            ],
            "rules": rules,
            "skills": skills,
            "tests": tests if args.tests else [],
            "code_paths": code_paths,
            "go_packages": [pkg_map[name] for name in matched_pkgs],
            "reverse_dependents": {
                name: reverse_pkg.get(name, []) for name in matched_pkgs
            }
            if args.rdeps
            else {},
            "reverse_doc_dependents": {
                node_id: reverse_nodes.get(node_id, []) for node_id in matched_ids
            }
            if args.rdeps
            else {},
            "tokens_est": total_tokens,
            "warning": warning or None,
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0

    if matched_nodes:
        if compact_pkg_mode:
            print(
                f"MATCHED NODES ({len(matched_nodes)}, compact list ~{compact_tokens}t; "
                f"~{direct_tokens}t if all read):"
            )
            print("  " + ", ".join(str(node.get("id")) for node in matched_nodes))
        else:
            print(f"MATCHED NODES ({len(matched_nodes)}, ~{direct_tokens} tokens):")
            for node in matched_nodes:
                print_node_summary(node)

    if neighbors:
        print(f"\nNEIGHBORS (hops<={args.hops}, {len(neighbors)} nodes, ~{hop_tokens} tokens):")
        for depth, node in neighbors:
            if args.verbose:
                print_node_summary(node, prefix=f"  [hop {depth}]")
            else:
                print(f"  [hop {depth}] [{node.get('id')}] {node.get('path')}")

    if rules:
        print("\nRULES: " + ", ".join(rules))
    if skills:
        print("SKILLS: " + ", ".join(skills))
    if tests and args.tests:
        print("TESTS: " + ", ".join(tests))
    if code_paths and (args.topic or args.verbose):
        print("CODE PATHS: " + ", ".join(code_paths[:12]) + (" ..." if len(code_paths) > 12 else ""))

    if matched_pkgs:
        print(f"\nGO PACKAGES ({len(matched_pkgs)}):")
        for pkg_name in matched_pkgs:
            pkg = pkg_map[pkg_name]
            imports = pkg.get("imports") or []
            print(
                f"- {pkg_name} (layer={pkg.get('layer')}, files={pkg.get('files')}, "
                f"imports={len(imports)})"
            )
            if args.rdeps:
                importers = reverse_pkg.get(pkg_name, [])
                print(
                    f"  reverse_dependents ({len(importers)}): "
                    + (", ".join(importers) if importers else "none")
                )

    if args.rdeps and matched_ids:
        dependency_lines = []
        for node_id in matched_ids:
            dependents = reverse_nodes.get(node_id, [])
            if dependents:
                dependency_lines.append(f"- {node_id} <- {', '.join(dependents)}")
        if dependency_lines:
            print("\nREVERSE DOC DEPENDENTS:")
            for line in dependency_lines:
                print(line)

    if warning:
        print(f"\nWARNING: {warning}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
