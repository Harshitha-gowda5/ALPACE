from __future__ import annotations

from collections import deque
import json
from pathlib import Path
from typing import Any

import networkx as nx


IDENTITY_TYPES = {"User", "ServicePrincipal", "OAuthApp"}
HIGH_VALUE_TYPES = {"Role", "Permission"}
TRAVERSAL_EDGE_TYPES = {
    "MEMBER_OF",
    "ASSIGNED_ROLE",
    "GRANTS_PERMISSION",
    "CAN_ASSUME",
    "HAS_OAUTH_SCOPE",
}


def build_entitlement_graph(snapshot: dict[str, Any]) -> nx.DiGraph:
    graph = nx.DiGraph(
        tenant_id=snapshot.get("tenant_id", ""),
        exported_at=snapshot.get("exported_at", ""),
    )

    for node in snapshot.get("nodes", []):
        node_id = node["id"]
        attrs = {k: v for k, v in node.items() if k != "id"}
        graph.add_node(node_id, **attrs)

    for edge in snapshot.get("edges", []):
        src = edge["source_id"]
        dst = edge["target_id"]
        edge_type = edge["edge_type"]
        attrs = {
            "edge_type": edge_type,
            "source_provider": edge.get("source_provider", ""),
            "conditions": edge.get("conditions", {}),
        }
        graph.add_edge(src, dst, **attrs)

    return graph


def find_group_cycles(graph: nx.DiGraph) -> list[list[str]]:
    member_edges = [
        (u, v)
        for u, v, d in graph.edges(data=True)
        if d.get("edge_type") == "MEMBER_OF"
        and graph.nodes[u].get("node_type") == "Group"
        and graph.nodes[v].get("node_type") == "Group"
    ]
    group_graph = nx.DiGraph()
    group_graph.add_edges_from(member_edges)

    cycles: list[list[str]] = []
    for raw_cycle in nx.simple_cycles(group_graph):
        if raw_cycle:
            cycles.append([*raw_cycle, raw_cycle[0]])
    return sorted(cycles)


def find_nested_group_chains(graph: nx.DiGraph) -> list[list[str]]:
    member_edges = [
        (u, v)
        for u, v, d in graph.edges(data=True)
        if d.get("edge_type") == "MEMBER_OF"
    ]
    adj: dict[str, list[str]] = {}
    for u, v in member_edges:
        adj.setdefault(u, []).append(v)

    chains: list[list[str]] = []
    roots = [
        nid
        for nid, attrs in graph.nodes(data=True)
        if attrs.get("node_type") in {"User", "Group"}
    ]

    for root in sorted(roots):
        stack: list[tuple[str, list[str], set[str]]] = [(root, [root], {root})]
        while stack:
            curr, path, visited = stack.pop()
            nexts = sorted(adj.get(curr, []))
            extended = False
            for nxt in nexts:
                if nxt in visited:
                    continue
                extended = True
                stack.append((nxt, [*path, nxt], visited | {nxt}))
            if not extended and len(path) >= 3:
                chains.append(path)

    # Deduplicate chains that are strict prefixes of longer chains
    unique_chains = sorted({tuple(c) for c in chains})
    filtered: list[list[str]] = []
    for c in unique_chains:
        c_str = "->".join(c)
        if not any("->".join(other).startswith(c_str + "->") for other in unique_chains if other != c):
            filtered.append(list(c))
    return filtered


def cycle_safe_reachable_targets(
    graph: nx.DiGraph,
    source_id: str,
    targets: set[str],
) -> dict[str, list[str]]:
    """BFS with per-path visited guard so nested MEMBER_OF cycles cannot loop."""
    found: dict[str, list[str]] = {}
    queue: deque[list[str]] = deque([[source_id]])
    visited_states: set[tuple[str, frozenset[str]]] = set()

    while queue:
        path = queue.popleft()
        curr = path[-1]
        if curr != source_id and curr in targets and curr not in found:
            found[curr] = path

        for _, nxt, data in graph.out_edges(curr, data=True):
            if data.get("edge_type") not in TRAVERSAL_EDGE_TYPES:
                continue
            if nxt in path:
                continue
            # Keep frontier bounded while allowing distinct role/group paths
            state_key = (nxt, frozenset(path[-2:]))
            if state_key in visited_states and nxt not in targets:
                continue
            visited_states.add(state_key)
            queue.append([*path, nxt])

    return dict(sorted(found.items()))


def compute_graph_analysis(snapshot: dict[str, Any]) -> dict[str, Any]:
    graph = build_entitlement_graph(snapshot)

    high_value_nodes = {
        nid
        for nid, attrs in graph.nodes(data=True)
        if attrs.get("node_type") in HIGH_VALUE_TYPES
        and (attrs.get("is_privileged") or attrs.get("node_type") == "Role")
    }
    privileged_targets = {
        nid
        for nid, attrs in graph.nodes(data=True)
        if attrs.get("node_type") in HIGH_VALUE_TYPES and attrs.get("is_privileged")
    }

    identities = sorted(
        nid
        for nid, attrs in graph.nodes(data=True)
        if attrs.get("node_type") in IDENTITY_TYPES
    )

    reachability: dict[str, dict[str, list[str]]] = {}
    escalation_paths: list[dict[str, Any]] = []

    for ident in identities:
        paths_to_hv = cycle_safe_reachable_targets(graph, ident, high_value_nodes)
        reachable_priv = {
            target: path
            for target, path in paths_to_hv.items()
            if target in privileged_targets
        }
        reachability[ident] = reachable_priv

        for target, path in sorted(reachable_priv.items()):
            hop_types = [
                graph.edges[path[i], path[i + 1]].get("edge_type", "")
                for i in range(len(path) - 1)
            ]
            is_direct_role = (
                len(path) == 2 and hop_types == ["ASSIGNED_ROLE"]
            )
            if not is_direct_role:
                escalation_paths.append(
                    {
                        "source_id": ident,
                        "source_type": graph.nodes[ident].get("node_type"),
                        "target_id": target,
                        "target_type": graph.nodes[target].get("node_type"),
                        "hops": len(path) - 1,
                        "edge_types": hop_types,
                        "shortest_path": path,
                    }
                )

    degree_centrality = {
        nid: round(val, 4)
        for nid, val in sorted(nx.degree_centrality(graph).items())
    }
    in_degree_centrality = {
        nid: round(val, 4)
        for nid, val in sorted(nx.in_degree_centrality(graph).items())
    }
    out_degree_centrality = {
        nid: round(val, 4)
        for nid, val in sorted(nx.out_degree_centrality(graph).items())
    }

    return {
        "tenant_id": snapshot.get("tenant_id", ""),
        "exported_at": snapshot.get("exported_at", ""),
        "metrics": {
            "node_count": graph.number_of_nodes(),
            "edge_count": graph.number_of_edges(),
            "identity_count": len(identities),
            "privileged_target_count": len(privileged_targets),
            "escalation_path_count": len(escalation_paths),
            "group_cycle_count": len(find_group_cycles(graph)),
            "nested_group_chain_count": len(find_nested_group_chains(graph)),
        },
        "degree_centrality": degree_centrality,
        "in_degree_centrality": in_degree_centrality,
        "out_degree_centrality": out_degree_centrality,
        "nested_group_chains": find_nested_group_chains(graph),
        "group_cycles": find_group_cycles(graph),
        "reachability_to_privileged": reachability,
        "escalation_paths": escalation_paths,
    }


def main() -> int:
    root = Path(__file__).resolve().parent
    snapshot_path = root / "data" / "normalized_tenant.json"
    out_path = root / "data" / "graph_metrics.json"

    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    analysis = compute_graph_analysis(snapshot)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(analysis, indent=2), encoding="utf-8")

    m = analysis["metrics"]
    print(
        f"Wrote {out_path} (nodes={m['node_count']}, edges={m['edge_count']}, "
        f"escalations={m['escalation_path_count']}, cycles={m['group_cycle_count']}, "
        f"chains={m['nested_group_chain_count']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
