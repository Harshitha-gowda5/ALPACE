from __future__ import annotations

from collections import deque
import json
from pathlib import Path
from typing import Any

import networkx as nx
from networkx.algorithms.community import louvain_communities

from graph_builder import IDENTITY_TYPES, TRAVERSAL_EDGE_TYPES, build_entitlement_graph


def compute_effective_permissions(
    graph: nx.DiGraph,
) -> dict[str, set[str]]:
    """Cycle-safe BFS from every identity to all reachable Permission nodes."""
    identities = sorted(
        nid
        for nid, attrs in graph.nodes(data=True)
        if attrs.get("node_type") in IDENTITY_TYPES
    )
    effective: dict[str, set[str]] = {}

    for ident in identities:
        perms: set[str] = set()
        queue: deque[str] = deque([ident])
        visited: set[str] = {ident}

        while queue:
            curr = queue.popleft()
            attrs = graph.nodes.get(curr, {})
            if curr != ident and attrs.get("node_type") == "Permission":
                perms.add(curr)

            for _, nxt, data in graph.out_edges(curr, data=True):
                if data.get("edge_type") not in TRAVERSAL_EDGE_TYPES:
                    continue
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)

        effective[ident] = perms

    return effective


def run_community_detection(
    graph: nx.DiGraph,
    effective_perms: dict[str, set[str]],
    seed: int = 42,
) -> dict[str, Any]:
    """Project identities by shared permissions + graph proximity and run Louvain."""
    identities = sorted(effective_perms.keys())
    proj = nx.Graph()
    for ident in identities:
        proj.add_node(ident)

    # Weighted bipartite/permission overlap projection
    for i, u in enumerate(identities):
        for v in identities[i + 1 :]:
            shared = len(effective_perms[u] & effective_perms[v])
            if shared > 0:
                proj.add_edge(u, v, weight=float(shared))

    # Add light structural edges for identities sharing a direct group/role neighbor
    for ident in identities:
        neighbors = set(graph.successors(ident))
        for other in identities:
            if ident >= other:
                continue
            overlap = len(neighbors & set(graph.successors(other)))
            if overlap > 0:
                if proj.has_edge(ident, other):
                    proj[ident][other]["weight"] += 0.25 * overlap
                else:
                    proj.add_edge(ident, other, weight=0.25 * overlap)

    communities = louvain_communities(proj, weight="weight", seed=seed)
    sorted_comms = [sorted(c) for c in communities]
    sorted_comms.sort(key=lambda c: (-len(c), c[0]))

    identity_to_cluster: dict[str, int] = {}
    cluster_permission_counts: list[dict[str, Any]] = []

    for idx, members in enumerate(sorted_comms):
        for m in members:
            identity_to_cluster[m] = idx

        perm_freq: dict[str, int] = {}
        for m in members:
            for p in effective_perms.get(m, set()):
                perm_freq[p] = perm_freq.get(p, 0) + 1

        cluster_permission_counts.append(
            {
                "cluster_id": idx,
                "members": members,
                "permission_frequency": dict(sorted(perm_freq.items())),
            }
        )

    # Flag outlier permissions held by <50% of a cluster (when cluster has >=2 members)
    outliers: list[dict[str, Any]] = []
    for info in cluster_permission_counts:
        cid = info["cluster_id"]
        members = info["members"]
        if len(members) < 2:
            continue
        threshold = len(members) / 2.0
        for perm, count in info["permission_frequency"].items():
            if count < threshold:
                holders = [m for m in members if perm in effective_perms.get(m, set())]
                outliers.append(
                    {
                        "cluster_id": cid,
                        "permission_id": perm,
                        "holders": holders,
                        "holder_count": count,
                        "cluster_size": len(members),
                    }
                )

    return {
        "seed": seed,
        "cluster_count": len(sorted_comms),
        "identity_to_cluster": identity_to_cluster,
        "clusters": cluster_permission_counts,
        "outlier_permissions": outliers,
    }


def build_incidence_and_fca(
    effective_perms: dict[str, set[str]],
    graph: nx.DiGraph,
) -> dict[str, Any]:
    """Build binary (Identities x Permissions) matrix and extract formal concepts."""
    objects = sorted(effective_perms.keys())
    attributes = sorted(
        {p for perms in effective_perms.values() for p in perms}
    )

    # Keep prefixed IDs disjoint in the binary incidence matrix
    matrix: dict[str, dict[str, int]] = {}
    for obj in objects:
        obj_perms = effective_perms[obj]
        matrix[obj] = {attr: (1 if attr in obj_perms else 0) for attr in attributes}

    def prime_objects(attrs: set[str]) -> set[str]:
        if not attrs:
            return set(objects)
        return {o for o in objects if attrs.issubset(effective_perms[o])}

    def prime_attrs(objs: set[str]) -> set[str]:
        if not objs:
            return set(attributes)
        return set.intersection(*(effective_perms[o] for o in objs))

    # Generate closed intents via Next-Closure-style subset enumeration over observed intents
    candidate_intents: set[frozenset[str]] = {frozenset()}
    for perms in effective_perms.values():
        candidate_intents.add(frozenset(perms))

    # Pairwise intersections capture exact overlapping permission bundles
    obj_list = list(objects)
    for i in range(len(obj_list)):
        for j in range(i + 1, len(obj_list)):
            inter = effective_perms[obj_list[i]] & effective_perms[obj_list[j]]
            if inter:
                candidate_intents.add(frozenset(inter))

    closed_concepts: list[tuple[frozenset[str], frozenset[str]]] = []
    seen_intents: set[frozenset[str]] = set()

    for intent in sorted(candidate_intents, key=lambda s: (len(s), sorted(s))):
        extent = frozenset(prime_objects(set(intent)))
        closed_intent = frozenset(prime_attrs(set(extent))) if extent else frozenset(attributes)
        if closed_intent not in seen_intents:
            seen_intents.add(closed_intent)
            closed_concepts.append((extent, closed_intent))

    concepts_payload = [
        {
            "concept_id": f"c{idx}",
            "extent": sorted(extent),
            "intent": sorted(intent),
        }
        for idx, (extent, intent) in enumerate(closed_concepts)
    ]

    # Map each Role to its granted permissions and detect redundant/subsumed roles
    role_perms: dict[str, set[str]] = {}
    for nid, attrs in graph.nodes(data=True):
        if attrs.get("node_type") == "Role":
            granted = {
                dst
                for _, dst, edata in graph.out_edges(nid, data=True)
                if edata.get("edge_type") == "GRANTS_PERMISSION"
            }
            role_perms[nid] = granted

    redundant_roles: list[dict[str, Any]] = []
    roles_sorted = sorted(role_perms.keys())
    for r_sub in roles_sorted:
        sub_perms = role_perms[r_sub]
        if not sub_perms:
            continue
        for r_sup in roles_sorted:
            if r_sub == r_sup:
                continue
            sup_perms = role_perms[r_sup]
            if sub_perms.issubset(sup_perms) and sub_perms != sup_perms:
                redundant_roles.append(
                    {
                        "subsumed_role": r_sub,
                        "subsumed_by_role": r_sup,
                        "permissions": sorted(sub_perms),
                    }
                )

    # Propose consolidated least-privilege role groupings from non-empty concepts
    consolidated_proposals = [
        {
            "concept_id": c["concept_id"],
            "recommended_role_bundle": c["intent"],
            "covered_identities": c["extent"],
        }
        for c in concepts_payload
        if c["intent"] and len(c["extent"]) >= 1
    ]

    return {
        "objects": objects,
        "attributes": attributes,
        "incidence_matrix": matrix,
        "formal_concept_count": len(concepts_payload),
        "formal_concepts": concepts_payload,
        "redundant_roles": redundant_roles,
        "consolidated_role_proposals": consolidated_proposals,
    }


def analyze_access(snapshot: dict[str, Any], seed: int = 42) -> dict[str, Any]:
    graph = build_entitlement_graph(snapshot)
    effective_perms = compute_effective_permissions(graph)

    community = run_community_detection(graph, effective_perms, seed=seed)
    fca = build_incidence_and_fca(effective_perms, graph)

    return {
        "tenant_id": snapshot.get("tenant_id", ""),
        "exported_at": snapshot.get("exported_at", ""),
        "effective_permissions": {k: sorted(v) for k, v in sorted(effective_perms.items())},
        "community_detection": community,
        "formal_concept_analysis": fca,
    }


def main() -> int:
    root = Path(__file__).resolve().parent
    snapshot_path = root / "data" / "normalized_tenant.json"
    out_path = root / "data" / "access_analysis.json"

    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    result = analyze_access(snapshot, seed=42)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")

    comm = result["community_detection"]
    fca = result["formal_concept_analysis"]
    print(
        f"Wrote {out_path} (clusters={comm['cluster_count']}, "
        f"outliers={len(comm['outlier_permissions'])}, "
        f"concepts={fca['formal_concept_count']}, "
        f"redundant_roles={len(fca['redundant_roles'])})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
