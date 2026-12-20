from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from graph_builder import IDENTITY_TYPES, build_entitlement_graph


def _severity(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def score_tenant_risk(
    snapshot: dict[str, Any],
    graph_metrics: dict[str, Any],
    access_analysis: dict[str, Any],
) -> dict[str, Any]:
    graph = build_entitlement_graph(snapshot)

    escalation_sources: dict[str, list[dict[str, Any]]] = {}
    for esc in graph_metrics.get("escalation_paths", []):
        escalation_sources.setdefault(esc["source_id"], []).append(esc)

    comm = access_analysis.get("community_detection", {})
    id_to_cluster: dict[str, int] = comm.get("identity_to_cluster", {})

    outlier_pairs: set[tuple[str, str]] = set()
    for item in comm.get("outlier_permissions", []):
        perm_id = item["permission_id"]
        for holder in item.get("holders", []):
            outlier_pairs.add((holder, perm_id))

    fca = access_analysis.get("formal_concept_analysis", {})
    subsumed_roles: dict[str, str] = {
        r["subsumed_role"]: r["subsumed_by_role"]
        for r in fca.get("redundant_roles", [])
    }

    effective_perms: dict[str, set[str]] = {
        k: set(v) for k, v in access_analysis.get("effective_permissions", {}).items()
    }

    # --- 1. Identity scores ---
    identity_scores: list[dict[str, Any]] = []
    identities = sorted(
        nid for nid, attrs in graph.nodes(data=True) if attrs.get("node_type") in IDENTITY_TYPES
    )

    for ident in identities:
        attrs = graph.nodes[ident]
        node_type = attrs.get("node_type", "")
        usage_90d = int(attrs.get("usage_count_90d", 0))
        is_priv = bool(attrs.get("is_privileged", False))
        owner_active = bool(attrs.get("owner_active", True))

        score = 0
        reasons: list[str] = []

        if is_priv and usage_90d == 0:
            score += 35
            reasons.append("dormant_admin")

        if node_type in {"ServicePrincipal", "OAuthApp"} and not owner_active:
            score += 35
            reasons.append("orphaned_identity")

        ident_outliers = sorted(p for (h, p) in outlier_pairs if h == ident)
        if ident_outliers:
            score += 15
            reasons.append("outlier_creep")

        esc_list = escalation_sources.get(ident, [])
        if esc_list:
            score += 30
            reasons.append("escalation_path")

        assigned_roles = [
            dst
            for _, dst, ed in graph.out_edges(ident, data=True)
            if ed.get("edge_type") == "ASSIGNED_ROLE"
        ]
        redundant_hits = [r for r in assigned_roles if r in subsumed_roles]
        if redundant_hits:
            score += 10
            reasons.append("redundant_role_overlap")

        final_score = min(100, score)
        identity_scores.append(
            {
                "identity_id": ident,
                "node_type": node_type,
                "cluster_id": id_to_cluster.get(ident),
                "usage_count_90d": usage_90d,
                "owner_active": owner_active,
                "risk_score": final_score,
                "severity": _severity(final_score),
                "reasons": reasons,
                "outlier_permissions": ident_outliers,
                "escalation_targets": sorted({e["target_id"] for e in esc_list}),
                "effective_permission_count": len(effective_perms.get(ident, set())),
            }
        )

    # --- 2. Entitlement edge scores ---
    edge_scores: list[dict[str, Any]] = []
    for u, v, edata in sorted(graph.edges(data=True)):
        edge_type = edata.get("edge_type", "")
        conds = edata.get("conditions", {})
        edge_usage = int(conds.get("usage_count_90d", graph.nodes[u].get("usage_count_90d", 0)))

        u_attrs = graph.nodes[u]
        v_attrs = graph.nodes[v]

        score = 0
        reasons: list[str] = []

        if (v_attrs.get("is_privileged") or u_attrs.get("is_privileged")) and edge_usage == 0:
            score += 35
            reasons.append("dormant_admin")

        if u_attrs.get("node_type") in {"ServicePrincipal", "OAuthApp"} and not u_attrs.get("owner_active", True):
            score += 35
            reasons.append("orphaned_identity")

        if (u, v) in outlier_pairs:
            score += 20
            reasons.append("outlier_creep")

        if edge_type == "CAN_ASSUME" or (
            u in escalation_sources
            and any(v in e["shortest_path"] for e in escalation_sources[u])
        ):
            score += 30
            reasons.append("escalation_path")

        if u in subsumed_roles or v in subsumed_roles:
            score += 15
            reasons.append("redundant_role_overlap")

        active_verified = edge_usage > 0 and bool(u_attrs.get("owner_active", True))
        final_score = min(100, score)

        edge_scores.append(
            {
                "source_id": u,
                "target_id": v,
                "edge_type": edge_type,
                "source_provider": edata.get("source_provider", ""),
                "usage_count_90d": edge_usage,
                "active_verified": active_verified,
                "risk_score": final_score,
                "severity": _severity(final_score),
                "reasons": reasons,
            }
        )

    identity_scores.sort(key=lambda x: (-x["risk_score"], x["identity_id"]))
    edge_scores.sort(key=lambda x: (-x["risk_score"], x["source_id"], x["target_id"]))

    return {
        "tenant_id": snapshot.get("tenant_id", ""),
        "exported_at": snapshot.get("exported_at", ""),
        "summary": {
            "identities_scored": len(identity_scores),
            "high_risk_identities": sum(1 for i in identity_scores if i["risk_score"] >= 60),
            "edges_scored": len(edge_scores),
            "high_risk_edges": sum(1 for e in edge_scores if e["risk_score"] >= 60),
        },
        "identity_scores": identity_scores,
        "edge_scores": edge_scores,
    }


def main() -> int:
    root = Path(__file__).resolve().parent
    snapshot = json.loads((root / "data" / "normalized_tenant.json").read_text(encoding="utf-8"))
    graph_metrics = json.loads((root / "data" / "graph_metrics.json").read_text(encoding="utf-8"))
    access_analysis = json.loads((root / "data" / "access_analysis.json").read_text(encoding="utf-8"))

    result = score_tenant_risk(snapshot, graph_metrics, access_analysis)
    out_path = root / "data" / "risk_scores.json"
    out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")

    s = result["summary"]
    print(
        f"Wrote {out_path} (identities={s['identities_scored']}, "
        f"high_risk_identities={s['high_risk_identities']}, "
        f"edges={s['edges_scored']}, high_risk_edges={s['high_risk_edges']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
