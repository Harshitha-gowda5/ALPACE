from __future__ import annotations

import argparse
import json
from pathlib import Path

from access_analyzer import analyze_access
import graph_builder
from remediator import build_remediation_plan
from risk_scorer import score_tenant_risk


def main() -> None:
    parser = argparse.ArgumentParser(description="ALPACE live demo & summary runner")
    parser.add_argument("--threshold", type=int, default=60, help="Risk threshold for remediation")
    parser.add_argument("--seed", type=int, default=42, help="Seed for community clustering")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent
    norm_path = root / "data" / "normalized_tenant.json"
    normalized = json.loads(norm_path.read_text(encoding="utf-8-sig"))

    graph = graph_builder.build_entitlement_graph(normalized)
    metrics = graph_builder.compute_graph_analysis(normalized)
    analysis = analyze_access(normalized, seed=args.seed)
    scores = score_tenant_risk(normalized, metrics, analysis)
    plan, diff, _ = build_remediation_plan(normalized, scores, threshold=args.threshold)

    summary = metrics.get("summary", {})
    print("=== ALPACE Pipeline Summary ===")
    print(f"Tenant:             {normalized.get('tenant_id', 'unknown')}")
    print(f"Nodes / Edges:      {graph.number_of_nodes()} / {graph.number_of_edges()}")
    print(f"Cycles detected:    {summary.get('cycle_count', len(metrics.get('group_cycles', [])))}")
    print(f"Escalation paths:   {summary.get('escalation_path_count', len(metrics.get('escalation_paths', [])))}")
    print(f"Clusters / FCA:     {analysis['community_detection']['cluster_count']} / {analysis['formal_concept_analysis']['formal_concept_count']}")
    print(f"High-risk idents:   {scores['summary']['high_risk_identities']}")
    print(f"Threshold ({args.threshold}):    {diff['removed_edge_count']} edge(s) queued for removal")
    print(f"Edges before/after: {plan['total_edges_before']} -> {plan['total_edges_after']}")


if __name__ == "__main__":
    main()
