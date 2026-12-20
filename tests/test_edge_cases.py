from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest

from access_analyzer import analyze_access
import graph_builder
from remediator import build_remediation_plan
from risk_scorer import score_tenant_risk
from rollback import apply_rollback


class EdgeCaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(__file__).resolve().parent.parent
        norm_path = self.root / "data" / "normalized_tenant.json"
        self.normalized = json.loads(norm_path.read_text(encoding="utf-8-sig"))

    def test_missing_fixture_path_raises(self) -> None:
        missing = self.root / "fixtures" / "does_not_exist.json"
        self.assertFalse(missing.exists())
        with self.assertRaises(FileNotFoundError):
            missing.read_text(encoding="utf-8-sig")

    def test_malformed_rollback_bundle_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            bad_bundle = tmp_path / "bad_bundle.json"
            target_snap = tmp_path / "target.json"

            bad_bundle.write_text("{not valid json", encoding="utf-8")
            target_snap.write_text(json.dumps(self.normalized), encoding="utf-8")

            with self.assertRaises(Exception):
                apply_rollback(bad_bundle, target_snap)

    def test_zero_remediation_at_max_threshold(self) -> None:
        metrics = graph_builder.compute_graph_analysis(self.normalized)
        analysis = analyze_access(self.normalized, seed=42)
        scores = score_tenant_risk(self.normalized, metrics, analysis)

        plan, diff, _ = build_remediation_plan(self.normalized, scores, threshold=101)
        self.assertEqual(plan["actions_count"], 0)
        self.assertEqual(diff["removed_edge_count"], 0)
        self.assertEqual(plan["total_edges_before"], plan["total_edges_after"])

    def test_cycle_detection_on_synthetic_graph(self) -> None:
        cyclic_snapshot = copy.deepcopy(self.normalized)
        cyclic_snapshot["nodes"] = [
            {"id": "user:alice", "kind": "user", "provider": "entra"},
            {"id": "group:g1", "kind": "group", "provider": "entra"},
            {"id": "group:g2", "kind": "group", "provider": "entra"},
            {"id": "role:admin", "kind": "role", "provider": "aws"},
        ]
        cyclic_snapshot["edges"] = [
            {"source_id": "user:alice", "target_id": "group:g1", "edge_type": "member_of"},
            {"source_id": "group:g1", "target_id": "group:g2", "edge_type": "member_of"},
            {"source_id": "group:g2", "target_id": "group:g1", "edge_type": "member_of"},
            {"source_id": "group:g2", "target_id": "role:admin", "edge_type": "has_role"},
        ]

        graph = graph_builder.build_entitlement_graph(cyclic_snapshot)
        self.assertEqual(graph.number_of_nodes(), 4)
        self.assertEqual(graph.number_of_edges(), 4)

        metrics = graph_builder.compute_graph_analysis(cyclic_snapshot)
        summary = metrics.get("summary", {})
        self.assertGreaterEqual(
            summary.get("cycle_count", len(metrics.get("group_cycles", []))), 1
        )


if __name__ == "__main__":
    unittest.main()
