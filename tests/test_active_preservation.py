from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest

from access_analyzer import analyze_access
import graph_builder
from remediator import build_remediation_plan
from risk_scorer import score_tenant_risk


class ActiveAccessPreservationTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(__file__).resolve().parent.parent
        self.normalized = json.loads(
            (root / "data" / "normalized_tenant.json").read_text(encoding="utf-8-sig")
        )

    def test_verified_active_identities_not_quarantined(self) -> None:
        metrics = graph_builder.compute_graph_analysis(self.normalized)
        analysis = analyze_access(self.normalized, seed=42)
        scores = score_tenant_risk(self.normalized, metrics, analysis)
        plan, _, _ = build_remediation_plan(self.normalized, scores, threshold=60)

        active_ids = {
            row["identity_id"]
            for row in scores.get("identity_scores", [])
            if row.get("owner_active") is True and row.get("usage_count_90d", 0) > 0
        }
        self.assertGreater(len(active_ids), 0, "Expected at least one active identity in fixture")

        quarantined_sources = {
            a.get("source_id")
            for a in plan.get("actions", [])
            if a.get("action_type") == "QUARANTINE_IDENTITY_EDGE"
        }

        disrupted = active_ids & quarantined_sources
        self.assertEqual(disrupted, set(), f"Active identities were quarantined: {disrupted}")

    def test_multi_seed_stability_on_active_preservation(self) -> None:
        metrics = graph_builder.compute_graph_analysis(self.normalized)

        for seed in (1, 42, 99):
            snap = copy.deepcopy(self.normalized)
            analysis = analyze_access(snap, seed=seed)
            scores = score_tenant_risk(snap, metrics, analysis)
            plan, _, _ = build_remediation_plan(snap, scores, threshold=60)

            active_ids = {
                row["identity_id"]
                for row in scores.get("identity_scores", [])
                if row.get("owner_active") is True and row.get("usage_count_90d", 0) > 0
            }
            quarantined_sources = {a.get("source_id") for a in plan.get("actions", [])}
            self.assertEqual(active_ids & quarantined_sources, set(), f"Disruption at seed={seed}")


if __name__ == "__main__":
    unittest.main()
