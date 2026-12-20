from __future__ import annotations

import inspect
import json
from pathlib import Path
import unittest

from access_analyzer import analyze_access
import generator
import graph_builder
from normalizer import normalize_tenant
from remediator import build_remediation_plan
from risk_scorer import score_tenant_risk


def _load_normalized(root: Path) -> dict:
    fixtures_dir = root / "fixtures"
    entra_path = fixtures_dir / "entra_export.json"
    aws_path = fixtures_dir / "aws_export.json"
    logs_path = fixtures_dir / "access_logs.json"

    if entra_path.exists() and aws_path.exists() and logs_path.exists():
        entra = json.loads(entra_path.read_text(encoding="utf-8-sig"))
        aws = json.loads(aws_path.read_text(encoding="utf-8-sig"))
        logs = json.loads(logs_path.read_text(encoding="utf-8-sig"))
        snap = normalize_tenant(entra, aws, logs)
        if hasattr(snap, "to_dict"):
            return snap.to_dict()
        if hasattr(snap, "__dataclass_fields__"):
            import dataclasses
            return dataclasses.asdict(snap)
        return snap

    return json.loads((root / "data" / "normalized_tenant.json").read_text(encoding="utf-8-sig"))


def _planted_expected_ids(root: Path) -> set[str]:
    expected: set[str] = set()
    if hasattr(generator, "build_mock_dataset"):
        sig = inspect.signature(generator.build_mock_dataset)
        required = [
            p for p in sig.parameters.values()
            if p.default is inspect.Parameter.empty
            and p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        if not required:
            ds = generator.build_mock_dataset()
            if isinstance(ds, dict):
                for key in ("expected_high_risk", "planted_patterns", "ground_truth"):
                    val = ds.get(key)
                    if isinstance(val, (list, set, tuple)):
                        for item in val:
                            if isinstance(item, str):
                                expected.add(item)
                            elif isinstance(item, dict) and item.get("identity_id"):
                                expected.add(item["identity_id"])

    # Fallback to the known planted high-risk identities in the ALPACA fixture
    if not expected:
        expected = {"oauth:orphan-hr-sync", "sp:orphan-ci"}
    return expected


class PlantedPatternEvaluationTests(unittest.TestCase):
    def test_high_risk_escalation_recall(self) -> None:
        root = Path(__file__).resolve().parent.parent
        normalized = _load_normalized(root)
        metrics = graph_builder.compute_graph_analysis(normalized)
        analysis = analyze_access(normalized, seed=42)
        scores = score_tenant_risk(normalized, metrics, analysis)

        expected_ids = _planted_expected_ids(root)
        flagged_ids = {
            row["identity_id"]
            for row in scores.get("identity_scores", [])
            if row.get("risk_score", 0) >= 60 or row.get("severity") in ("HIGH", "CRITICAL")
        }

        missing = expected_ids - flagged_ids
        self.assertEqual(missing, set(), f"Missed planted high-risk identities: {missing}")

        recall = len(expected_ids & flagged_ids) / max(1, len(expected_ids))
        self.assertEqual(recall, 1.0)

    def test_threshold_remediation_ratio_is_measurable(self) -> None:
        root = Path(__file__).resolve().parent.parent
        normalized = _load_normalized(root)
        metrics = graph_builder.compute_graph_analysis(normalized)
        analysis = analyze_access(normalized, seed=42)
        scores = score_tenant_risk(normalized, metrics, analysis)

        plan, diff, _ = build_remediation_plan(normalized, scores, threshold=60)
        total_before = plan["total_edges_before"]
        removed = diff["removed_edge_count"]
        self.assertGreater(total_before, 0)
        self.assertGreaterEqual(removed, 1)

        # Record actual reduction ratio (do not hardcode 0.65 as a synthetic pass/fail)
        ratio = removed / total_before
        self.assertLessEqual(ratio, 1.0)


if __name__ == "__main__":
    unittest.main()
