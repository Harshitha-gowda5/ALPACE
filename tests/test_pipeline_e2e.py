from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest

from access_analyzer import analyze_access
import graph_builder
from normalizer import normalize_tenant
from remediator import build_remediation_plan
from risk_scorer import score_tenant_risk
from rollback import apply_rollback


def _unwrap_snapshot(obj: object) -> dict:
    if isinstance(obj, dict):
        if "nodes" in obj and "edges" in obj:
            return obj
        for key in ("snapshot", "tenant", "unified", "normalized"):
            if isinstance(obj.get(key), dict):
                return obj[key]
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        return _unwrap_snapshot(obj.to_dict())
    if hasattr(obj, "model_dump") and callable(obj.model_dump):
        return _unwrap_snapshot(obj.model_dump())
    if hasattr(obj, "__dataclass_fields__"):
        import dataclasses
        return _unwrap_snapshot(dataclasses.asdict(obj))
    if hasattr(obj, "__dict__"):
        d = {
            "tenant_id": getattr(obj, "tenant_id", None),
            "nodes": getattr(obj, "nodes", None),
            "edges": getattr(obj, "edges", None),
        }
        if d["nodes"] is not None and d["edges"] is not None:
            out = dict(vars(obj))
            out["nodes"] = [
                n.to_dict() if hasattr(n, "to_dict") else (vars(n) if hasattr(n, "__dict__") else n)
                for n in d["nodes"]
            ]
            out["edges"] = [
                e.to_dict() if hasattr(e, "to_dict") else (vars(e) if hasattr(e, "__dict__") else e)
                for e in d["edges"]
            ]
            return out
    if isinstance(obj, (list, tuple)) and obj and isinstance(obj[0], dict):
        return obj[0]
    raise AssertionError(f"Expected snapshot dict, got {type(obj).__name__}")


def _validate_snapshot(snapshot: dict, root: Path) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if not isinstance(snapshot, dict):
        return False, [f"Snapshot must be a dict, got {type(snapshot).__name__}"]

    for req in ("tenant_id", "nodes", "edges"):
        if req not in snapshot:
            errors.append(f"Missing required key: {req}")

    schema_path = root / "schemas" / "unified_tenant.schema.json"
    if schema_path.exists():
        spec = json.loads(schema_path.read_text(encoding="utf-8-sig"))
        for req in spec.get("required", []):
            if req not in snapshot:
                errors.append(f"Missing schema required key: {req}")

    nodes = snapshot.get("nodes", [])
    edges = snapshot.get("edges", [])
    if not isinstance(nodes, list) or not nodes:
        errors.append("nodes must be a non-empty list")
    if not isinstance(edges, list) or not edges:
        errors.append("edges must be a non-empty list")

    node_ids = {n.get("id") for n in nodes if isinstance(n, dict) and n.get("id")}
    for edge in edges:
        if not isinstance(edge, dict):
            errors.append("Edge must be a dict")
            continue
        if edge.get("source_id") not in node_ids:
            errors.append(f"Edge source_id not in nodes: {edge.get('source_id')}")
        if edge.get("target_id") not in node_ids:
            errors.append(f"Edge target_id not in nodes: {edge.get('target_id')}")

    return len(errors) == 0, errors


class PipelineEndToEndTests(unittest.TestCase):
    def test_end_to_end_pipeline_and_rollback(self) -> None:
        root = Path(__file__).resolve().parent.parent
        fixtures_dir = root / "fixtures"
        entra_path = fixtures_dir / "entra_export.json"
        aws_path = fixtures_dir / "aws_export.json"
        logs_path = fixtures_dir / "access_logs.json"

        if entra_path.exists() and aws_path.exists() and logs_path.exists():
            entra_data = json.loads(entra_path.read_text(encoding="utf-8-sig"))
            aws_data = json.loads(aws_path.read_text(encoding="utf-8-sig"))
            logs_data = json.loads(logs_path.read_text(encoding="utf-8-sig"))
            raw_norm = normalize_tenant(entra_data, aws_data, logs_data)
            normalized = _unwrap_snapshot(raw_norm)
        else:
            norm_path = root / "data" / "normalized_tenant.json"
            self.assertTrue(norm_path.exists(), f"Missing {norm_path}")
            normalized = _unwrap_snapshot(
                json.loads(norm_path.read_text(encoding="utf-8-sig"))
            )

        ok_norm, errors_norm = _validate_snapshot(normalized, root)
        self.assertTrue(ok_norm, f"Normalized schema failed: {errors_norm}")

        graph = graph_builder.build_entitlement_graph(normalized)
        if hasattr(graph_builder, "compute_graph_analysis"):
            metrics = graph_builder.compute_graph_analysis(normalized)
        else:
            metrics = json.loads(
                (root / "data" / "graph_metrics.json").read_text(encoding="utf-8-sig")
            )
        summary = metrics.get("summary", {})
        self.assertGreater(summary.get("node_count", graph.number_of_nodes()), 0)
        self.assertGreater(summary.get("edge_count", graph.number_of_edges()), 0)

        analysis = analyze_access(normalized, seed=42)
        self.assertGreater(analysis["community_detection"]["cluster_count"], 0)
        self.assertGreater(analysis["formal_concept_analysis"]["formal_concept_count"], 0)

        scores = score_tenant_risk(normalized, metrics, analysis)
        self.assertEqual(scores["summary"]["edges_scored"], len(normalized["edges"]))
        self.assertGreaterEqual(scores["summary"]["high_risk_identities"], 1)

        plan, diff, rollback_payload = build_remediation_plan(normalized, scores, threshold=60)
        self.assertEqual(plan["actions_count"], diff["removed_edge_count"])
        self.assertEqual(
            plan["total_edges_before"],
            plan["total_edges_after"] + diff["removed_edge_count"],
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            bundle_path = tmp_path / "rollback_bundle.json"
            target_path = tmp_path / "post_remediation_tenant.json"

            post_snap = copy.deepcopy(normalized)
            removed_keys = {
                (a["source_id"], a["target_id"], a["edge_type"]) for a in plan["actions"]
            }
            post_snap["edges"] = [
                e
                for e in normalized["edges"]
                if (e["source_id"], e["target_id"], e["edge_type"]) not in removed_keys
            ]
            target_path.write_text(json.dumps(post_snap), encoding="utf-8")
            bundle_path.write_text(json.dumps(rollback_payload), encoding="utf-8")

            restored = apply_rollback(bundle_path, target_path)
            self.assertEqual(restored["edges"], normalized["edges"])


if __name__ == "__main__":
    unittest.main()
