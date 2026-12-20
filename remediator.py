from __future__ import annotations

import copy
import datetime as dt
import json
from pathlib import Path
from typing import Any


def build_remediation_plan(
    snapshot: dict[str, Any],
    risk_scores: dict[str, Any],
    threshold: int = 60,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Generate remediation plan, dry-run diff, and restored snapshot."""
    edges = list(snapshot.get("edges", []))
    edge_scores_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    for e in risk_scores.get("edge_scores", []):
        key = (e["source_id"], e["target_id"], e["edge_type"])
        edge_scores_by_key[key] = e

    actions: list[dict[str, Any]] = []
    kept_edges: list[dict[str, Any]] = []
    removed_edges: list[dict[str, Any]] = []

    for edge in edges:
        src = edge["source_id"]
        dst = edge["target_id"]
        etype = edge["edge_type"]
        scored = edge_scores_by_key.get((src, dst, etype), {})
        score = int(scored.get("risk_score", 0))
        active_verified = bool(scored.get("active_verified", False))
        reasons = list(scored.get("reasons", []))

        # Never auto-revoke an active verified edge unless it is an escalation/orphan edge
        is_critical_override = any(
            r in reasons for r in ("orphaned_identity", "escalation_path")
        )
        should_remediate = score >= threshold and (
            not active_verified or is_critical_override
        )

        if should_remediate:
            action_type = (
                "QUARANTINE_IDENTITY_EDGE"
                if "orphaned_identity" in reasons
                else "REVOKE_ENTITLEMENT_EDGE"
            )
            action = {
                "action_id": f"rem-{len(actions) + 1:03d}",
                "action_type": action_type,
                "source_id": src,
                "target_id": dst,
                "edge_type": etype,
                "risk_score": score,
                "severity": scored.get("severity", "HIGH"),
                "reasons": reasons,
                "before_edge": copy.deepcopy(edge),
                "after_edge": None,
            }
            actions.append(action)
            removed_edges.append(edge)
        else:
            kept_edges.append(edge)

    post_snapshot = copy.deepcopy(snapshot)
    post_snapshot["edges"] = kept_edges

    plan = {
        "tenant_id": snapshot.get("tenant_id", ""),
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "risk_threshold": threshold,
        "total_edges_before": len(edges),
        "total_edges_after": len(kept_edges),
        "actions_count": len(actions),
        "actions": actions,
    }

    dry_run_diff = {
        "tenant_id": snapshot.get("tenant_id", ""),
        "removed_edge_count": len(removed_edges),
        "removed_edges": [
            {
                "source_id": e["source_id"],
                "target_id": e["target_id"],
                "edge_type": e["edge_type"],
                "source_provider": e.get("source_provider", ""),
            }
            for e in removed_edges
        ],
        "retained_edge_count": len(kept_edges),
    }

    rollback_payload = {
        "tenant_id": snapshot.get("tenant_id", ""),
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "restored_edges": [a["before_edge"] for a in actions],
        "pre_remediation_snapshot": snapshot,
    }

    return plan, dry_run_diff, rollback_payload


def append_audit_event(audit_path: Path, event: dict[str, Any]) -> None:
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    with audit_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(event) + "\n")


def main() -> int:
    root = Path(__file__).resolve().parent
    snapshot = json.loads(
        (root / "data" / "normalized_tenant.json").read_text(encoding="utf-8")
    )
    risk_scores = json.loads(
        (root / "data" / "risk_scores.json").read_text(encoding="utf-8")
    )

    plan, diff, rollback_payload = build_remediation_plan(
        snapshot, risk_scores, threshold=60
    )

    data_dir = root / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "remediation_plan.json").write_text(
        json.dumps(plan, indent=2), encoding="utf-8"
    )
    (data_dir / "dry_run_diff.json").write_text(
        json.dumps(diff, indent=2), encoding="utf-8"
    )
    (data_dir / "rollback_bundle.json").write_text(
        json.dumps(rollback_payload, indent=2), encoding="utf-8"
    )

    # Also apply dry-run post-remediation snapshot to a dedicated artifact so normalized_tenant.json stays intact
    post_snap = copy.deepcopy(snapshot)
    removed_keys = {
        (a["source_id"], a["target_id"], a["edge_type"]) for a in plan["actions"]
    }
    post_snap["edges"] = [
        e
        for e in snapshot.get("edges", [])
        if (e["source_id"], e["target_id"], e["edge_type"]) not in removed_keys
    ]
    (data_dir / "post_remediation_tenant.json").write_text(
        json.dumps(post_snap, indent=2), encoding="utf-8"
    )

    append_audit_event(
        root / "audit" / "audit.jsonl",
        {
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
            "step": "step_7_remediation_dry_run",
            "tenant_id": snapshot.get("tenant_id", ""),
            "threshold": 60,
            "actions_count": plan["actions_count"],
            "removed_edge_count": diff["removed_edge_count"],
        },
    )

    print(
        f"Wrote remediation artifacts (actions={plan['actions_count']}, "
        f"removed={diff['removed_edge_count']}, retained={diff['retained_edge_count']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
