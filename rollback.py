from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any


def apply_rollback(bundle_path: Path, target_snapshot_path: Path) -> dict[str, Any]:
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    restored_snapshot = bundle.get("pre_remediation_snapshot")
    if not isinstance(restored_snapshot, dict):
        raise ValueError("Invalid rollback bundle: missing pre_remediation_snapshot")

    target_snapshot_path.write_text(
        json.dumps(restored_snapshot, indent=2), encoding="utf-8"
    )
    return restored_snapshot


def main() -> int:
    root = Path(__file__).resolve().parent
    bundle_path = root / "data" / "rollback_bundle.json"
    target_path = root / "data" / "post_remediation_tenant.json"

    restored = apply_rollback(bundle_path, target_path)

    audit_path = root / "audit" / "audit.jsonl"
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    with audit_path.open("a", encoding="utf-8") as fh:
        fh.write(
            json.dumps(
                {
                    "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "step": "step_7_rollback",
                    "tenant_id": restored.get("tenant_id", ""),
                    "restored_edges": len(restored.get("edges", [])),
                }
            )
            + "\n"
        )

    print(
        f"Rolled back {target_path} (edges={len(restored.get('edges', []))})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
