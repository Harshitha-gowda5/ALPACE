from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
from typing import Any

from schema import (
    EdgeType,
    EntitlementEdge,
    EntitlementNode,
    NODE_PREFIX_MAP,
    NodeType,
    SourceProvider,
    UnifiedTenantSnapshot,
    validate_with_jsonschema_if_available,
)


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _ensure_prefix(node_id: str, node_type: NodeType) -> str:
    expected = NODE_PREFIX_MAP[node_type]
    if not isinstance(node_id, str) or not node_id.startswith(expected) or len(node_id) <= len(expected):
        raise ValueError(f"Invalid ID '{node_id}' for {node_type.value}; expected prefix '{expected}'")
    return node_id


def _index_access_logs(
    access_logs: list[dict[str, Any]],
) -> tuple[
    dict[str, tuple[str | None, int]],
    dict[tuple[str, str], tuple[str | None, int]],
]:
    """Aggregate telemetry per principal and per (principal_id, permission_id)."""
    principal_stats: dict[str, tuple[str | None, int]] = {}
    pair_stats: dict[tuple[str, str], tuple[str | None, int]] = {}

    for entry in access_logs:
        principal_id = str(entry["principal_id"])
        perm_id = str(entry["permission_id"])
        ts = entry.get("last_used_timestamp")
        count = int(entry.get("usage_count_90d", 0))
        if count < 0:
            raise ValueError(f"Negative usage_count_90d for {principal_id} -> {perm_id}")

        # Principal-level rollup
        prev_ts, prev_count = principal_stats.get(principal_id, (None, 0))
        best_ts = _max_timestamp(prev_ts, ts)
        principal_stats[principal_id] = (best_ts, prev_count + count)

        # Pair-level rollup
        key = (principal_id, perm_id)
        p_ts, p_count = pair_stats.get(key, (None, 0))
        pair_stats[key] = (_max_timestamp(p_ts, ts), p_count + count)

    return principal_stats, pair_stats


def _max_timestamp(a: str | None, b: str | None) -> str | None:
    dt_a = _parse_iso_dt(a)
    dt_b = _parse_iso_dt(b)
    if dt_a is None:
        return b
    if dt_b is None:
        return a
    return a if dt_a >= dt_b else b


def normalize_tenant(
    entra_export: dict[str, Any],
    aws_export: dict[str, Any],
    access_logs: list[dict[str, Any]],
) -> UnifiedTenantSnapshot:
    principal_stats, pair_stats = _index_access_logs(access_logs)

    nodes_by_id: dict[str, EntitlementNode] = {}
    edges_seen: set[tuple[str, str, str, str]] = set()
    edges: list[EntitlementEdge] = []

    def add_node(
        raw_id: str,
        node_type: NodeType,
        name: str,
        provider: SourceProvider,
        *,
        is_privileged: bool = False,
        is_orphaned: bool = False,
        owner_active: bool = True,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        node_id = _ensure_prefix(raw_id, node_type)
        if not name or not isinstance(name, str):
            raise ValueError(f"Missing required name for node '{node_id}'")
        ts, usage_90d = principal_stats.get(node_id, (None, 0))

        existing = nodes_by_id.get(node_id)
        if existing is not None:
            # Merge telemetry/flags if an identity appears across both Entra and AWS
            merged_ts = _max_timestamp(existing.last_used_timestamp, ts)
            merged_usage = max(existing.usage_count_90d, usage_90d)
            merged_meta = {**existing.metadata, **(metadata or {})}
            nodes_by_id[node_id] = EntitlementNode(
                id=existing.id,
                node_type=existing.node_type,
                name=existing.name,
                source_provider=existing.source_provider,
                last_used_timestamp=merged_ts,
                usage_count_90d=merged_usage,
                is_privileged=existing.is_privileged or is_privileged,
                is_orphaned=existing.is_orphaned and is_orphaned,
                owner_active=existing.owner_active and owner_active,
                metadata=merged_meta,
            )
            return

        nodes_by_id[node_id] = EntitlementNode(
            id=node_id,
            node_type=node_type,
            name=name,
            source_provider=provider,
            last_used_timestamp=ts,
            usage_count_90d=usage_90d,
            is_privileged=is_privileged,
            is_orphaned=is_orphaned,
            owner_active=owner_active,
            metadata=metadata or {},
        )

    def add_edge(
        source_id: str,
        target_id: str,
        edge_type: EdgeType,
        provider: SourceProvider,
        conditions: dict[str, Any] | None = None,
        telemetry_principal_id: str | None = None,
        telemetry_permission_id: str | None = None,
    ) -> None:
        key = (source_id, target_id, edge_type.value, provider.value)
        if key in edges_seen:
            return
        edges_seen.add(key)

        conds = dict(conditions or {})
        if telemetry_principal_id and telemetry_permission_id:
            ts, count = pair_stats.get((telemetry_principal_id, telemetry_permission_id), (None, 0))
        else:
            ts, count = principal_stats.get(source_id, (None, 0))

        conds.setdefault("last_used_timestamp", ts)
        conds.setdefault("usage_count_90d", count)

        edges.append(
            EntitlementEdge(
                source_id=source_id,
                target_id=target_id,
                edge_type=edge_type,
                source_provider=provider,
                conditions=conds,
            )
        )

    # --- Entra ID ---
    for u in entra_export.get("users", []):
        owner_active = bool(u.get("owner_active", u.get("active", True)))
        add_node(
            u["id"],
            NodeType.USER,
            u.get("upn") or u.get("display_name") or u["id"],
            SourceProvider.ENTRA,
            is_orphaned=not owner_active,
            owner_active=owner_active,
            metadata={"entra_active": bool(u.get("active", True))},
        )
    for g in entra_export.get("groups", []):
        add_node(
            g["id"],
            NodeType.GROUP,
            g.get("display_name") or g.get("name") or g["id"],
            SourceProvider.ENTRA,
            is_privileged=bool(g.get("is_privileged", False)),
        )
    for sp in entra_export.get("service_principals", []):
        owner_active = bool(sp.get("owner_active", True))
        add_node(
            sp["id"],
            NodeType.SERVICE_PRINCIPAL,
            sp.get("name") or sp["id"],
            SourceProvider.ENTRA,
            is_privileged=bool(sp.get("is_privileged", False)),
            is_orphaned=not owner_active,
            owner_active=owner_active,
        )
    for app in entra_export.get("oauth_apps", []):
        owner_active = bool(app.get("owner_active", True))
        app_id = _ensure_prefix(app["id"], NodeType.OAUTH_APP)
        add_node(
            app_id,
            NodeType.OAUTH_APP,
            app.get("name") or app_id,
            SourceProvider.ENTRA,
            is_privileged=bool(app.get("is_privileged", False)),
            is_orphaned=not owner_active,
            owner_active=owner_active,
        )
        for scope_id in app.get("scopes", []):
            perm_id = _ensure_prefix(scope_id, NodeType.PERMISSION)
            nodes_by_id.setdefault(
                perm_id,
                EntitlementNode(
                    id=perm_id,
                    node_type=NodeType.PERMISSION,
                    name=perm_id,
                    source_provider=SourceProvider.ENTRA,
                ),
            )
            add_edge(
                app_id,
                perm_id,
                EdgeType.HAS_OAUTH_SCOPE,
                SourceProvider.ENTRA,
                telemetry_principal_id=app_id,
                telemetry_permission_id=perm_id,
            )
    for r in entra_export.get("roles", []):
        add_node(
            r["id"],
            NodeType.ROLE,
            r.get("name") or r["id"],
            SourceProvider.ENTRA,
            is_privileged=bool(r.get("is_privileged", False)),
        )
    for p in entra_export.get("permissions", []):
        add_node(
            p["id"],
            NodeType.PERMISSION,
            p.get("name") or p["id"],
            SourceProvider.ENTRA,
            is_privileged=bool(p.get("is_privileged", False)),
        )
    for m in entra_export.get("memberships", []):
        add_edge(m["source_id"], m["target_id"], EdgeType.MEMBER_OF, SourceProvider.ENTRA)
    for ra in entra_export.get("role_assignments", []):
        add_edge(ra["principal_id"], ra["role_id"], EdgeType.ASSIGNED_ROLE, SourceProvider.ENTRA)
    for rp in entra_export.get("role_permissions", []):
        add_edge(rp["role_id"], rp["permission_id"], EdgeType.GRANTS_PERMISSION, SourceProvider.ENTRA)

    # --- AWS IAM Identity Center ---
    for u in aws_export.get("users", []):
        owner_active = bool(u.get("owner_active", u.get("active", True)))
        add_node(
            u["id"],
            NodeType.USER,
            u.get("user_name") or u.get("name") or u["id"],
            SourceProvider.AWS,
            is_orphaned=not owner_active,
            owner_active=owner_active,
            metadata={"aws_account_id": aws_export.get("account_id")},
        )
    for g in aws_export.get("groups", []):
        add_node(
            g["id"],
            NodeType.GROUP,
            g.get("name") or g.get("display_name") or g["id"],
            SourceProvider.AWS,
            is_privileged=bool(g.get("is_privileged", False)),
        )
    for sp in aws_export.get("service_principals", []):
        owner_active = bool(sp.get("owner_active", True))
        add_node(
            sp["id"],
            NodeType.SERVICE_PRINCIPAL,
            sp.get("name") or sp["id"],
            SourceProvider.AWS,
            is_privileged=bool(sp.get("is_privileged", False)),
            is_orphaned=not owner_active,
            owner_active=owner_active,
        )
    for r in aws_export.get("roles", []):
        add_node(
            r["id"],
            NodeType.ROLE,
            r.get("name") or r["id"],
            SourceProvider.AWS,
            is_privileged=bool(r.get("is_privileged", False)),
        )
    for p in aws_export.get("permissions", []):
        add_node(
            p["id"],
            NodeType.PERMISSION,
            p.get("name") or p["id"],
            SourceProvider.AWS,
            is_privileged=bool(p.get("is_privileged", False)),
        )
    for m in aws_export.get("memberships", []):
        add_edge(m["source_id"], m["target_id"], EdgeType.MEMBER_OF, SourceProvider.AWS)
    for ra in aws_export.get("role_assignments", []):
        add_edge(ra["principal_id"], ra["role_id"], EdgeType.ASSIGNED_ROLE, SourceProvider.AWS)
    for chain in aws_export.get("assume_role_chains", []):
        add_edge(
            chain["source_id"],
            chain["target_id"],
            EdgeType.CAN_ASSUME,
            SourceProvider.AWS,
            conditions=chain.get("conditions", {}),
        )
    for rp in aws_export.get("role_permissions", []):
        add_edge(rp["role_id"], rp["permission_id"], EdgeType.GRANTS_PERMISSION, SourceProvider.AWS)

    # Ensure any principal referenced solely in access_logs has telemetry attached to existing nodes
    tenant_id = f"{entra_export.get('tenant_id', 'entra')}+{aws_export.get('account_id', 'aws')}"
    exported_at = max(
        filter(None, [entra_export.get("exported_at"), aws_export.get("exported_at")]),
        default="2026-12-20T00:00:00Z",
    )

    snapshot = UnifiedTenantSnapshot(
        tenant_id=tenant_id,
        exported_at=exported_at,
        nodes=sorted(nodes_by_id.values(), key=lambda n: n.id),
        edges=sorted(edges, key=lambda e: (e.source_id, e.edge_type.value, e.target_id)),
    )
    snapshot.validate_graph_integrity()
    return snapshot


def run_normalization(fixtures_dir: Path, output_path: Path, schema_path: Path) -> Path:
    entra_export = json.loads((fixtures_dir / "entra_export.json").read_text(encoding="utf-8"))
    aws_export = json.loads((fixtures_dir / "aws_export.json").read_text(encoding="utf-8"))
    access_logs = json.loads((fixtures_dir / "access_logs.json").read_text(encoding="utf-8"))

    snapshot = normalize_tenant(entra_export, aws_export, access_logs)
    payload = snapshot.to_dict()

    if schema_path.exists():
        validate_with_jsonschema_if_available(payload, schema_path)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return output_path


def main() -> int:
    root = Path(__file__).resolve().parent
    out = run_normalization(
        fixtures_dir=root / "fixtures",
        output_path=root / "data" / "normalized_tenant.json",
        schema_path=root / "schemas" / "unified_tenant.schema.json",
    )
    payload = json.loads(out.read_text(encoding="utf-8"))
    print(
        f"Wrote {out} (nodes={len(payload['nodes'])}, edges={len(payload['edges'])})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
