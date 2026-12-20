from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import json
from pathlib import Path
from typing import Any


class NodeType(str, Enum):
    USER = "User"
    GROUP = "Group"
    SERVICE_PRINCIPAL = "ServicePrincipal"
    OAUTH_APP = "OAuthApp"
    ROLE = "Role"
    PERMISSION = "Permission"


class EdgeType(str, Enum):
    MEMBER_OF = "MEMBER_OF"
    ASSIGNED_ROLE = "ASSIGNED_ROLE"
    GRANTS_PERMISSION = "GRANTS_PERMISSION"
    CAN_ASSUME = "CAN_ASSUME"
    HAS_OAUTH_SCOPE = "HAS_OAUTH_SCOPE"


class SourceProvider(str, Enum):
    ENTRA = "entra"
    AWS = "aws"


NODE_PREFIX_MAP: dict[NodeType, str] = {
    NodeType.USER: "user:",
    NodeType.GROUP: "group:",
    NodeType.SERVICE_PRINCIPAL: "sp:",
    NodeType.OAUTH_APP: "oauth:",
    NodeType.ROLE: "role:",
    NodeType.PERMISSION: "perm:",
}


@dataclass(frozen=True)
class EntitlementNode:
    id: str
    node_type: NodeType
    name: str
    source_provider: SourceProvider
    last_used_timestamp: str | None = None
    usage_count_90d: int = 0
    is_privileged: bool = False
    is_orphaned: bool = False
    owner_active: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        expected_prefix = NODE_PREFIX_MAP[self.node_type]
        if not self.id.startswith(expected_prefix) or len(self.id) <= len(expected_prefix):
            raise ValueError(
                f"Node id '{self.id}' must start with '{expected_prefix}' for type {self.node_type.value}"
            )
        if self.usage_count_90d < 0:
            raise ValueError("usage_count_90d must be >= 0")
        if self.last_used_timestamp is not None:
            datetime.fromisoformat(self.last_used_timestamp.replace("Z", "+00:00"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "node_type": self.node_type.value,
            "name": self.name,
            "source_provider": self.source_provider.value,
            "last_used_timestamp": self.last_used_timestamp,
            "usage_count_90d": self.usage_count_90d,
            "is_privileged": self.is_privileged,
            "is_orphaned": self.is_orphaned,
            "owner_active": self.owner_active,
            "metadata": self.metadata,
        }


@dataclass(frozen=True)
class EntitlementEdge:
    source_id: str
    target_id: str
    edge_type: EdgeType
    source_provider: SourceProvider
    conditions: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "target_id": self.target_id,
            "edge_type": self.edge_type.value,
            "source_provider": self.source_provider.value,
            "conditions": self.conditions,
        }


@dataclass
class UnifiedTenantSnapshot:
    tenant_id: str
    exported_at: str
    nodes: list[EntitlementNode]
    edges: list[EntitlementEdge]

    def validate_graph_integrity(self) -> None:
        node_index = {n.id: n for n in self.nodes}
        if len(node_index) != len(self.nodes):
            raise ValueError("Duplicate node IDs detected in snapshot")

        for edge in self.edges:
            if edge.source_id not in node_index or edge.target_id not in node_index:
                raise ValueError(
                    f"Dangling edge {edge.edge_type.value}: {edge.source_id} -> {edge.target_id}"
                )
            src = node_index[edge.source_id]
            dst = node_index[edge.target_id]
            _validate_edge_endpoints(src.node_type, dst.node_type, edge.edge_type)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "exported_at": self.exported_at,
            "nodes": [n.to_dict() for n in self.nodes],
            "edges": [e.to_dict() for e in self.edges],
        }


def _validate_edge_endpoints(src: NodeType, dst: NodeType, edge_type: EdgeType) -> None:
    allowed: dict[EdgeType, set[tuple[NodeType, NodeType]]] = {
        EdgeType.MEMBER_OF: {
            (NodeType.USER, NodeType.GROUP),
            (NodeType.GROUP, NodeType.GROUP),
            (NodeType.SERVICE_PRINCIPAL, NodeType.GROUP),
        },
        EdgeType.ASSIGNED_ROLE: {
            (NodeType.USER, NodeType.ROLE),
            (NodeType.GROUP, NodeType.ROLE),
            (NodeType.SERVICE_PRINCIPAL, NodeType.ROLE),
        },
        EdgeType.GRANTS_PERMISSION: {
            (NodeType.ROLE, NodeType.PERMISSION),
        },
        EdgeType.CAN_ASSUME: {
            (NodeType.USER, NodeType.ROLE),
            (NodeType.GROUP, NodeType.ROLE),
            (NodeType.SERVICE_PRINCIPAL, NodeType.ROLE),
            (NodeType.OAUTH_APP, NodeType.ROLE),
            (NodeType.ROLE, NodeType.ROLE),
        },
        EdgeType.HAS_OAUTH_SCOPE: {
            (NodeType.OAUTH_APP, NodeType.PERMISSION),
            (NodeType.SERVICE_PRINCIPAL, NodeType.PERMISSION),
        },
    }
    if (src, dst) not in allowed[edge_type]:
        raise ValueError(
            f"Invalid edge endpoints for {edge_type.value}: {src.value} -> {dst.value}"
        )


def validate_with_jsonschema_if_available(payload: dict[str, Any], schema_path: Path) -> bool:
    try:
        import jsonschema  # type: ignore
    except ImportError:
        return False

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.validate(instance=payload, schema=schema)
    return True


def _self_test() -> int:
    nodes = [
        EntitlementNode(
            id="user:alice",
            node_type=NodeType.USER,
            name="alice@example.com",
            source_provider=SourceProvider.ENTRA,
            last_used_timestamp="2026-12-18T09:00:00Z",
            usage_count_90d=42,
            is_privileged=False,
            is_orphaned=False,
            owner_active=True,
        ),
        EntitlementNode(
            id="group:platform-eng",
            node_type=NodeType.GROUP,
            name="Platform Engineering",
            source_provider=SourceProvider.ENTRA,
            is_privileged=True,
        ),
        EntitlementNode(
            id="group:cloud-admins",
            node_type=NodeType.GROUP,
            name="Cloud Admins",
            source_provider=SourceProvider.AWS,
            is_privileged=True,
        ),
        EntitlementNode(
            id="sp:deploy-bot",
            node_type=NodeType.SERVICE_PRINCIPAL,
            name="github-oidc-deployer",
            source_provider=SourceProvider.AWS,
            last_used_timestamp="2026-10-01T00:00:00Z",
            usage_count_90d=3,
            is_privileged=True,
            is_orphaned=True,
            owner_active=False,
        ),
        EntitlementNode(
            id="oauth:legacy-sync",
            node_type=NodeType.OAUTH_APP,
            name="Legacy HR Sync",
            source_provider=SourceProvider.ENTRA,
            is_orphaned=True,
            owner_active=False,
        ),
        EntitlementNode(
            id="role:aws-admin",
            node_type=NodeType.ROLE,
            name="AdministratorAccess",
            source_provider=SourceProvider.AWS,
            is_privileged=True,
        ),
        EntitlementNode(
            id="perm:s3-wildcard",
            node_type=NodeType.PERMISSION,
            name="s3:*",
            source_provider=SourceProvider.AWS,
            is_privileged=True,
        ),
    ]
    edges = [
        EntitlementEdge("user:alice", "group:platform-eng", EdgeType.MEMBER_OF, SourceProvider.ENTRA),
        EntitlementEdge("group:platform-eng", "group:cloud-admins", EdgeType.MEMBER_OF, SourceProvider.AWS),
        EntitlementEdge("group:cloud-admins", "role:aws-admin", EdgeType.ASSIGNED_ROLE, SourceProvider.AWS),
        EntitlementEdge("sp:deploy-bot", "role:aws-admin", EdgeType.CAN_ASSUME, SourceProvider.AWS),
        EntitlementEdge("role:aws-admin", "perm:s3-wildcard", EdgeType.GRANTS_PERMISSION, SourceProvider.AWS),
        EntitlementEdge("oauth:legacy-sync", "perm:s3-wildcard", EdgeType.HAS_OAUTH_SCOPE, SourceProvider.ENTRA),
    ]

    snapshot = UnifiedTenantSnapshot(
        tenant_id="tenant-dev-01",
        exported_at="2026-12-20T00:00:00Z",
        nodes=nodes,
        edges=edges,
    )
    snapshot.validate_graph_integrity()

    schema_file = Path(__file__).parent / "schemas" / "unified_tenant.schema.json"
    if schema_file.exists():
        validate_with_jsonschema_if_available(snapshot.to_dict(), schema_file)

    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())

