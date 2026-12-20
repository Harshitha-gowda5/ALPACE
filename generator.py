from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any


def _iso_days_ago(reference: datetime, days: int) -> str:
    return (reference - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_mock_dataset(seed_date: str = "2026-12-20T00:00:00Z") -> dict[str, Any]:
    ref = datetime.fromisoformat(seed_date.replace("Z", "+00:00")).astimezone(timezone.utc)

    # 1. Mock Microsoft Entra ID export
    entra_export: dict[str, Any] = {
        "provider": "entra",
        "tenant_id": "entra-tenant-alpace-01",
        "exported_at": seed_date,
        "users": [
            {
                "id": "user:alice",
                "upn": "alice@alpace.io",
                "display_name": "Alice Chen",
                "active": True,
                "owner_active": True,
            },
            {
                "id": "user:bob",
                "upn": "bob@alpace.io",
                "display_name": "Bob Patel",
                "active": True,
                "owner_active": True,
            },
            {
                "id": "user:carol",
                "upn": "carol@alpace.io",
                "display_name": "Carol FormerEng",
                "active": False,
                "owner_active": False,
            },
        ],
        "groups": [
            {"id": "group:eng-readers", "display_name": "Engineering Readers", "is_privileged": False},
            {"id": "group:chain-a", "display_name": "Nested Chain A", "is_privileged": False},
            {"id": "group:chain-b", "display_name": "Nested Chain B", "is_privileged": True},
            {"id": "group:cycle-x", "display_name": "Cycle Group X", "is_privileged": False},
            {"id": "group:cycle-y", "display_name": "Cycle Group Y", "is_privileged": False},
        ],
        "service_principals": [
            {
                "id": "sp:orphan-ci",
                "name": "legacy-ci-runner",
                "owner_active": False,
                "is_privileged": True,
            },
            {
                "id": "sp:active-metrics",
                "name": "metrics-collector",
                "owner_active": True,
                "is_privileged": False,
            },
        ],
        "oauth_apps": [
            {
                "id": "oauth:orphan-hr-sync",
                "name": "Orphaned HR Sync",
                "owner_active": False,
                "is_privileged": True,
                "scopes": ["perm:directory-read-all", "perm:graph-write-all"],
            },
            {
                "id": "oauth:calendar-bot",
                "name": "Team Calendar Bot",
                "owner_active": True,
                "is_privileged": False,
                "scopes": ["perm:calendar-read"],
            },
        ],
        "roles": [
            {"id": "role:reader", "name": "Reader", "is_privileged": False},
            {"id": "role:entra-global-admin", "name": "Global Administrator", "is_privileged": True},
        ],
        "permissions": [
            {"id": "perm:calendar-read", "name": "Calendars.Read", "is_privileged": False},
            {"id": "perm:directory-read-all", "name": "Directory.Read.All", "is_privileged": False},
            {"id": "perm:graph-write-all", "name": "Directory.ReadWrite.All", "is_privileged": True},
        ],
        "memberships": [
            {"source_id": "user:alice", "target_id": "group:eng-readers"},
            {"source_id": "user:bob", "target_id": "group:chain-a"},
            {"source_id": "group:chain-a", "target_id": "group:chain-b"},
            # Planted cycle: group:cycle-x <-> group:cycle-y
            {"source_id": "user:carol", "target_id": "group:cycle-x"},
            {"source_id": "group:cycle-x", "target_id": "group:cycle-y"},
            {"source_id": "group:cycle-y", "target_id": "group:cycle-x"},
        ],
        "role_assignments": [
            {"principal_id": "group:eng-readers", "role_id": "role:reader"},
            {"principal_id": "group:chain-b", "role_id": "role:entra-global-admin"},
            {"principal_id": "sp:orphan-ci", "role_id": "role:entra-global-admin"},
            {"principal_id": "sp:active-metrics", "role_id": "role:reader"},
        ],
        "role_permissions": [
            {"role_id": "role:reader", "permission_id": "perm:calendar-read"},
            {"role_id": "role:entra-global-admin", "permission_id": "perm:graph-write-all"},
        ],
    }

    # 2. Mock AWS IAM Identity Center export
    aws_export: dict[str, Any] = {
        "provider": "aws",
        "account_id": "123456789012",
        "exported_at": seed_date,
        "users": [
            {"id": "user:dana", "user_name": "dana.sre", "active": True, "owner_active": True},
        ],
        "groups": [
            {"id": "group:sre-oncall", "name": "SRE Oncall", "is_privileged": False},
            {"id": "group:sandbox-devs", "name": "Sandbox Devs", "is_privileged": False},
        ],
        "service_principals": [
            {
                "id": "sp:iam-helper",
                "name": "automation-iam-helper",
                "owner_active": True,
                "is_privileged": False,
            },
        ],
        "roles": [
            {"id": "role:s3-readonly", "name": "S3ReadOnlyAccess", "is_privileged": False},
            {"id": "role:dormant-admin", "name": "AdministratorAccess", "is_privileged": True},
            {"id": "role:iam-pass-escalator", "name": "IamPassRoleEscalator", "is_privileged": False},
            {"id": "role:aws-admin", "name": "AWSFullAdmin", "is_privileged": True},
        ],
        "permissions": [
            {"id": "perm:s3-get", "name": "s3:GetObject", "is_privileged": False},
            {"id": "perm:iam-passrole", "name": "iam:PassRole", "is_privileged": False},
            {"id": "perm:lambda-create", "name": "lambda:CreateFunction", "is_privileged": False},
            {"id": "perm:ec2-admin", "name": "ec2:*", "is_privileged": True},
        ],
        "memberships": [
            {"source_id": "user:dana", "target_id": "group:sre-oncall"},
            {"source_id": "user:bob", "target_id": "group:sandbox-devs"},
        ],
        "role_assignments": [
            {"principal_id": "group:sre-oncall", "role_id": "role:s3-readonly"},
            {"principal_id": "user:dana", "role_id": "role:dormant-admin"},
            {"principal_id": "group:sandbox-devs", "role_id": "role:iam-pass-escalator"},
        ],
        "assume_role_chains": [
            # Hidden privilege escalation path: low-level role/SP -> IAM escalator -> AWS admin
            {
                "source_id": "role:iam-pass-escalator",
                "target_id": "role:aws-admin",
                "conditions": {"requires_mfa": False},
            },
            {
                "source_id": "sp:iam-helper",
                "target_id": "role:aws-admin",
                "conditions": {"external_id_present": True},
            },
        ],
        "role_permissions": [
            {"role_id": "role:s3-readonly", "permission_id": "perm:s3-get"},
            {"role_id": "role:dormant-admin", "permission_id": "perm:ec2-admin"},
            {"role_id": "role:iam-pass-escalator", "permission_id": "perm:iam-passrole"},
            {"role_id": "role:iam-pass-escalator", "permission_id": "perm:lambda-create"},
            {"role_id": "role:aws-admin", "permission_id": "perm:ec2-admin"},
        ],
    }

    # 3. Access logs (90-day window telemetry)
    access_logs: list[dict[str, Any]] = [
        # Active normal users (zero false positives)
        {
            "principal_id": "user:alice",
            "permission_id": "perm:calendar-read",
            "provider": "entra",
            "last_used_timestamp": _iso_days_ago(ref, 1),
            "usage_count_90d": 118,
        },
        {
            "principal_id": "user:dana",
            "permission_id": "perm:s3-get",
            "provider": "aws",
            "last_used_timestamp": _iso_days_ago(ref, 2),
            "usage_count_90d": 240,
        },
        {
            "principal_id": "sp:active-metrics",
            "permission_id": "perm:calendar-read",
            "provider": "entra",
            "last_used_timestamp": _iso_days_ago(ref, 1),
            "usage_count_90d": 512,
        },
        {
            "principal_id": "oauth:calendar-bot",
            "permission_id": "perm:calendar-read",
            "provider": "entra",
            "last_used_timestamp": _iso_days_ago(ref, 3),
            "usage_count_90d": 84,
        },
        # Dormant admin rights (usage_count_90d == 0)
        {
            "principal_id": "user:dana",
            "permission_id": "perm:ec2-admin",
            "provider": "aws",
            "last_used_timestamp": _iso_days_ago(ref, 145),
            "usage_count_90d": 0,
        },
        # Orphaned identities with broad scopes
        {
            "principal_id": "sp:orphan-ci",
            "permission_id": "perm:graph-write-all",
            "provider": "entra",
            "last_used_timestamp": _iso_days_ago(ref, 110),
            "usage_count_90d": 0,
        },
        {
            "principal_id": "oauth:orphan-hr-sync",
            "permission_id": "perm:graph-write-all",
            "provider": "entra",
            "last_used_timestamp": _iso_days_ago(ref, 120),
            "usage_count_90d": 0,
        },
        # Low-level active usage on escalation chain
        {
            "principal_id": "user:bob",
            "permission_id": "perm:iam-passrole",
            "provider": "aws",
            "last_used_timestamp": _iso_days_ago(ref, 12),
            "usage_count_90d": 9,
        },
    ]

    # 4. Ground truth planted issues for Step 8 evaluation
    ground_truth: dict[str, Any] = {
        "tenant_id": "tenant-alpace-synthetic-01",
        "generated_at": seed_date,
        "normal_active_identities": [
            "user:alice",
            "user:dana",
            "sp:active-metrics",
            "oauth:calendar-bot",
        ],
        "dormant_admin_findings": [
            {
                "identity_id": "user:dana",
                "role_id": "role:dormant-admin",
                "permission_id": "perm:ec2-admin",
                "usage_count_90d": 0,
            }
        ],
        "orphaned_non_human_identities": [
            {
                "identity_id": "sp:orphan-ci",
                "owner_active": False,
                "broad_permissions": ["perm:graph-write-all"],
            },
            {
                "identity_id": "oauth:orphan-hr-sync",
                "owner_active": False,
                "broad_permissions": ["perm:directory-read-all", "perm:graph-write-all"],
            },
        ],
        "nested_group_chains": [
            ["user:bob", "group:chain-a", "group:chain-b", "role:entra-global-admin"],
        ],
        "group_cycles": [
            ["group:cycle-x", "group:cycle-y", "group:cycle-x"],
        ],
        "escalation_paths": [
            {
                "source_id": "user:bob",
                "path": [
                    "user:bob",
                    "group:sandbox-devs",
                    "role:iam-pass-escalator",
                    "role:aws-admin",
                    "perm:ec2-admin",
                ],
                "mechanism": "CAN_ASSUME",
            },
            {
                "source_id": "sp:iam-helper",
                "path": ["sp:iam-helper", "role:aws-admin", "perm:ec2-admin"],
                "mechanism": "CAN_ASSUME",
            },
        ],
    }

    return {
        "entra_export": entra_export,
        "aws_export": aws_export,
        "access_logs": access_logs,
        "ground_truth": ground_truth,
    }


def write_fixtures(output_dir: Path, seed_date: str = "2026-12-20T00:00:00Z") -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    data = build_mock_dataset(seed_date=seed_date)

    (output_dir / "entra_export.json").write_text(
        json.dumps(data["entra_export"], indent=2), encoding="utf-8"
    )
    (output_dir / "aws_export.json").write_text(
        json.dumps(data["aws_export"], indent=2), encoding="utf-8"
    )
    (output_dir / "access_logs.json").write_text(
        json.dumps(data["access_logs"], indent=2), encoding="utf-8"
    )
    (output_dir / "ground_truth.json").write_text(
        json.dumps(data["ground_truth"], indent=2), encoding="utf-8"
    )


def main() -> int:
    fixtures_dir = Path(__file__).resolve().parent / "fixtures"
    write_fixtures(fixtures_dir)
    print(f"Generated Step 2 fixtures in {fixtures_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
