from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Callable, Iterable


@dataclass(frozen=True)
class MutationGate:
    apply_live: bool = False
    allowed_tenants: tuple[str, ...] = ()
    allowed_accounts: tuple[str, ...] = ()
    protected_principals: tuple[str, ...] = ()


ExecutorFn = Callable[[dict[str, Any]], dict[str, Any]]


def evaluate_action_gate(
    action: dict[str, Any],
    gate: MutationGate,
) -> tuple[bool, str]:
    tenant_id = str(action.get("tenant_id", ""))
    account_id = action.get("account_id")
    source_id = str(action.get("source_id", ""))

    if not gate.apply_live:
        return False, "Blocked: dry-run mode (pass --apply to enable live calls)."
    if source_id in gate.protected_principals:
        return False, f"Blocked: '{source_id}' is in protected break-glass list."
    if tenant_id not in gate.allowed_tenants:
        return False, f"Blocked: tenant '{tenant_id}' is not allowlisted."
    if account_id and str(account_id) not in gate.allowed_accounts:
        return False, f"Blocked: account '{account_id}' is not allowlisted."
    return True, "Allowed."


def build_aws_mutation_request(action: dict[str, Any]) -> dict[str, Any]:
    """Prepares a deterministic AWS IAM / Identity Center revocation payload."""
    return {
        "provider": "aws",
        "account_id": action.get("account_id"),
        "operation": action.get("action_type", "QUARANTINE_IDENTITY_EDGE"),
        "principal": action.get("source_id"),
        "target": action.get("target_id"),
        "dry_run": True,
    }


def build_entra_mutation_request(action: dict[str, Any]) -> dict[str, Any]:
    """Prepares a deterministic Microsoft Graph revocation payload."""
    return {
        "provider": "entra",
        "tenant_id": action.get("tenant_id"),
        "method": "DELETE",
        "resource": "oauth2PermissionGrants_or_roleAssignment",
        "principal": action.get("source_id"),
        "target": action.get("target_id"),
    }


def execute_live_remediation(
    actions: Iterable[dict[str, Any]],
    gate: MutationGate,
    audit_path: Path = Path("audit/audit.jsonl"),
    aws_executor: ExecutorFn | None = None,
    entra_executor: ExecutorFn | None = None,
) -> list[dict[str, Any]]:
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    results: list[dict[str, Any]] = []

    for action in actions:
        provider = str(action.get("provider", "")).lower()
        allowed, reason = evaluate_action_gate(action, gate)
        record: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "step": "step_7_live_connector",
            "provider": provider,
            "tenant_id": action.get("tenant_id"),
            "account_id": action.get("account_id"),
            "action_type": action.get("action_type"),
            "source_id": action.get("source_id"),
            "target_id": action.get("target_id"),
            "status": "SKIPPED_GATED",
            "reason": reason,
        }

        if allowed:
            payload = (
                build_aws_mutation_request(action)
                if provider == "aws"
                else build_entra_mutation_request(action)
            )
            executor = aws_executor if provider == "aws" else entra_executor
            if executor is None:
                record["status"] = "NO_EXECUTOR_CONFIGURED"
                record["payload_preview"] = payload
            else:
                response = executor(payload)
                record["status"] = "APPLIED"
                record["payload_preview"] = payload
                record["response"] = response

        results.append(record)
        with audit_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

    return results
