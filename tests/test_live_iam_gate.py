from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from connectors.live_iam import MutationGate, execute_live_remediation


class LiveIamGateTests(unittest.TestCase):
    def test_blocks_when_apply_live_false(self) -> None:
        actions = [
            {
                "provider": "entra",
                "tenant_id": "t-1",
                "action_type": "QUARANTINE_IDENTITY_EDGE",
                "source_id": "oauth:orphan-hr-sync",
                "target_id": "perm:graph-write-all",
            }
        ]
        gate = MutationGate(apply_live=False, allowed_tenants=("t-1",))

        with tempfile.TemporaryDirectory() as tmp:
            audit_file = Path(tmp) / "audit.jsonl"
            res = execute_live_remediation(actions, gate, audit_path=audit_file)
            self.assertEqual(res[0]["status"], "SKIPPED_GATED")
            self.assertTrue(audit_file.exists())

    def test_blocks_protected_principal_even_when_allowed(self) -> None:
        actions = [
            {
                "provider": "aws",
                "tenant_id": "t-1",
                "account_id": "123456789012",
                "action_type": "QUARANTINE_IDENTITY_EDGE",
                "source_id": "user:break-glass",
                "target_id": "role:aws-admin",
            }
        ]
        gate = MutationGate(
            apply_live=True,
            allowed_tenants=("t-1",),
            allowed_accounts=("123456789012",),
            protected_principals=("user:break-glass",),
        )

        with tempfile.TemporaryDirectory() as tmp:
            audit_file = Path(tmp) / "audit.jsonl"
            res = execute_live_remediation(
                actions,
                gate,
                audit_path=audit_file,
                aws_executor=lambda payload: {"ok": True},
            )
            self.assertEqual(res[0]["status"], "SKIPPED_GATED")

    def test_applies_with_allowlist_and_executor(self) -> None:
        actions = [
            {
                "provider": "aws",
                "tenant_id": "t-1",
                "account_id": "123456789012",
                "action_type": "QUARANTINE_IDENTITY_EDGE",
                "source_id": "sp:orphan-ci",
                "target_id": "role:aws-admin",
            }
        ]
        gate = MutationGate(
            apply_live=True,
            allowed_tenants=("t-1",),
            allowed_accounts=("123456789012",),
        )

        with tempfile.TemporaryDirectory() as tmp:
            audit_file = Path(tmp) / "audit.jsonl"
            res = execute_live_remediation(
                actions,
                gate,
                audit_path=audit_file,
                aws_executor=lambda payload: {"request_id": "req-123"},
            )
            self.assertEqual(res[0]["status"], "APPLIED")
            self.assertEqual(res[0]["response"]["request_id"], "req-123")


if __name__ == "__main__":
    unittest.main()
