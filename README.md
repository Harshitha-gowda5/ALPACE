# ALPACA - Cloud Entitlement Analyzer & Privilege Creep Remediation

ALPACE analyzes cross-cloud identity and entitlement graphs across Microsoft Entra ID (entra) and AWS IAM Identity Center (aws), detects privilege creep and escalation paths, computes explainable 0-100 risk scores, plans remediations with dry-run diffs, logs immutable audit events, and supports deterministic rollbacks.

## Architecture and Prefixed IDs

Every entity uses a strict prefix to prevent cross-step and cross-provider ID collisions:
- user: Human or service user accounts
- group: Directory or IAM groups
- sp: Service principals / workloads
- oauth: OAuth grants / app consents
- role: Directory, IAM, or Identity Center roles
- perm: Permissions or effective access entitlements

## Repository Layout

- schema.py and schemas/unified_tenant.schema.json: Dependency-free unified schema and endpoint checks
- generator.py and fixtures/: Synthetic tenant generator and evaluation fixtures (5 planted patterns)
- normalizer.py: Multi-source normalizer (data/normalized_tenant.json)
- graph_builder.py: NetworkX DiGraph builder, cycle checks, and escalation paths (data/graph_metrics.json)
- access_analyzer.py: Louvain community detection and FCA role clustering (data/access_analysis.json)
- risk_scorer.py: Explainable 0-100 risk scorer (data/risk_scores.json)
- remediator.py: Remediation planner, dry-run diff, and rollback payload builder
- rollback.py: Standalone rollback applicator
- audit/audit.jsonl: Append-only audit log
- demo.py: Single-command live demo and summary runner
- tests/test_pipeline_e2e.py: End-to-end pipeline and rollback test suite
- tests/test_edge_cases.py: Negative, boundary, and graph edge-case tests

## Setup and Usage

Run tests:
    python -m unittest discover -s tests -p "test_*.py" -v

Run live demo summary:
    python demo.py

Run with custom threshold and seed:
    python demo.py --threshold 80 --seed 42

Rollback usage:
    python -c "from pathlib import Path; from rollback import apply_rollback; apply_rollback(Path('audit/rollback_bundle.json'), Path('data/post_remediation_tenant.json'))"
