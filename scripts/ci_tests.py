#!/usr/bin/env python3
"""Run backend test tiers shared by local development and GitHub Actions.

Usage:
    python scripts/ci_tests.py fast   # curated unit tier for the 1-2 minute push gate
    python scripts/ci_tests.py full   # complete backend suite for merge/nightly gates
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

# Pure-unit modules that stay fast and deterministic. Integration, subprocess,
# Docker, migration, and slow fixture suites run in the merge and nightly tiers.
FAST_TEST_MODULES = (
    "tests.test_agent_harness",
    "tests.test_assessment_progress",
    "tests.test_cluster_adapter",
    "tests.test_comparison",
    "tests.test_control_plane_app",
    "tests.test_control_plane_core",
    "tests.test_credits",
    "tests.test_dependency_analysis",
    "tests.test_hexstrike_findings",
    "tests.test_hexstrike_loop",
    "tests.test_hexstrike_mcp",
    "tests.test_issue_backfill",
    "tests.test_issues",
    "tests.test_llm_tool_turn",
    "tests.test_local_store",
    "tests.test_managed_flask_classifier",
    "tests.test_member_admin",
    "tests.test_model_catalog",
    "tests.test_model_gateway",
    "tests.test_native_tool_audit",
    "tests.test_offline_osv_adapter",
    "tests.test_oidc_verifier",
    "tests.test_patch_policy",
    "tests.test_persist_hexstrike_findings",
    "tests.test_pipeline_json",
    "tests.test_report_exports",
    "tests.test_runner_leases",
    "tests.test_sarif",
    "tests.test_scan_backend_migration",
    "tests.test_source_intake",
    "tests.test_stage_source",
    "tests.test_tool_inventory",
    "tests.test_upload_grants",
    "tests.test_web_targets",
)


def main(argv: list[str]) -> int:
    mode = argv[1] if len(argv) > 1 else "full"
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    if mode == "fast":
        suite = unittest.defaultTestLoader.loadTestsFromNames(FAST_TEST_MODULES)
        print(f"Running fast backend unit tier ({len(FAST_TEST_MODULES)} modules)", flush=True)
    elif mode == "full":
        suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), pattern="test_*.py")
        print("Running full backend test suite", flush=True)
    else:
        print(f"Unknown tier: {mode!r}. Use 'fast' or 'full'.", file=sys.stderr)
        return 2
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
