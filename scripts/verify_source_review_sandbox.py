"""Run the agentic HexStrike harness fixtures in an isolated Docker container."""

import argparse
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from textwrap import dedent


ROOT = Path(__file__).resolve().parents[1]
SOURCE_PACKAGES = ("control_plane", "execution_manager", "pentrai_pipeline")
FIXTURE_FILES = (
    "runner/assessment_smoke.py",
    "runner/local_assessment.py",
    "tests/test_assessment_wiring.py",
    "tests/test_control_plane_api.py",
    "tests/test_local_assessment_protocol.py",
    "tests/test_local_hexstrike_docker.py",
    "tests/test_model_catalog.py",
    "tests/test_model_gateway.py",
    "tests/test_report_exports.py",
    "tests/test_source_intake.py",
    "tests/test_source_review_mcp.py",
    "tests/test_web_targets.py",
)
TESTS = (
    "tests.test_assessment_wiring",
    "tests.test_control_plane_api.ControlPlaneApiTests.test_findings_and_report_are_tenant_scoped",
    "tests.test_control_plane_api.ControlPlaneApiTests.test_member_cannot_read_other_organizations_project",
    "tests.test_control_plane_api.ControlPlaneApiTests.test_source_broker_requires_matching_grant_and_live_lease",
    "tests.test_control_plane_api.ControlPlaneApiTests.test_web_scan_gate_and_verified_url_only_submission",
    "tests.test_local_assessment_protocol",
    "tests.test_model_catalog",
    "tests.test_model_gateway",
    "tests.test_report_exports",
    "tests.test_source_intake",
    "tests.test_source_review_mcp",
    "tests.test_web_targets",
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", help="Verify this Docker image's packaged code instead of the working tree")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="pentrai-source-fixtures-") as temporary:
        fixtures = Path(temporary)
        paths = [ROOT / name for name in FIXTURE_FILES]
        if args.image is None:
            for package in SOURCE_PACKAGES:
                paths.extend((ROOT / package).rglob("*.py"))
        for path in paths:
            if path.is_symlink() or path.resolve() != path:
                raise ValueError(f"Fixture input must be a regular repository file: {path}")
            destination = fixtures / path.relative_to(ROOT)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, destination)

        check = dedent("""\
            from pathlib import Path
            import os
            import sys
            import unittest

            interfaces = {p.name for p in Path("/sys/class/net").iterdir()}
            if os.getuid() != 10001 or interfaces != {"lo", "eth0"}:
                raise SystemExit("Expected the restricted runner and sandbox networking")
            status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
            if int(status["CapEff"], 16) or status["NoNewPrivs"].strip() != "1":
                raise SystemExit("Expected zero effective capabilities and no privilege escalation")
            entries = Path("/proc/self/mountinfo").read_text().splitlines()
            mounts = {parts[4]: set(parts[5].split(",")) for parts in map(str.split, entries)}
            if any("ro" not in mounts.get(path, set()) for path in ("/", "/fixtures")):
                raise SystemExit("Expected read-only root and fixture mounts")
            if (not {"rw", "nosuid", "nodev"} <= mounts.get("/job/tmp", set())
                    or "noexec" in mounts.get("/job/tmp", set())):
                raise SystemExit("Expected a restricted executable scratch mount")
            if Path("/var/run/docker.sock").exists() or any(name.endswith("_API_KEY") for name in os.environ):
                raise SystemExit("Fixture sandbox must not have Docker control or provider keys")
            if any(not Path("/opt/pentrai", name).is_file() for name in ("pentrai_server.py", "pentrai_mcp.py")):
                raise SystemExit("HexStrike harness image must include the native engine and MCP bridge")
            if Path("/opt/pentrai/CODEX.md").exists():
                raise SystemExit("HexStrike harness image must exclude repository credentials and guides")
            if not Path("/usr/bin/nmap").is_file():
                raise SystemExit("HexStrike harness image is missing its native security tools")

            print("Verified sandbox identity, network, privileges, mounts, and credential boundary", flush=True)
            Path(".tmp").mkdir()
            suite = unittest.defaultTestLoader.loadTestsFromNames(sys.argv[1:])
            raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
        """)
        (fixtures / "verify.py").write_text(check, encoding="utf-8")
        image = args.image or "pentrai/hexstrike-runner:local"
        packaged = ["--env", "PENTRAI_VERIFY_PACKAGED_RUNNER=1"] if args.image else []
        return subprocess.run([
            "docker", "run", "--rm", "--pull", "never", "--network", "bridge",
            "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", "10001:10001", "--pids-limit", "256", "--memory", "4g", "--cpus", "2",
            "--tmpfs", "/job/tmp:rw,exec,nosuid,nodev,mode=1777,size=1g",
            "--tmpfs", "/tmp:rw,exec,nosuid,nodev,mode=1777,size=512m",
            "--workdir", "/job/tmp",
            "--mount", f"type=bind,source={fixtures},target=/fixtures,readonly",
            "--env", "PYTHONPATH=/fixtures:/opt/pentrai",
            "--env", "PENTRAI_OFFLINE_FIXTURE_SANDBOX=1",
            *packaged, image, "python", "/fixtures/verify.py", *TESTS,
        ], check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
