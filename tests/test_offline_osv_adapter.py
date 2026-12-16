from __future__ import annotations

import unittest
import uuid
import zipfile
from pathlib import Path


SCANNER_SHA256 = "e0ed7644118b717b028c249ee9d3515024e55e8510747ca08906eb96765354d6"
DB_SHA256 = "8df9bbfa70f951082f9e00b8871a6ca628c4a8c58f3128594050033636429f50"


class OfflineOSVAdapterTests(unittest.TestCase):
    def test_refuses_unverified_binary(self):
        from pentrai_pipeline.dependencies.osv import OfflineOSVScanner

        binary = Path(".tmp") / f"fake-osv-{uuid.uuid4().hex}.exe"
        binary.write_bytes(b"untrusted")
        try:
            with self.assertRaisesRegex(ValueError, "scanner binary digest"):
                OfflineOSVScanner(binary, "0" * 64, Path(".tmp/osvdb"), DB_SHA256, Path(".tmp"))
        finally:
            binary.unlink()

    @unittest.skipUnless(
        Path(".tmp/osv-scanner.exe").exists() and Path(".tmp/osvdb/osv-scalibr/PyPI/all.zip").exists(),
        "pinned offline OSV fixture assets are not installed",
    )
    def test_guinea_pig_positive_corpus_offline(self):
        from pentrai_pipeline.dependencies.osv import OfflineOSVScanner
        from pentrai_pipeline.dependencies.sbom import build_sbom
        from pentrai_pipeline.dependencies.sca import normalize_osv_results
        from pentrai_pipeline.source_intake import IntakeLimits, extract_archive, inspect_archive

        workspace = Path(".tmp") / f"osv-job-{uuid.uuid4().hex}"
        workspace.mkdir(parents=True)
        archive = workspace / "source.zip"
        requirements = Path("guinea_pig/target/requirements.txt").read_bytes()
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr("requirements.txt", requirements)
        scanner = OfflineOSVScanner(
            Path(".tmp/osv-scanner.exe"), SCANNER_SHA256,
            Path(".tmp/osvdb"), DB_SHA256, workspace,
        )
        limits = IntakeLimits()
        inventory = inspect_archive(archive, limits)
        source = extract_archive(archive, workspace, limits)
        sbom = build_sbom(source, inventory)
        findings = normalize_osv_results(
            scanner.scan(sbom), sbom,
            scanner_version=scanner.scanner_version,
            database_version=scanner.database_version,
        )
        self.assertGreaterEqual(len(findings), 4)
        self.assertTrue(all(finding.state == "detected" for finding in findings))
        self.assertTrue(all(finding.database_version == f"sha256:{DB_SHA256}" for finding in findings))
        (workspace / "source" / "requirements.txt").unlink()
        (workspace / "source").rmdir()
        (workspace / "osv-scanner.json").unlink()
        (workspace / "osv-results.json").unlink()
        archive.unlink()
        workspace.rmdir()


if __name__ == "__main__":
    unittest.main()
