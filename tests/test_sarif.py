from __future__ import annotations

import hashlib
import json
import unittest
from types import SimpleNamespace

from control_plane.models import ScanFinding
from control_plane.sarif import (
    HELP_TEXT,
    SARIF_SCHEMA,
    SARIF_VERSION,
    TOOL_INFORMATION_URI,
    TOOL_NAME,
    TOOL_VERSION,
    build_sarif,
)

SCAN = SimpleNamespace(id="scan-1")


def finding(**overrides: object) -> SimpleNamespace:
    values: dict[str, object] = {
        "rule_id": "CWE-79",
        "source": "source_review",
        "title": "Reflected cross-site scripting",
        "severity": "high",
        "explanation": "User input reaches the response without encoding.",
        "path": "src/app.py",
        "start_line": 10,
        "end_line": None,
        "symbol": "render",
        "location_verified": True,
        "fingerprint": "abc123",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _result_identity(result: dict) -> tuple[str, int, str]:
    region = result["locations"][0]["physicalLocation"]["region"]
    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    return uri, region["startLine"], result["ruleId"]


class SarifExportTests(unittest.TestCase):
    def test_required_structure_and_rule_result_linkage(self) -> None:
        log, omitted = build_sarif(SCAN, [finding(evidence_sha256=["deadbeef"])])

        self.assertEqual(0, omitted)
        self.assertEqual(SARIF_SCHEMA, log["$schema"])
        self.assertEqual(SARIF_VERSION, log["version"])
        self.assertEqual(1, len(log["runs"]))

        run = log["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(TOOL_NAME, driver["name"])
        self.assertEqual(TOOL_VERSION, driver["version"])
        self.assertEqual(TOOL_INFORMATION_URI, driver["informationUri"])
        self.assertEqual(1, len(driver["rules"]))
        self.assertEqual(1, len(run["results"]))

        rule = driver["rules"][0]
        result = run["results"][0]
        self.assertEqual("CWE-79", rule["id"])
        self.assertTrue(rule["name"])
        self.assertEqual("Reflected cross-site scripting", rule["shortDescription"]["text"])
        self.assertEqual("User input reaches the response without encoding.",
                         rule["fullDescription"]["text"])
        self.assertEqual(HELP_TEXT, rule["help"]["text"])
        self.assertEqual("error", rule["defaultConfiguration"]["level"])

        self.assertEqual("CWE-79", result["ruleId"])
        self.assertEqual(rule["id"], driver["rules"][result["ruleIndex"]]["id"])
        self.assertEqual("error", result["level"])
        self.assertIn("Reflected cross-site scripting", result["message"]["text"])
        self.assertEqual(
            {"startLine": 10, "startColumn": 1},
            result["locations"][0]["physicalLocation"]["region"],
        )
        self.assertEqual(
            "src/app.py",
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        )
        self.assertNotIn("deadbeef", json.dumps(log))

    def test_unsafe_and_incomplete_locations_are_omitted(self) -> None:
        unsafe = [
            finding(path="/etc/passwd"),
            finding(path=r"C:\Users\alice\app.py"),
            finding(path=r"src\app.py"),
            finding(path="../secrets.txt"),
            finding(path="src/../../etc/passwd"),
            finding(path="//server/share/app.py"),
            finding(path="file:///etc/passwd"),
            finding(path="~/app.py"),
            finding(path=""),
            finding(path=None),
            finding(path="src/ok.py", start_line=0),
            finding(path="src/ok.py", start_line=None),
            finding(path="src/ok.py", location_verified=False),
        ]
        valid = finding(path="./src/ok.py", start_line=3)

        log, omitted = build_sarif(SCAN, [*unsafe, valid])

        self.assertEqual(len(unsafe), omitted)
        results = log["runs"][0]["results"]
        self.assertEqual(1, len(results))
        self.assertEqual("src/ok.py",
                         results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
        self.assertEqual(1, len(log["runs"][0]["tool"]["driver"]["rules"]))
        serialized = json.dumps(log)
        for marker in ("/etc/passwd", "C:\\", "Users", "..", "file://", "~/", "//server"):
            self.assertNotIn(marker, serialized)

    def test_severity_levels_and_rule_id_fallback(self) -> None:
        severities = ["critical", "high", "medium", "low", "info", None, "unexpected"]
        expected = ["error", "error", "warning", "note", "note", "note", "note"]
        findings = [
            finding(rule_id=f"SEV-{index}", severity=severity,
                    path=f"src/file_{index}.py", start_line=index + 1)
            for index, severity in enumerate(severities)
        ]

        log, omitted = build_sarif(SCAN, findings)

        self.assertEqual(0, omitted)
        results = log["runs"][0]["results"]
        rules = {rule["id"]: rule for rule in log["runs"][0]["tool"]["driver"]["rules"]}
        by_rule = {result["ruleId"]: result for result in results}
        for index, level in enumerate(expected):
            result = by_rule[f"SEV-{index}"]
            self.assertEqual(level, result["level"])
            self.assertEqual(level, rules[f"SEV-{index}"]["defaultConfiguration"]["level"])

        fallback_log, _ = build_sarif(SCAN, [finding(rule_id=None, source="hexstrike")])
        self.assertEqual("PENTRAI.HEXSTRIKE",
                         fallback_log["runs"][0]["results"][0]["ruleId"])

        empty_rule_log, _ = build_sarif(SCAN, [finding(rule_id="", source="source-review")])
        self.assertEqual("PENTRAI.SOURCE-REVIEW",
                         empty_rule_log["runs"][0]["results"][0]["ruleId"])

        unsafe_rule_log, _ = build_sarif(SCAN, [finding(rule_id="has spaces and ??")])
        self.assertEqual("PENTRAI.SOURCE_REVIEW",
                         unsafe_rule_log["runs"][0]["results"][0]["ruleId"])

    def test_deterministic_order_and_duplicate_results_are_collapsed(self) -> None:
        findings = [
            finding(path="b.py", start_line=2, rule_id="R2", fingerprint="f2"),
            finding(path="a.py", start_line=5, rule_id="R1", fingerprint="f1"),
            finding(path="a.py", start_line=1, rule_id="R3", fingerprint="f3"),
            finding(path="b.py", start_line=2, rule_id="R2", fingerprint="f2"),
        ]

        log, omitted = build_sarif(SCAN, findings)
        reverse_log, reverse_omitted = build_sarif(SCAN, list(reversed(findings)))

        self.assertEqual(0, omitted)
        self.assertEqual(omitted, reverse_omitted)
        self.assertEqual(log, reverse_log)
        results = log["runs"][0]["results"]
        self.assertEqual(3, len(results))
        identities = [_result_identity(result) for result in results]
        self.assertEqual(sorted(identities, key=lambda item: (item[0], item[1], item[2])), identities)
        self.assertEqual(
            [("a.py", 1, "R3"), ("a.py", 5, "R1"), ("b.py", 2, "R2")],
            identities,
        )

    def test_regions_fingerprints_and_text_limits(self) -> None:
        long_explanation = "x" * 2000
        log, _ = build_sarif(SCAN, [
            finding(explanation=long_explanation, end_line=20, fingerprint=None),
            finding(path="src/equal.py", start_line=5, end_line=5),
            finding(path="src/lower.py", start_line=5, end_line=2),
        ])

        # All three share the same rule, so index by URI instead of rule ID.
        by_uri = {
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]: result
            for result in log["runs"][0]["results"]
        }
        main = by_uri["src/app.py"]
        region = main["locations"][0]["physicalLocation"]["region"]
        self.assertEqual({"startLine": 10, "startColumn": 1, "endLine": 20}, region)
        self.assertNotIn("endColumn", region)
        self.assertNotIn("endLine", by_uri["src/equal.py"]["locations"][0]["physicalLocation"]["region"])
        self.assertNotIn("endLine", by_uri["src/lower.py"]["locations"][0]["physicalLocation"]["region"])

        fingerprints = main["partialFingerprints"]
        expected = hashlib.sha256(b"CWE-79|src/app.py|render").hexdigest()[:32]
        self.assertEqual(expected, fingerprints["pentrai/v1"])
        self.assertTrue(fingerprints["pentrai/v1"])
        self.assertRegex(fingerprints["primaryLocationLineHash"], r"^[0-9a-f]{16}:1$")
        expected_line = hashlib.sha256(b"CWE-79|src/app.py|render|10").hexdigest()[:16] + ":1"
        self.assertEqual(expected_line, fingerprints["primaryLocationLineHash"])

        rule = next(rule for rule in log["runs"][0]["tool"]["driver"]["rules"] if rule["id"] == "CWE-79")
        self.assertEqual(500, len(rule["fullDescription"]["text"]))
        self.assertLessEqual(len(main["message"]["text"]), 1000)
        self.assertIn("Reflected cross-site scripting", main["message"]["text"])

    def test_persisted_scan_finding_objects_do_not_need_a_database(self) -> None:
        persisted = ScanFinding(
            source="source_review",
            title="Unsafe deserialization",
            severity="medium",
            explanation="The parser trusts an untrusted payload.",
            rule_id=None,
            path="service/parser.py",
            start_line=42,
            end_line=44,
            symbol="parse",
            location_verified=True,
            fingerprint=None,
        )

        log, omitted = build_sarif(None, [persisted])

        self.assertEqual(0, omitted)
        result = log["runs"][0]["results"][0]
        self.assertEqual("PENTRAI.SOURCE_REVIEW", result["ruleId"])
        self.assertEqual("warning", result["level"])
        self.assertEqual(44, result["locations"][0]["physicalLocation"]["region"]["endLine"])
        self.assertEqual(
            hashlib.sha256(b"PENTRAI.SOURCE_REVIEW|service/parser.py|parse").hexdigest()[:32],
            result["partialFingerprints"]["pentrai/v1"],
        )

    def test_output_is_json_serializable_and_omits_evidence(self) -> None:
        log, _ = build_sarif(SCAN, [finding(
            evidence_sha256=["raw-evidence-secret"],
            scanner_output_sha256="scanner-secret",
            dependency="package==1.0.0",
        )])

        serialized = json.dumps(log)
        self.assertIsInstance(serialized, str)
        self.assertNotIn("raw-evidence-secret", serialized)
        self.assertNotIn("scanner-secret", serialized)
        self.assertNotIn("package==1.0.0", serialized)


if __name__ == "__main__":
    unittest.main()
