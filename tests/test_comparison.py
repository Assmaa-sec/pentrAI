from __future__ import annotations

import unittest
import uuid

from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from control_plane.comparison import ComparisonRejected, compare_scans, get_baseline, set_baseline
from control_plane.models import (
    AuditEvent,
    Base,
    IssueObservation,
    Organization,
    Project,
    ProjectIssue,
    ProjectSettings,
    Scan,
    ScanFinding,
    ScanReport,
    ScanState,
    User,
)


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite+pysqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        with Session(self.engine) as session:
            org = Organization(name="Northstar")
            other_org = Organization(name="Southstar")
            user = User(oidc_subject="test|comparison")
            session.add_all([org, other_org, user])
            session.flush()
            project = Project(organization_id=org.id, name="Payments")
            sibling = Project(organization_id=org.id, name="Sibling")
            foreign = Project(organization_id=other_org.id, name="Secrets")
            session.add_all([project, sibling, foreign])
            session.commit()
            self.org_id = org.id
            self.other_org_id = other_org.id
            self.user_id = user.id
            self.project_id = project.id
            self.sibling_project_id = sibling.id
            self.foreign_project_id = foreign.id

    def tearDown(self):
        self.engine.dispose()

    # ------------------------------------------------------------------ helpers
    def _scan(
        self,
        *,
        project_id: str | None = None,
        organization_id: str | None = None,
        state: ScanState = ScanState.COMPLETED,
        target_url: str | None = None,
        source_artifact_id: str | None = None,
        source_digest: str | None = None,
    ) -> str:
        with Session(self.engine) as session:
            scan = Scan(
                organization_id=organization_id or self.org_id,
                project_id=project_id or self.project_id,
                source_artifact_id=source_artifact_id,
                source_digest=source_digest or "a" * 64,
                scope_digest="b" * 64,
                scope_note="fixture scope",
                profile="standard",
                model_id="managed",
                target_url=target_url,
                state=state,
            )
            session.add(scan)
            session.commit()
            return scan.id

    def _report(
        self,
        scan_id: str,
        *,
        organization_id: str | None = None,
        kind: str = "complete",
        coverage: dict | None = None,
        partial_reason: str | None = None,
    ) -> str:
        with Session(self.engine) as session:
            report = ScanReport(
                organization_id=organization_id or self.org_id,
                scan_id=scan_id,
                markdown="# Fixture report\n",
                sha256="e" * 64,
                kind=kind,
                partial_reason=partial_reason,
                coverage=coverage,
            )
            session.add(report)
            session.commit()
            return report.id

    def _finding(
        self,
        scan_id: str,
        *,
        organization_id: str | None = None,
        fingerprint: str | None = None,
        rule_id: str = "rule-1",
        path: str = "app.py",
        start_line: int = 10,
        title: str = "Fixture issue",
        severity: str = "high",
        state: str = "detected",
        package_name: str | None = None,
        package_version: str | None = None,
    ) -> str:
        with Session(self.engine) as session:
            finding = ScanFinding(
                organization_id=organization_id or self.org_id,
                scan_id=scan_id,
                state=state,
                source="hexstrike",
                dependency="",
                advisory_id=f"ADV-{uuid.uuid4()}",
                source_manifest=path,
                scanner_version="fixture",
                database_version="fixture",
                scanner_output_sha256="d" * 64,
                title=title,
                severity=severity,
                rule_id=rule_id,
                path=path,
                start_line=start_line,
                package_name=package_name,
                package_version=package_version,
                location_verified=True,
                fingerprint=fingerprint,
            )
            session.add(finding)
            session.commit()
            return finding.id

    def _observation(self, scan_id: str, finding_id: str, *, title: str = "Tracked issue") -> str:
        with Session(self.engine) as session:
            issue = ProjectIssue(
                organization_id=self.org_id,
                project_id=self.project_id,
                title=title,
                severity="high",
            )
            session.add(issue)
            session.flush()
            session.add(IssueObservation(
                organization_id=self.org_id,
                project_id=self.project_id,
                issue_id=issue.id,
                scan_id=scan_id,
                scan_finding_id=finding_id,
                match_method="fingerprint",
            ))
            session.commit()
            return issue.id

    def _set_baseline(
        self,
        scan_id: str,
        expected_version: int,
        *,
        project_id: str | None = None,
        organization_id: str | None = None,
    ) -> dict[str, object]:
        with Session(self.engine) as session:
            settings = set_baseline(
                session,
                organization_id or self.org_id,
                project_id or self.project_id,
                scan_id,
                actor_id=self.user_id,
                expected_version=expected_version,
            )
            session.commit()
            return {
                "project_id": settings.project_id,
                "baseline_scan_id": settings.baseline_scan_id,
                "baseline_actor_id": settings.baseline_actor_id,
                "version": settings.version,
            }

    def _get_baseline(
        self, *, project_id: str | None = None, organization_id: str | None = None
    ) -> dict[str, object] | None:
        with Session(self.engine) as session:
            return get_baseline(
                session, organization_id or self.org_id, project_id or self.project_id
            )

    def _compare(
        self,
        baseline_scan_id: str,
        candidate_scan_id: str,
        *,
        limit: int = 200,
        project_id: str | None = None,
        organization_id: str | None = None,
    ) -> dict[str, object]:
        with Session(self.engine) as session:
            return compare_scans(
                session,
                organization_id or self.org_id,
                project_id or self.project_id,
                baseline_scan_id,
                candidate_scan_id,
                limit=limit,
            )

    # ---------------------------------------------------------------- baseline
    def test_set_and_get_baseline_is_versioned_and_audited(self):
        first = self._scan()
        second = self._scan()
        self._report(first)
        self._report(second)

        stored = self._set_baseline(first, 0)
        self.assertEqual(first, stored["baseline_scan_id"])
        self.assertEqual(self.user_id, stored["baseline_actor_id"])
        self.assertEqual(1, stored["version"])

        current = self._get_baseline()
        self.assertIsNotNone(current)
        self.assertEqual(self.project_id, current["project_id"])
        self.assertEqual(first, current["baseline_scan_id"])
        self.assertEqual(1, current["version"])
        self.assertIsNotNone(current["updated_at"])
        baseline_scan = current["baseline_scan"]
        self.assertEqual(first, baseline_scan["scan_id"])
        self.assertEqual("completed", baseline_scan["state"])
        self.assertEqual("complete", baseline_scan["report_kind"])
        self.assertEqual("standard", baseline_scan["profile"])
        self.assertEqual("managed", baseline_scan["model_id"])
        self.assertIsNone(baseline_scan["target_url"])
        self.assertEqual("a" * 64, baseline_scan["source_digest"])

        moved = self._set_baseline(second, 1)
        self.assertEqual(second, moved["baseline_scan_id"])
        self.assertEqual(2, moved["version"])
        self.assertEqual(second, self._get_baseline()["baseline_scan_id"])

        with Session(self.engine) as session:
            events = session.scalars(select(AuditEvent).where(
                AuditEvent.action == "project.baseline_set"
            ).order_by(AuditEvent.created_at, AuditEvent.id)).all()
            self.assertEqual(2, len(events))
            self.assertEqual({"scan_id": first, "version": 1}, events[0].payload)
            self.assertEqual(first, events[0].scan_id)
            self.assertEqual({"scan_id": second, "version": 2}, events[1].payload)

    def test_get_baseline_is_none_when_unset(self):
        self.assertIsNone(self._get_baseline())

    def test_baseline_version_conflict_is_rejected_without_mutation(self):
        scan = self._scan()
        self._report(scan)

        with self.assertRaises(ComparisonRejected) as fresh:
            self._set_baseline(scan, 1)
        self.assertEqual(409, fresh.exception.status)

        self._set_baseline(scan, 0)

        with self.assertRaises(ComparisonRejected) as stale:
            self._set_baseline(scan, 0)
        self.assertEqual(409, stale.exception.status)

        with self.assertRaises(ComparisonRejected) as ahead:
            self._set_baseline(scan, 2)
        self.assertEqual(409, ahead.exception.status)

        with Session(self.engine) as session:
            settings = session.scalar(select(ProjectSettings).where(
                ProjectSettings.project_id == self.project_id
            ))
            self.assertEqual(1, settings.version)
            self.assertEqual(scan, settings.baseline_scan_id)
            self.assertEqual(1, session.scalar(select(func.count(AuditEvent.id)).where(
                AuditEvent.action == "project.baseline_set"
            )))

    def test_baseline_must_be_completed(self):
        unfinished = self._scan(state=ScanState.REPORTING)
        with self.assertRaises(ComparisonRejected) as rejected:
            self._set_baseline(unfinished, 0)
        self.assertEqual(409, rejected.exception.status)

    # -------------------------------------------------------------- comparison
    def test_moved_line_with_same_fingerprint_stays_recurring(self):
        baseline = self._scan()
        candidate = self._scan()
        coverage = {"partitions": ["app.py"], "complete": True}
        self._report(baseline, coverage=coverage)
        self._report(candidate, coverage=coverage)
        self._finding(
            baseline, fingerprint="v1:rule-1:app.py", rule_id="rule-1",
            path="app.py", start_line=10, title="SQL injection",
        )
        candidate_finding = self._finding(
            candidate, fingerprint="v1:rule-1:app.py", rule_id="rule-1",
            path="app.py", start_line=42, title="SQL injection",
        )
        issue_id = self._observation(candidate, candidate_finding)

        result = self._compare(baseline, candidate)
        self.assertTrue(result["eligible"])
        self.assertEqual([], result["warnings"])
        self.assertEqual({
            "baseline_findings": 1,
            "candidate_findings": 1,
            "new_observation": 0,
            "recurring": 1,
            "not_observed": 0,
            "coverage_unknown": 0,
        }, result["counts"])
        self.assertEqual(0, result["omitted"])
        row = result["groups"]["recurring"][0]
        self.assertEqual(candidate, row["scan_id"])
        self.assertEqual(candidate_finding, row["finding_id"])
        self.assertEqual(issue_id, row["issue_id"])
        self.assertEqual(42, row["start_line"])
        self.assertEqual("v1:rule-1:app.py", row["fingerprint"])
        self.assertEqual("rule-1", row["rule_id"])
        self.assertEqual("complete", row["report_kind"])
        self.assertTrue(row["location_verified"])

    def test_same_file_different_rule_is_a_new_observation(self):
        baseline = self._scan()
        candidate = self._scan()
        coverage = {"partitions": ["app.py"], "complete": False}
        self._report(baseline, coverage=coverage)
        self._report(candidate, coverage=coverage)
        self._finding(baseline, fingerprint="v1:rule-a:app.py", rule_id="rule-a", path="app.py")
        new_finding = self._finding(
            candidate, fingerprint="v1:rule-b:app.py", rule_id="rule-b", path="app.py",
        )

        result = self._compare(baseline, candidate)
        self.assertTrue(result["eligible"])
        self.assertEqual(1, result["counts"]["new_observation"])
        self.assertEqual(0, result["counts"]["recurring"])
        self.assertEqual(1, result["counts"]["not_observed"])
        self.assertEqual(new_finding, result["groups"]["new_observation"][0]["finding_id"])
        self.assertEqual("rule-b", result["groups"]["new_observation"][0]["rule_id"])

    def test_different_website_origins_are_ineligible(self):
        baseline = self._scan(target_url="https://example.com/app")
        candidate = self._scan(target_url="https://other.example.net/app")
        self._report(baseline)
        self._report(candidate)

        result = self._compare(baseline, candidate)
        self.assertFalse(result["eligible"])
        self.assertTrue(any("origin" in warning.lower() for warning in result["warnings"]))

        same_origin = self._scan(target_url="https://example.com/another/path")
        self._report(same_origin)
        self.assertTrue(self._compare(baseline, same_origin)["eligible"])

    def test_different_scope_types_are_ineligible(self):
        source_scan = self._scan()
        website_scan = self._scan(target_url="https://example.com/app")
        self._report(source_scan)
        self._report(website_scan)

        result = self._compare(source_scan, website_scan)
        self.assertFalse(result["eligible"])
        self.assertTrue(any("scope" in warning.lower() for warning in result["warnings"]))

    def test_missing_coverage_marks_baseline_only_finding_unknown(self):
        baseline = self._scan()
        candidate = self._scan()
        self._report(baseline)
        self._report(candidate)
        self._finding(baseline, fingerprint="v1:rule-1:app.py")

        result = self._compare(baseline, candidate)
        self.assertTrue(result["eligible"])
        self.assertEqual(0, result["counts"]["not_observed"])
        self.assertEqual(1, result["counts"]["coverage_unknown"])
        self.assertEqual(baseline, result["groups"]["coverage_unknown"][0]["scan_id"])

    def test_comparable_coverage_allows_not_observed(self):
        baseline = self._scan()
        candidate = self._scan()
        self._report(baseline, coverage={"partitions": ["src/app.py"], "complete": False})
        self._report(candidate, coverage={"partitions": ["src/app.py"], "complete": False})
        self._finding(baseline, fingerprint="v1:rule-1:src/app.py", path="src/app.py")

        result = self._compare(baseline, candidate)
        self.assertEqual(1, result["counts"]["not_observed"])
        self.assertEqual(0, result["counts"]["coverage_unknown"])

        complete_baseline = self._scan()
        complete_candidate = self._scan()
        self._report(complete_baseline, coverage={"complete": True})
        self._report(complete_candidate, coverage={"partitions": [], "complete": True})
        self._finding(complete_baseline, fingerprint="v1:rule-2:lib.py", path="lib.py")

        complete_result = self._compare(complete_baseline, complete_candidate)
        self.assertEqual(1, complete_result["counts"]["not_observed"])

    def test_partial_candidate_never_turns_baseline_finding_into_not_observed(self):
        baseline = self._scan()
        candidate = self._scan(state=ScanState.CANCELLED)
        coverage = {"partitions": ["app.py"], "complete": True}
        self._report(baseline, coverage=coverage)
        self._report(
            candidate, kind="partial", partial_reason="cancelled", coverage=coverage,
        )
        self._finding(baseline, fingerprint="v1:rule-1:app.py")
        recorded = self._finding(candidate, fingerprint="v1:rule-new:app.py")

        result = self._compare(baseline, candidate)
        self.assertTrue(result["eligible"])
        self.assertEqual(1, result["counts"]["new_observation"])
        self.assertEqual(1, result["counts"]["coverage_unknown"])
        self.assertEqual(0, result["counts"]["not_observed"])
        self.assertEqual(recorded, result["groups"]["new_observation"][0]["finding_id"])
        self.assertEqual("partial", result["groups"]["new_observation"][0]["report_kind"])
        self.assertTrue(any("partial" in warning.lower() for warning in result["warnings"]))

    def test_partial_baseline_is_ineligible(self):
        baseline = self._scan()
        candidate = self._scan()
        coverage = {"partitions": ["app.py"], "complete": True}
        self._report(baseline, kind="partial", partial_reason="deadline", coverage=coverage)
        self._report(candidate, coverage=coverage)
        self._finding(baseline, fingerprint="v1:rule-1:app.py")

        result = self._compare(baseline, candidate)
        self.assertFalse(result["eligible"])
        self.assertTrue(any("baseline" in warning.lower() for warning in result["warnings"]))
        self.assertEqual(0, result["counts"]["not_observed"])
        self.assertEqual(1, result["counts"]["coverage_unknown"])

    def test_baseline_must_be_completed_to_compare(self):
        baseline = self._scan(state=ScanState.FAILED)
        candidate = self._scan()
        self._report(baseline, kind="partial", partial_reason="deadline")
        self._report(candidate)

        with self.assertRaises(ComparisonRejected) as rejected:
            self._compare(baseline, candidate)
        self.assertEqual(409, rejected.exception.status)

        unfinished_candidate = self._scan(state=ScanState.REPORTING)
        completed_baseline = self._scan()
        self._report(completed_baseline)
        with self.assertRaises(ComparisonRejected) as candidate_rejected:
            self._compare(completed_baseline, unfinished_candidate)
        self.assertEqual(409, candidate_rejected.exception.status)

    def test_same_project_and_tenant_are_enforced(self):
        baseline = self._scan()
        self._report(baseline)
        sibling_scan = self._scan(project_id=self.sibling_project_id)
        foreign_scan = self._scan(
            project_id=self.foreign_project_id, organization_id=self.other_org_id,
        )

        with self.assertRaises(ComparisonRejected) as foreign_set:
            self._set_baseline(foreign_scan, 0)
        self.assertEqual(404, foreign_set.exception.status)

        with self.assertRaises(ComparisonRejected) as sibling_set:
            self._set_baseline(sibling_scan, 0)
        self.assertEqual(400, sibling_set.exception.status)

        with self.assertRaises(ComparisonRejected) as foreign_compare:
            self._compare(baseline, foreign_scan)
        self.assertEqual(404, foreign_compare.exception.status)

        with self.assertRaises(ComparisonRejected) as sibling_compare:
            self._compare(baseline, sibling_scan)
        self.assertEqual(400, sibling_compare.exception.status)

        with self.assertRaises(ComparisonRejected) as same_scan:
            self._compare(baseline, baseline)
        self.assertEqual(400, same_scan.exception.status)

        with self.assertRaises(ComparisonRejected) as missing_project:
            self._set_baseline(baseline, 0, project_id=self.foreign_project_id)
        self.assertEqual(404, missing_project.exception.status)

        self.assertIsNone(self._get_baseline(organization_id=self.other_org_id))

    def test_counts_are_stable_and_limit_truncates_per_group(self):
        baseline = self._scan()
        candidate = self._scan()
        self._report(baseline)
        self._report(candidate)
        self._finding(baseline, fingerprint="v1:rule-1:app.py")
        self._finding(baseline, fingerprint="v1:rule-2:app.py", rule_id="rule-2")
        self._finding(baseline, fingerprint="v1:rule-3:app.py", rule_id="rule-3")
        self._finding(candidate, fingerprint="v1:rule-1:app.py")
        self._finding(candidate, fingerprint="v1:rule-4:app.py", rule_id="rule-4")

        result = self._compare(baseline, candidate, limit=1)
        self.assertEqual(1, len(result["groups"]["recurring"]))
        self.assertEqual(1, len(result["groups"]["new_observation"]))
        self.assertEqual(1, len(result["groups"]["coverage_unknown"]))
        self.assertEqual(0, len(result["groups"]["not_observed"]))
        self.assertEqual({
            "baseline_findings": 3,
            "candidate_findings": 2,
            "new_observation": 1,
            "recurring": 1,
            "not_observed": 0,
            "coverage_unknown": 2,
        }, result["counts"])
        self.assertEqual(1, result["omitted"])

        repeated = self._compare(baseline, candidate, limit=1)
        self.assertEqual(result["counts"], repeated["counts"])
        self.assertEqual(result["groups"], repeated["groups"])
        self.assertEqual(result["omitted"], repeated["omitted"])


if __name__ == "__main__":
    unittest.main()
