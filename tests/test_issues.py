from __future__ import annotations

import json
import unittest
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from control_plane.issues import (
    ISSUE_STATES,
    SEVERITIES,
    WRITE_ROLES,
    IssueRejected,
    add_issue_comment,
    attach_finding_issue,
    attach_scan_findings,
    fingerprint_for_finding,
    get_issue,
    list_issue_activity,
    list_issues,
    update_issue,
)
from control_plane.models import (
    AuditEvent,
    Base,
    IssueActivity,
    IssueFingerprint,
    IssueObservation,
    Membership,
    Organization,
    Project,
    ProjectIssue,
    Scan,
    ScanFinding,
    ScanState,
    User,
    utcnow,
)


class IssueServiceTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite+pysqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.session = Session(self.engine)

        self.org = Organization(name="Northstar")
        self.other_org = Organization(name="Southstar")
        self.owner_user = User(oidc_subject="issuer|owner")
        self.engineer_user = User(oidc_subject="issuer|engineer")
        self.developer_user = User(oidc_subject="issuer|developer")
        self.outsider_user = User(oidc_subject="issuer|outsider")
        self.session.add_all([
            self.org, self.other_org, self.owner_user, self.engineer_user,
            self.developer_user, self.outsider_user,
        ])
        self.session.flush()

        self.owner = Membership(
            organization_id=self.org.id, user_id=self.owner_user.id, role="owner")
        self.engineer = Membership(
            organization_id=self.org.id, user_id=self.engineer_user.id,
            role="security_engineer")
        self.developer = Membership(
            organization_id=self.org.id, user_id=self.developer_user.id, role="developer")
        self.outsider = Membership(
            organization_id=self.other_org.id, user_id=self.outsider_user.id, role="owner")
        self.session.add_all([self.owner, self.engineer, self.developer, self.outsider])
        self.session.flush()

        self.project = Project(organization_id=self.org.id, name="Payments")
        self.project2 = Project(organization_id=self.org.id, name="Identity")
        self.other_project = Project(organization_id=self.other_org.id, name="Foreign")
        self.session.add_all([self.project, self.project2, self.other_project])
        self.session.flush()

        self.scan = self._scan(self.org.id, self.project.id)
        self.scan2 = self._scan(self.org.id, self.project.id)
        self.other_scan = self._scan(self.other_org.id, self.other_project.id)
        self.session.commit()

        self.org_id = self.org.id
        self.other_org_id = self.other_org.id
        self.project_id = self.project.id
        self.project2_id = self.project2.id
        self.other_project_id = self.other_project.id
        self.scan_id = self.scan.id
        self.scan2_id = self.scan2.id
        self.other_scan_id = self.other_scan.id
        self.owner_membership_id = self.owner.id
        self.engineer_membership_id = self.engineer.id
        self.developer_membership_id = self.developer.id
        self.outsider_membership_id = self.outsider.id

    def tearDown(self):
        self.session.close()
        self.engine.dispose()

    def _scan(self, organization_id, project_id, *, state=ScanState.STATIC):
        scan = Scan(
            id=str(uuid.uuid4()),
            organization_id=organization_id,
            project_id=project_id,
            source_digest="a" * 64,
            scope_digest="b" * 64,
            profile="standard",
            dynamic_authorized=False,
            state=state,
        )
        self.session.add(scan)
        self.session.flush()
        return scan

    def _finding(self, scan, *, title="Finding", severity="high", rule_id=None,
                 path=None, start_line=None, end_line=None, symbol=None,
                 package_name=None, package_version=None,
                 location_verified=False, explanation="Raw evidence text"):
        finding = ScanFinding(
            id=str(uuid.uuid4()),
            organization_id=scan.organization_id,
            scan_id=scan.id,
            state="detected",
            source="hexstrike",
            dependency="",
            advisory_id=uuid.uuid4().hex,
            source_manifest="",
            scanner_version="test",
            database_version="",
            scanner_output_sha256="c" * 64,
            title=title,
            severity=severity,
            explanation=explanation,
            evidence_sha256=["d" * 64],
            rule_id=rule_id,
            path=path,
            start_line=start_line,
            end_line=end_line,
            symbol=symbol,
            package_name=package_name,
            package_version=package_version,
            location_verified=location_verified,
        )
        self.session.add(finding)
        self.session.flush()
        return finding

    def _issue(self, *, issue_id=None, title="Issue", severity="medium",
               state="open", assignee=None, due_at=None, updated_at=None,
               created_at=None, organization_id=None, project_id=None):
        now = utcnow()
        issue = ProjectIssue(
            id=issue_id or str(uuid.uuid4()),
            organization_id=organization_id or self.org_id,
            project_id=project_id or self.project_id,
            title=title,
            severity=severity,
            triage_state=state,
            assignee_membership_id=assignee,
            due_at=due_at,
            created_at=created_at or now,
            updated_at=updated_at or now,
        )
        self.session.add(issue)
        self.session.flush()
        return issue

    def test_fingerprint_is_stable_across_line_numbers_and_path_spelling(self):
        first = self._finding(
            self.scan, rule_id="CWE-89", path="./src/app.py", start_line=4,
            end_line=9, symbol="handler", location_verified=True,
        )
        second = self._finding(
            self.scan, rule_id="CWE-89", path="src/app.py", start_line=400,
            end_line=402, symbol="handler", location_verified=True,
        )
        first_fingerprint = fingerprint_for_finding(first)
        self.assertEqual(first_fingerprint, fingerprint_for_finding(second))
        digest, version, method = first_fingerprint
        self.assertEqual(64, len(digest))
        self.assertEqual(1, version)
        self.assertEqual("fingerprint", method)

        package = self._finding(
            self.scan, rule_id="NPM-1", package_name="lodash",
            package_version="4.17.21",
        )
        self.assertEqual("fingerprint", fingerprint_for_finding(package)[2])

        unsafe = self._finding(
            self.scan, rule_id="CWE-89", path="../etc/passwd",
            location_verified=True,
        )
        self.assertEqual((None, 1, "legacy"), fingerprint_for_finding(unsafe))

        unverified = self._finding(
            self.scan, rule_id="CWE-89", path="src/app.py",
            location_verified=False,
        )
        self.assertEqual((None, 1, "legacy"), fingerprint_for_finding(unverified))

        no_rule = self._finding(
            self.scan, path="src/app.py", location_verified=True,
        )
        self.assertEqual((None, 1, "legacy"), fingerprint_for_finding(no_rule))

    def test_legacy_findings_stay_separate_and_replay_is_idempotent(self):
        first = self._finding(self.scan, title="Legacy one", path="src/app.py")
        second = self._finding(self.scan, title="Legacy two", path="src/app.py")
        observations = attach_scan_findings(self.session, self.scan, [first, second])

        self.assertEqual(2, len(observations))
        self.assertNotEqual(observations[0].issue_id, observations[1].issue_id)
        self.assertEqual(2, len(self.session.scalars(select(ProjectIssue)).all()))
        self.assertEqual(0, len(self.session.scalars(select(IssueFingerprint)).all()))
        self.assertEqual(2, len(self.session.scalars(select(IssueActivity)).all()))

        replay = attach_finding_issue(self.session, self.scan, first)
        self.assertEqual(observations[0].id, replay.id)
        self.assertEqual(2, len(self.session.scalars(select(IssueObservation)).all()))
        self.assertEqual(2, len(self.session.scalars(select(ProjectIssue)).all()))
        self.assertEqual(2, len(self.session.scalars(select(IssueActivity)).all()))

    def test_fingerprint_observations_merge_and_roll_up_across_scans(self):
        first = self._finding(
            self.scan, title="SQL injection", rule_id="CWE-89",
            path="src/app.py", start_line=10, symbol="handler",
            location_verified=True,
        )
        replay = attach_finding_issue(self.session, self.scan, first)
        self.assertEqual(replay.id, attach_finding_issue(self.session, self.scan, first).id)

        second = self._finding(
            self.scan2, title="SQL injection again", rule_id="CWE-89",
            path="src/app.py", start_line=99, symbol="handler",
            location_verified=True,
        )
        attach_finding_issue(self.session, self.scan2, second)
        self.session.commit()

        issues = self.session.scalars(select(ProjectIssue)).all()
        self.assertEqual(1, len(issues))
        self.assertEqual(1, len(self.session.scalars(select(IssueFingerprint)).all()))
        observations = self.session.scalars(select(IssueObservation)).all()
        self.assertEqual(2, len(observations))
        self.assertTrue(all(item.match_method == "fingerprint" for item in observations))

        page = list_issues(self.session, self.org_id, self.project_id)
        self.assertEqual(1, len(page["issues"]))
        row = page["issues"][0]
        self.assertEqual(2, row["observation_count"])
        self.assertEqual(self.scan2_id, row["last_scan_id"])
        self.assertIsNotNone(row["last_observed_at"])

        detail = get_issue(self.session, self.org_id, self.project_id, issues[0].id)
        self.assertEqual(2, len(detail["observations"]))
        self.assertEqual({self.scan_id, self.scan2_id}, set(detail["linked_scan_ids"]))
        self.assertEqual("static", detail["observations"][0]["scan_state"])
        self.assertIn("update", detail["allowed_actions"])
        self.assertIn("comment", detail["allowed_actions"])
        self.assertEqual("observed", detail["recent_activity"][0]["event_type"])

    def test_list_filters_cursor_pagination_and_tenant_scoping(self):
        now = utcnow()
        base = now - timedelta(days=10)
        self._issue(
            issue_id="issue-1", title="SQL Injection", severity="high", state="open",
            assignee=self.owner_membership_id, due_at=now - timedelta(days=1),
            updated_at=base + timedelta(minutes=5),
        )
        self._issue(
            issue_id="issue-2", title="Stored XSS", severity="medium",
            state="in_progress", assignee=self.engineer_membership_id,
            due_at=now + timedelta(days=3), updated_at=base + timedelta(minutes=4),
        )
        self._issue(
            issue_id="issue-3", title="Hardcoded Secret", severity="critical",
            state="resolved", due_at=None, updated_at=base + timedelta(minutes=3),
        )
        self._issue(
            issue_id="issue-4", title="Open Redirect", severity="low", state="open",
            due_at=None, updated_at=base + timedelta(minutes=2),
        )
        self._issue(
            issue_id="issue-5", title="Info Leak", severity="info", state="open",
            due_at=now + timedelta(days=30), updated_at=base + timedelta(minutes=1),
        )
        self.session.commit()

        page = list_issues(self.session, self.org_id, self.project_id)
        self.assertEqual(
            ["issue-1", "issue-2", "issue-3", "issue-4", "issue-5"],
            [row["id"] for row in page["issues"]],
        )
        self.assertIsNone(page["next_cursor"])
        self.assertEqual(0, page["issues"][0]["observation_count"])
        self.assertIsNone(page["issues"][0]["last_scan_id"])

        self.assertEqual(
            ["issue-1", "issue-4", "issue-5"],
            [row["id"] for row in list_issues(
                self.session, self.org_id, self.project_id, state="open")["issues"]],
        )
        self.assertEqual(
            ["issue-1"],
            [row["id"] for row in list_issues(
                self.session, self.org_id, self.project_id, severity="high")["issues"]],
        )
        self.assertEqual(
            ["issue-1"],
            [row["id"] for row in list_issues(
                self.session, self.org_id, self.project_id,
                owner=self.owner_membership_id)["issues"]],
        )
        self.assertEqual(
            ["issue-3", "issue-4", "issue-5"],
            [row["id"] for row in list_issues(
                self.session, self.org_id, self.project_id,
                owner="unassigned")["issues"]],
        )
        self.assertEqual(
            ["issue-3", "issue-4"],
            [row["id"] for row in list_issues(
                self.session, self.org_id, self.project_id, due="none")["issues"]],
        )
        self.assertEqual(
            ["issue-1"],
            [row["id"] for row in list_issues(
                self.session, self.org_id, self.project_id, due="overdue")["issues"]],
        )
        self.assertEqual(
            ["issue-2"],
            [row["id"] for row in list_issues(
                self.session, self.org_id, self.project_id, due="due_soon")["issues"]],
        )
        self.assertEqual(
            ["issue-1"],
            [row["id"] for row in list_issues(
                self.session, self.org_id, self.project_id, query="InJeCtIoN")["issues"]],
        )

        first_page = list_issues(self.session, self.org_id, self.project_id, limit=2)
        self.assertEqual(["issue-1", "issue-2"], [row["id"] for row in first_page["issues"]])
        self.assertIsNotNone(first_page["next_cursor"])
        second_page = list_issues(
            self.session, self.org_id, self.project_id,
            limit=2, cursor=first_page["next_cursor"],
        )
        self.assertEqual(["issue-3", "issue-4"], [row["id"] for row in second_page["issues"]])
        third_page = list_issues(
            self.session, self.org_id, self.project_id,
            limit=2, cursor=second_page["next_cursor"],
        )
        self.assertEqual(["issue-5"], [row["id"] for row in third_page["issues"]])
        self.assertIsNone(third_page["next_cursor"])

        self.assertEqual([], list_issues(
            self.session, self.other_org_id, self.project_id)["issues"])
        self.assertEqual([], list_issues(
            self.session, self.org_id, self.other_project_id)["issues"])

        with self.assertRaises(IssueRejected) as invalid:
            list_issues(self.session, self.org_id, self.project_id, cursor="not-a-cursor")
        self.assertEqual(400, invalid.exception.status)
        with self.assertRaises(IssueRejected) as invalid_limit:
            list_issues(self.session, self.org_id, self.project_id, limit=101)
        self.assertEqual(400, invalid_limit.exception.status)

    def test_update_requires_version_and_reason_and_records_history(self):
        issue = self._issue(title="Original", severity="high", state="open")
        self.session.commit()

        with self.assertRaises(IssueRejected) as stale:
            update_issue(
                self.session, self.org_id, self.project_id, issue.id,
                actor_id=self.owner_user.id, actor_role="owner",
                expected_version=0, changes={"title": "New"},
            )
        self.assertEqual(409, stale.exception.status)

        with self.assertRaises(IssueRejected) as denied:
            update_issue(
                self.session, self.org_id, self.project_id, issue.id,
                actor_id=self.developer_user.id, actor_role="developer",
                expected_version=issue.version, changes={"title": "New"},
            )
        self.assertEqual(403, denied.exception.status)

        with self.assertRaises(IssueRejected) as missing_version:
            update_issue(
                self.session, self.org_id, self.project_id, issue.id,
                actor_id=self.owner_user.id, actor_role="owner",
                expected_version=None, changes={"title": "New"},
            )
        self.assertEqual(400, missing_version.exception.status)

        for terminal_state in ("resolved", "accepted_risk", "false_positive"):
            with self.assertRaises(IssueRejected) as missing_reason:
                update_issue(
                    self.session, self.org_id, self.project_id, issue.id,
                    actor_id=self.owner_user.id, actor_role="owner",
                    expected_version=issue.version,
                    changes={"triage_state": terminal_state},
                )
            self.assertEqual(400, missing_reason.exception.status)

        updated = update_issue(
            self.session, self.org_id, self.project_id, issue.id,
            actor_id=self.owner_user.id, actor_role="owner",
            expected_version=issue.version, changes={"triage_state": "accepted_risk"},
            reason="Risk accepted by the service owner",
        )
        self.assertEqual(2, updated.version)
        self.assertEqual("accepted_risk", updated.triage_state)
        activity = self.session.scalars(select(IssueActivity)).one()
        self.assertEqual("state_changed", activity.event_type)
        self.assertEqual("Risk accepted by the service owner", activity.comment)
        audit = self.session.scalars(select(AuditEvent)).one()
        self.assertEqual("issue.update", audit.action)
        self.assertEqual(["triage_state"], audit.payload["fields"])
        self.assertNotIn("Risk accepted", json.dumps(audit.payload))

        with self.assertRaises(IssueRejected) as reopen_reason:
            update_issue(
                self.session, self.org_id, self.project_id, issue.id,
                actor_id=self.owner_user.id, actor_role="owner",
                expected_version=updated.version, changes={"triage_state": "open"},
            )
        self.assertEqual(400, reopen_reason.exception.status)

        reopened = update_issue(
            self.session, self.org_id, self.project_id, issue.id,
            actor_id=self.owner_user.id, actor_role="owner",
            expected_version=updated.version, changes={"triage_state": "open"},
            reason="Risk is no longer accepted",
        )
        self.assertEqual(3, reopened.version)
        self.assertEqual("open", reopened.triage_state)

        severity_change = update_issue(
            self.session, self.org_id, self.project_id, issue.id,
            actor_id=self.engineer_user.id, actor_role="security_engineer",
            expected_version=reopened.version, changes={"severity": "critical"},
        )
        self.assertEqual(4, severity_change.version)
        self.assertEqual("critical", severity_change.severity)

        with self.assertRaises(IssueRejected) as unsupported:
            update_issue(
                self.session, self.org_id, self.project_id, issue.id,
                actor_id=self.owner_user.id, actor_role="owner",
                expected_version=severity_change.version,
                changes={"organization_id": self.other_org_id},
            )
        self.assertEqual(400, unsupported.exception.status)

        with self.assertRaises(IssueRejected) as old_version:
            update_issue(
                self.session, self.org_id, self.project_id, issue.id,
                actor_id=self.owner_user.id, actor_role="owner",
                expected_version=1, changes={"title": "Stale edit"},
            )
        self.assertEqual(409, old_version.exception.status)

    def test_assignee_must_belong_to_the_same_organization(self):
        issue = self._issue(title="Assignment", state="open")
        self.session.commit()

        assigned = update_issue(
            self.session, self.org_id, self.project_id, issue.id,
            actor_id=self.owner_user.id, actor_role="owner",
            expected_version=issue.version,
            changes={"assignee_membership_id": self.owner_membership_id},
        )
        self.assertEqual(self.owner_membership_id, assigned.assignee_membership_id)

        with self.assertRaises(IssueRejected) as foreign:
            update_issue(
                self.session, self.org_id, self.project_id, issue.id,
                actor_id=self.owner_user.id, actor_role="owner",
                expected_version=assigned.version,
                changes={"assignee_membership_id": self.outsider_membership_id},
            )
        self.assertEqual(400, foreign.exception.status)

        with self.assertRaises(IssueRejected) as missing:
            update_issue(
                self.session, self.org_id, self.project_id, issue.id,
                actor_id=self.owner_user.id, actor_role="owner",
                expected_version=assigned.version,
                changes={"assignee_membership_id": "does-not-exist"},
            )
        self.assertEqual(400, missing.exception.status)

        unassigned = update_issue(
            self.session, self.org_id, self.project_id, issue.id,
            actor_id=self.owner_user.id, actor_role="owner",
            expected_version=assigned.version,
            changes={"assignee_membership_id": None},
        )
        self.assertIsNone(unassigned.assignee_membership_id)

        due = update_issue(
            self.session, self.org_id, self.project_id, issue.id,
            actor_id=self.owner_user.id, actor_role="owner",
            expected_version=unassigned.version,
            changes={"due_at": "2030-01-01T00:00:00Z"},
        )
        self.assertIsNotNone(due.due_at)

    def test_comment_idempotency_and_audit_redaction(self):
        issue = self._issue(title="Comment target", state="open")
        self.session.commit()

        first = add_issue_comment(
            self.session, self.org_id, self.project_id, issue.id,
            actor_id=self.owner_user.id, actor_role="owner",
            text="Please confirm the exploit path.",
            idempotency_key="comment-key-1",
        )
        replay = add_issue_comment(
            self.session, self.org_id, self.project_id, issue.id,
            actor_id=self.owner_user.id, actor_role="owner",
            text="Please confirm the exploit path.",
            idempotency_key="comment-key-1",
        )
        self.assertEqual(first.id, replay.id)
        comments = self.session.scalars(select(IssueActivity)).all()
        self.assertEqual(1, len(comments))
        self.assertEqual("comment", comments[0].event_type)
        self.assertEqual("Please confirm the exploit path.", comments[0].comment)

        with self.assertRaises(IssueRejected) as reused:
            add_issue_comment(
                self.session, self.org_id, self.project_id, issue.id,
                actor_id=self.owner_user.id, actor_role="owner",
                text="A different comment.",
                idempotency_key="comment-key-1",
            )
        self.assertEqual(409, reused.exception.status)

        with self.assertRaises(IssueRejected) as denied:
            add_issue_comment(
                self.session, self.org_id, self.project_id, issue.id,
                actor_id=self.developer_user.id, actor_role="developer",
                text="Not allowed.",
                idempotency_key="comment-key-2",
            )
        self.assertEqual(403, denied.exception.status)

        with self.assertRaises(IssueRejected) as empty:
            add_issue_comment(
                self.session, self.org_id, self.project_id, issue.id,
                actor_id=self.owner_user.id, actor_role="owner",
                text="   ", idempotency_key="comment-key-3",
            )
        self.assertEqual(400, empty.exception.status)

        with self.assertRaises(IssueRejected) as too_long:
            add_issue_comment(
                self.session, self.org_id, self.project_id, issue.id,
                actor_id=self.owner_user.id, actor_role="owner",
                text="x" * 2001, idempotency_key="comment-key-4",
            )
        self.assertEqual(400, too_long.exception.status)

        audit = self.session.scalars(select(AuditEvent).where(
            AuditEvent.action == "issue.comment")).one()
        self.assertNotIn("Please confirm", json.dumps(audit.payload))
        self.assertNotIn("comment", audit.payload)

    def test_activity_ordering_and_cursor_pagination(self):
        issue = self._issue(title="Timeline", state="open")
        base = utcnow() - timedelta(days=1)
        for index in range(1, 6):
            self.session.add(IssueActivity(
                id=f"activity-{index}",
                organization_id=self.org_id,
                project_id=self.project_id,
                issue_id=issue.id,
                actor_id=self.owner_user.id,
                event_type="updated",
                before_json=None,
                after_json={"index": index},
                comment=None,
                idempotency_key=None,
                created_at=base + timedelta(minutes=index),
            ))
        self.session.commit()

        first = list_issue_activity(
            self.session, self.org_id, self.project_id, issue.id, limit=2)
        self.assertEqual(
            ["activity-5", "activity-4"],
            [item["id"] for item in first["activity"]],
        )
        self.assertIsNotNone(first["next_cursor"])

        second = list_issue_activity(
            self.session, self.org_id, self.project_id, issue.id,
            limit=2, cursor=first["next_cursor"])
        self.assertEqual(
            ["activity-3", "activity-2"],
            [item["id"] for item in second["activity"]],
        )

        third = list_issue_activity(
            self.session, self.org_id, self.project_id, issue.id,
            limit=2, cursor=second["next_cursor"])
        self.assertEqual(["activity-1"], [item["id"] for item in third["activity"]])
        self.assertIsNone(third["next_cursor"])

        detail = get_issue(
            self.session, self.org_id, self.project_id, issue.id, activity_limit=2)
        self.assertEqual(
            ["activity-5", "activity-4"],
            [item["id"] for item in detail["recent_activity"]],
        )

    def test_cross_tenant_and_wrong_project_reads_are_404(self):
        issue = self._issue(title="Private", state="open")
        self._finding(self.scan, title="Private finding")
        self.session.commit()

        with self.assertRaises(IssueRejected) as read:
            get_issue(self.session, self.other_org_id, self.other_project_id, issue.id)
        self.assertEqual(404, read.exception.status)

        with self.assertRaises(IssueRejected) as wrong_project:
            get_issue(self.session, self.org_id, self.project2_id, issue.id)
        self.assertEqual(404, wrong_project.exception.status)

        with self.assertRaises(IssueRejected) as timeline:
            list_issue_activity(
                self.session, self.other_org_id, self.other_project_id, issue.id)
        self.assertEqual(404, timeline.exception.status)

        with self.assertRaises(IssueRejected) as update:
            update_issue(
                self.session, self.other_org_id, self.other_project_id, issue.id,
                actor_id=self.outsider_user.id, actor_role="owner",
                expected_version=issue.version, changes={"title": "Stolen"},
            )
        self.assertEqual(404, update.exception.status)

        with self.assertRaises(IssueRejected) as comment:
            add_issue_comment(
                self.session, self.other_org_id, self.other_project_id, issue.id,
                actor_id=self.outsider_user.id, actor_role="owner",
                text="Stolen comment", idempotency_key="cross-tenant-key",
            )
        self.assertEqual(404, comment.exception.status)

    def test_constants_match_the_public_contract(self):
        self.assertEqual(
            ("open", "in_progress", "ready_for_review", "resolved",
             "accepted_risk", "false_positive"),
            ISSUE_STATES,
        )
        self.assertEqual(("critical", "high", "medium", "low", "info"), SEVERITIES)
        self.assertEqual({"owner", "security_engineer"}, WRITE_ROLES)


if __name__ == "__main__":
    unittest.main()
