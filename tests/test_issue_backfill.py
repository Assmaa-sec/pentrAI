from __future__ import annotations

import unittest

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from control_plane.models import Base, IssueObservation, Organization, Project, Scan, ScanFinding
from scripts.backfill_issues import backfill_issues


class IssueBackfillTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite+pysqlite://", poolclass=StaticPool,
                                    connect_args={"check_same_thread": False})
        Base.metadata.create_all(self.engine)
        with Session(self.engine) as session:
            org = Organization(name="Backfill org")
            session.add(org)
            session.flush()
            project = Project(organization_id=org.id, name="Project")
            session.add(project)
            session.flush()
            scan = Scan(organization_id=org.id, project_id=project.id,
                        source_digest="a" * 64, scope_digest="b" * 64, profile="quick")
            session.add(scan)
            session.flush()
            for index in range(3):
                session.add(ScanFinding(
                    organization_id=org.id, scan_id=scan.id, state="detected",
                    source="hexstrike", dependency="", advisory_id=f"HS-{index}",
                    source_manifest="", scanner_version="HexStrike MCP",
                    database_version="", scanner_output_sha256="c" * 64,
                    title=f"Finding {index}", severity="medium",
                    explanation="fixture", evidence_sha256=["c" * 64],
                ))
            session.commit()
            self.org_id, self.project_id = org.id, project.id

    def tearDown(self):
        self.engine.dispose()

    def test_backfill_is_batched_and_idempotent(self):
        with Session(self.engine) as session:
            self.assertEqual(3, backfill_issues(session, self.org_id, batch_size=2))
            observations = session.scalars(select(IssueObservation).where(
                IssueObservation.organization_id == self.org_id)).all()
            self.assertEqual(3, len(observations))
            self.assertEqual(0, backfill_issues(session, self.org_id, batch_size=2))


if __name__ == "__main__":
    unittest.main()
