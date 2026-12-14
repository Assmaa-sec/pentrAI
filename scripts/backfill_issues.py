"""Idempotently attach historical scan findings to project issues."""

from __future__ import annotations

import argparse
import os

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from control_plane.issues import attach_finding_issue
from control_plane.models import AuditEvent, IssueObservation, Scan, ScanFinding, utcnow


def backfill_issues(session: Session, organization_id: str, *,
                    project_id: str | None = None, batch_size: int = 200,
                    max_batches: int = 1000) -> int:
    """Process unattached findings in stable ID batches.

    The caller owns the transaction. Each batch is committed before the next
    batch starts, so a crash or restart repeats only the unobserved rows.
    """
    if not 1 <= batch_size <= 1000 or not 1 <= max_batches <= 10000:
        raise ValueError("invalid backfill bounds")
    attached = 0
    for _ in range(max_batches):
        query = select(ScanFinding, Scan).join(
            Scan, Scan.id == ScanFinding.scan_id,
        ).outerjoin(
            IssueObservation, IssueObservation.scan_finding_id == ScanFinding.id,
        ).where(
            ScanFinding.organization_id == organization_id,
            IssueObservation.id.is_(None),
        )
        if project_id is not None:
            query = query.where(ScanFinding.scan_id.in_(
                select(Scan.id).where(Scan.project_id == project_id)))
        rows = session.execute(query.order_by(ScanFinding.id).limit(batch_size)).all()
        if not rows:
            break
        for finding, scan in rows:
            attach_finding_issue(session, scan, finding)
            attached += 1
        session.add(AuditEvent(
            organization_id=organization_id, actor_id="issue-backfill",
            action="issues.backfill_batch",
            payload={"attached": len(rows), "project_id": project_id},
        ))
        session.commit()
    return attached


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--organization-id", required=True)
    parser.add_argument("--project-id")
    parser.add_argument("--batch-size", type=int, default=200)
    args = parser.parse_args()
    url = os.environ.get("PENTRAI_DATABASE_URL")
    if not url:
        parser.error("PENTRAI_DATABASE_URL is required")
    engine = create_engine(url, pool_pre_ping=True)
    with Session(engine) as session:
        count = backfill_issues(session, args.organization_id,
                                project_id=args.project_id, batch_size=args.batch_size)
    print(f"attached {count} historical findings to project issues", flush=True)


if __name__ == "__main__":
    main()
