"""Preserve bounded, clearly labelled results when a run stops early."""

from __future__ import annotations

import hashlib
import html
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .events import append_visible_event
from .models import AuditEvent, Scan, ScanEvent, ScanReport
from .source_review_modes import LOCAL_REVIEW_LABELS


def _reason_label(reason: str) -> str:
    return {
        "deadline": "the run exceeded its signed time limit",
        "cancelled": "the customer cancelled the assessment",
    }.get(reason, "the runner stopped before completing the assessment")


def create_partial_report(session: Session, scan: Scan, reason: str, *,
                          now: datetime | None = None) -> ScanReport:
    """Create one partial report from persisted progress; never a findings claim."""
    existing = session.scalar(select(ScanReport).where(ScanReport.scan_id == scan.id))
    if existing is not None:
        return existing
    now = now or datetime.now(timezone.utc)
    total_events = session.scalar(select(func.count()).select_from(ScanEvent).where(
        ScanEvent.scan_id == scan.id, ScanEvent.organization_id == scan.organization_id,
    )) or 0
    recent = session.scalars(select(ScanEvent).where(
        ScanEvent.scan_id == scan.id, ScanEvent.organization_id == scan.organization_id,
    ).order_by(ScanEvent.sequence.desc()).limit(40)).all()
    events = list(reversed(recent))
    label = LOCAL_REVIEW_LABELS.get(scan.profile, scan.profile)
    started = (scan.created_at.replace(tzinfo=timezone.utc)
               if scan.created_at.tzinfo is None else scan.created_at)
    elapsed = max(0, int((now - started).total_seconds()))
    source_line = (f"Source snapshot SHA-256: {scan.source_digest}"
                   if scan.source_artifact_id else "Source snapshot: none")
    website_line = (f"Approved website: {scan.target_url}"
                    if scan.target_url else "Approved website: none")
    lines = [
        "# PentrAI partial assessment",
        "",
        f"**Partial report.** This assessment ended because {_reason_label(reason)}. "
        "The agent did not complete its investigation, so only progress recorded before "
        "the stop is preserved here. This partial report does not assert a completed review.",
        "",
        f"- Assessment mode: {label}",
        f"- {source_line}",
        f"- {website_line}",
        f"- Declared scope: {scan.scope_note}",
        f"- Started at: {started.isoformat()}",
        f"- Elapsed time: {elapsed} seconds",
        f"- Recorded progress events: {total_events}",
        "",
        "## Recorded progress",
        "",
    ]
    if events:
        for event in events:
            lines.append(f"- {html.escape(event.summary)}")
    else:
        lines.append("- No progress events were recorded before the stop.")
    lines.extend([
        "",
        "## Coverage and limitation",
        "",
        "Coverage is limited to the submitted snapshot and the work recorded above. "
        "No validated findings are asserted in this partial report. "
        "This does not establish that the software is secure.",
        "",
    ])
    markdown = "\n".join(lines)
    digest = hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    report = ScanReport(organization_id=scan.organization_id, scan_id=scan.id,
                        markdown=markdown, sha256=digest, kind="partial",
                        partial_reason=reason if reason in {"deadline", "cancelled"} else None,
                        coverage={"complete": False, "partitions": [], "reason": reason})
    session.add(report)
    session.add(AuditEvent(
        organization_id=scan.organization_id, scan_id=scan.id, actor_id="report-harness",
        action="scan.partial_report", payload={"reason": reason, "report_sha256": digest},
    ))
    append_visible_event(session, scan.id, scan.organization_id, "report",
                         "Partial assessment report available")
    session.flush()
    return report
