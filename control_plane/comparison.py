"""Project baselines and coverage-aware assessment comparison.

The service trusts its caller for authentication and authorization, but it always
enforces organization and project boundaries itself. It never mutates findings or
triage state; comparison is a read-only classification of two persisted scans.
"""

from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import (
    AuditEvent,
    IssueObservation,
    Project,
    ProjectSettings,
    Scan,
    ScanFinding,
    ScanReport,
    ScanState,
    utcnow,
)


class ComparisonRejected(ValueError):
    """A comparison request that cannot be served in the requested scope."""

    def __init__(self, message: str, status: int) -> None:
        super().__init__(message)
        self.status = status


_COMPARISON_GROUPS = ("new_observation", "recurring", "not_observed", "coverage_unknown")
_FINISHED_CANDIDATE_STATES = frozenset(
    {ScanState.COMPLETED, ScanState.FAILED, ScanState.CANCELLED}
)
_PARTIAL_CANDIDATE_STATES = frozenset({ScanState.FAILED, ScanState.CANCELLED})


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _scope_type(scan: Scan) -> str:
    """Return the structural scope signature for a scan.

    A source scan submitted with a website target is combined; a website scan
    created without a source artifact is website-only. Everything else is source.
    """
    if scan.target_url and scan.source_artifact_id:
        return "combined"
    if scan.target_url:
        return "website"
    return "source"


def _origin(url: str | None) -> tuple[str, str] | None:
    if not url:
        return None
    parts = urlsplit(url)
    if not parts.scheme or not parts.netloc:
        return None
    return parts.scheme.lower(), parts.netloc.lower()


def _report_kind(report: ScanReport | None) -> str | None:
    if report is None:
        return None
    return report.kind or "complete"


def _coverage_parts(report: ScanReport | None) -> tuple[set[str], bool, bool]:
    """Return (partitions, complete, informative) for a report's coverage."""
    coverage = getattr(report, "coverage", None) if report is not None else None
    if not isinstance(coverage, dict) or not coverage:
        return set(), False, False
    raw_parts = coverage.get("partitions")
    partitions: set[str] = set()
    if isinstance(raw_parts, list):
        for item in raw_parts:
            if isinstance(item, str) and item.strip():
                partitions.add(item.strip())
    complete = coverage.get("complete") is True
    return partitions, complete, bool(partitions) or complete


def _comparable_coverage(
    baseline_report: ScanReport | None, candidate_report: ScanReport | None
) -> bool:
    """Whether both reports describe enough overlapping review coverage.

    Absence of coverage data is an unknown result, never an inferred fix. A
    comparison is only usable when both sides are informative and either share a
    reviewed partition or both explicitly claim complete coverage.
    """
    baseline_parts, baseline_complete, baseline_informative = _coverage_parts(baseline_report)
    candidate_parts, candidate_complete, candidate_informative = _coverage_parts(candidate_report)
    if not (baseline_informative and candidate_informative):
        return False
    if baseline_complete and candidate_complete:
        return True
    return bool(baseline_parts & candidate_parts)


def _load_scan(
    session: Session, organization_id: str, project_id: str, scan_id: str
) -> Scan:
    scan = session.scalar(select(Scan).where(
        Scan.id == scan_id, Scan.organization_id == organization_id,
    ))
    if scan is None:
        raise ComparisonRejected("scan not found", 404)
    if scan.project_id != project_id:
        raise ComparisonRejected("scan does not belong to this project", 400)
    return scan


def _load_report(session: Session, organization_id: str, scan_id: str) -> ScanReport | None:
    return session.scalar(select(ScanReport).where(
        ScanReport.organization_id == organization_id, ScanReport.scan_id == scan_id,
    ))


def _summary(scan: Scan, report: ScanReport | None) -> dict[str, object]:
    return {
        "scan_id": scan.id,
        "report_kind": _report_kind(report),
        "partial_reason": report.partial_reason if report is not None else None,
        "scope_type": _scope_type(scan),
        "target_url": scan.target_url,
        "source_digest": scan.source_digest,
        "profile": scan.profile,
        "model_id": scan.model_id,
        "state": scan.state.value,
        "created_at": _iso(scan.created_at),
    }


def set_baseline(
    session: Session,
    organization_id: str,
    project_id: str,
    scan_id: str,
    *,
    actor_id: str,
    expected_version: int,
) -> ProjectSettings:
    """Select a completed project scan as the shared baseline.

    The caller owns the transaction. This function locks the project settings row,
    checks the optimistic version, writes the baseline and an audit event, and
    flushes without committing.
    """
    if (not isinstance(expected_version, int) or isinstance(expected_version, bool)
            or expected_version < 0):
        raise ComparisonRejected("expected version must be a non-negative integer", 400)

    project = session.scalar(select(Project).where(
        Project.id == project_id, Project.organization_id == organization_id,
    ))
    if project is None:
        raise ComparisonRejected("project not found", 404)

    scan = _load_scan(session, organization_id, project_id, scan_id)
    if scan.state != ScanState.COMPLETED:
        raise ComparisonRejected("baseline scan must be completed", 409)
    if not scan.target_url and not scan.source_digest:
        raise ComparisonRejected("baseline scan has no comparable scope", 400)

    settings = session.scalar(select(ProjectSettings).where(
        ProjectSettings.project_id == project_id,
    ).with_for_update())
    if settings is None:
        if expected_version != 0:
            raise ComparisonRejected("baseline version conflict", 409)
        settings = ProjectSettings(
            project_id=project_id,
            organization_id=organization_id,
            baseline_scan_id=scan_id,
            baseline_actor_id=actor_id,
            version=1,
            updated_at=utcnow(),
        )
        session.add(settings)
    else:
        if settings.organization_id != organization_id:
            raise ComparisonRejected("project not found", 404)
        if settings.version != expected_version:
            raise ComparisonRejected("baseline version conflict", 409)
        settings.baseline_scan_id = scan_id
        settings.baseline_actor_id = actor_id
        settings.version += 1
        settings.updated_at = utcnow()

    session.add(AuditEvent(
        organization_id=organization_id,
        scan_id=scan_id,
        actor_id=actor_id,
        action="project.baseline_set",
        payload={"scan_id": scan_id, "version": settings.version},
    ))
    session.flush()
    return settings


def get_baseline(
    session: Session, organization_id: str, project_id: str
) -> dict[str, object] | None:
    """Return the project's baseline pointer and a bounded scan summary."""
    settings = session.scalar(select(ProjectSettings).where(
        ProjectSettings.project_id == project_id,
        ProjectSettings.organization_id == organization_id,
    ))
    if settings is None or settings.baseline_scan_id is None:
        return None

    scan = session.scalar(select(Scan).where(
        Scan.id == settings.baseline_scan_id,
        Scan.organization_id == organization_id,
        Scan.project_id == project_id,
    ))
    summary = None
    report = None
    if scan is not None:
        report = _load_report(session, organization_id, scan.id)
        summary = _summary(scan, report)

    return {
        "project_id": settings.project_id,
        "baseline_scan_id": settings.baseline_scan_id,
        "baseline_actor_id": settings.baseline_actor_id,
        "version": settings.version,
        "updated_at": _iso(settings.updated_at),
        "baseline_scan": summary,
    }


def _stable_key(finding: ScanFinding, scan_id: str) -> str:
    fingerprint = (finding.fingerprint or "").strip()
    if fingerprint:
        return fingerprint
    return f"legacy:{scan_id}:{finding.id}"


def _findings(session: Session, organization_id: str, scan_id: str) -> list[ScanFinding]:
    return list(session.scalars(select(ScanFinding).where(
        ScanFinding.organization_id == organization_id,
        ScanFinding.scan_id == scan_id,
    ).order_by(ScanFinding.id)).all())


def _index_findings(findings: list[ScanFinding], scan_id: str) -> dict[str, ScanFinding]:
    index: dict[str, ScanFinding] = {}
    for finding in findings:
        index.setdefault(_stable_key(finding, scan_id), finding)
    return index


def _issue_ids(
    session: Session, organization_id: str, project_id: str, finding_ids: list[str]
) -> dict[str, str]:
    if not finding_ids:
        return {}
    observations = session.scalars(select(IssueObservation).where(
        IssueObservation.organization_id == organization_id,
        IssueObservation.project_id == project_id,
        IssueObservation.scan_finding_id.in_(finding_ids),
    )).all()
    return {observation.scan_finding_id: observation.issue_id for observation in observations}


def _row(
    finding: ScanFinding,
    *,
    scan_id: str,
    report_kind: str | None,
    issue_by_finding: dict[str, str],
) -> dict[str, object]:
    return {
        "scan_id": scan_id,
        "finding_id": finding.id,
        "issue_id": issue_by_finding.get(finding.id),
        "title": finding.title,
        "severity": finding.severity,
        "state": finding.state,
        "path": finding.path,
        "start_line": finding.start_line,
        "rule_id": finding.rule_id,
        "package_name": finding.package_name,
        "package_version": finding.package_version,
        "location_verified": finding.location_verified,
        "fingerprint": finding.fingerprint,
        "report_kind": report_kind,
    }


def compare_scans(
    session: Session,
    organization_id: str,
    project_id: str,
    baseline_scan_id: str,
    candidate_scan_id: str,
    *,
    limit: int = 200,
) -> dict[str, object]:
    """Compare a completed baseline with a finished candidate scan.

    Both scans must belong to the requested organization and project. Coverage
    and scope determine eligibility; the result never asserts that an unobserved
    baseline finding was fixed.
    """
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise ComparisonRejected("limit must be a non-negative integer", 400)
    if baseline_scan_id == candidate_scan_id:
        raise ComparisonRejected("baseline and candidate scans must differ", 400)

    baseline = _load_scan(session, organization_id, project_id, baseline_scan_id)
    candidate = _load_scan(session, organization_id, project_id, candidate_scan_id)

    if baseline.state != ScanState.COMPLETED:
        raise ComparisonRejected("baseline scan must be completed", 409)
    if candidate.state not in _FINISHED_CANDIDATE_STATES:
        raise ComparisonRejected("candidate scan is not finished", 409)

    baseline_report = _load_report(session, organization_id, baseline.id)
    candidate_report = _load_report(session, organization_id, candidate.id)
    baseline_kind = _report_kind(baseline_report)
    candidate_kind = _report_kind(candidate_report)

    if (candidate.state in _PARTIAL_CANDIDATE_STATES
            and (candidate_report is None or candidate_kind != "partial")):
        raise ComparisonRejected("candidate scan requires a partial report", 409)

    warnings: list[str] = []
    eligible = True

    if baseline_report is None:
        eligible = False
        warnings.append("Baseline scan has no report, so the comparison is ineligible.")
    elif baseline_kind != "complete":
        eligible = False
        warnings.append(
            "Baseline report is partial, so the comparison cannot establish "
            "comparable coverage."
        )

    if candidate_report is None:
        eligible = False
        warnings.append("Candidate scan has no report, so the comparison is ineligible.")

    baseline_scope = _scope_type(baseline)
    candidate_scope = _scope_type(candidate)
    if baseline_scope != candidate_scope:
        eligible = False
        warnings.append(
            f"Scans have different scope types ({baseline_scope} versus "
            f"{candidate_scope}); comparison is ineligible."
        )
    elif baseline_scope in {"website", "combined"}:
        baseline_origin = _origin(baseline.target_url)
        candidate_origin = _origin(candidate.target_url)
        if baseline_origin is None or candidate_origin is None:
            eligible = False
            warnings.append("A website scan has no usable origin; comparison is ineligible.")
        elif baseline_origin != candidate_origin:
            eligible = False
            warnings.append(
                "Website scans target different origins; comparison is ineligible."
            )

    candidate_partial = candidate_kind == "partial"
    baseline_partial = baseline_kind == "partial"
    if candidate_partial:
        warnings.append(
            "Candidate report is partial; only recorded findings are shown, and "
            "no baseline finding can be treated as absent or fixed."
        )

    baseline_findings = _findings(session, organization_id, baseline.id)
    candidate_findings = _findings(session, organization_id, candidate.id)
    baseline_index = _index_findings(baseline_findings, baseline.id)
    candidate_index = _index_findings(candidate_findings, candidate.id)

    issue_by_finding = _issue_ids(
        session, organization_id, project_id,
        [finding.id for finding in baseline_findings + candidate_findings],
    )

    comparable = _comparable_coverage(baseline_report, candidate_report)
    groups: dict[str, list[dict[str, object]]] = {name: [] for name in _COMPARISON_GROUPS}

    for key in sorted(set(baseline_index) | set(candidate_index)):
        baseline_finding = baseline_index.get(key)
        candidate_finding = candidate_index.get(key)
        if baseline_finding is not None and candidate_finding is not None:
            groups["recurring"].append(_row(
                candidate_finding,
                scan_id=candidate.id,
                report_kind=candidate_kind,
                issue_by_finding=issue_by_finding,
            ))
        elif candidate_finding is not None:
            groups["new_observation"].append(_row(
                candidate_finding,
                scan_id=candidate.id,
                report_kind=candidate_kind,
                issue_by_finding=issue_by_finding,
            ))
        else:
            # Baseline-only rows are never inferred as fixed. They are only
            # "not_observed" with comparable recorded coverage from both reports,
            # and never when either report is partial.
            observed = (
                comparable
                and not candidate_partial
                and not baseline_partial
            )
            groups["not_observed" if observed else "coverage_unknown"].append(_row(
                baseline_finding,
                scan_id=baseline.id,
                report_kind=baseline_kind,
                issue_by_finding=issue_by_finding,
            ))

    counts: dict[str, int] = {
        "baseline_findings": len(baseline_index),
        "candidate_findings": len(candidate_index),
    }
    omitted = 0
    truncated: dict[str, list[dict[str, object]]] = {}
    for name in _COMPARISON_GROUPS:
        rows = groups[name]
        counts[name] = len(rows)
        truncated[name] = rows[:limit]
        omitted += max(0, len(rows) - limit)

    return {
        "baseline": _summary(baseline, baseline_report),
        "candidate": _summary(candidate, candidate_report),
        "eligible": eligible,
        "warnings": warnings,
        "counts": counts,
        "groups": truncated,
        "omitted": omitted,
    }
