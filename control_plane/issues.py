"""Tenant-scoped findings inbox: observations, issue triage, and history.

The public HTTP layer maps :class:`IssueRejected` to its ``status`` attribute.
Every function here leaves the transaction open; callers own commit/rollback.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from .models import (
    AuditEvent,
    IssueActivity,
    IssueFingerprint,
    IssueObservation,
    Membership,
    Project,
    ProjectIssue,
    Scan,
    ScanFinding,
    new_uuid,
    utcnow,
)


ISSUE_STATES = (
    "open", "in_progress", "ready_for_review", "resolved", "accepted_risk", "false_positive",
)
SEVERITIES = ("critical", "high", "medium", "low", "info")
WRITE_ROLES = {"owner", "security_engineer"}

CLOSED_ISSUE_STATES = frozenset({"resolved", "accepted_risk", "false_positive"})
UPDATABLE_FIELDS = frozenset({
    "title", "severity", "triage_state", "assignee_membership_id", "due_at",
})
DUE_SOON_DAYS = 7
DEFAULT_LIST_LIMIT = 25
MAX_LIST_LIMIT = 100
ALLOWED_ACTIONS = (
    "update", "comment", "assign", "set_due", "resolve", "accept_risk",
    "mark_false_positive", "reopen",
)


class IssueRejected(ValueError):
    """A caller-visible validation, permission, or conflict failure."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# ---------------------------------------------------------------------------
# Fingerprints


def _normalize_path(value: object) -> str | None:
    """Return a canonical POSIX relative path, or ``None`` if it is unsafe."""
    if not isinstance(value, str) or not value or value != value.strip():
        return None
    if "\x00" in value or "\\" in value:
        return None
    # Absolute POSIX paths and Windows drive paths are not repository-relative.
    if value.startswith("/"):
        return None
    if len(value) >= 2 and value[1] == ":" and value[0].isalpha():
        return None
    while value.startswith("./"):
        value = value[2:]
    if value in {"", "."}:
        return None
    segments = value.split("/")
    if any(segment == ".." for segment in segments):
        return None
    normalized_segments = [segment for segment in segments if segment not in {"", "."}]
    if not normalized_segments:
        return None
    return "/".join(normalized_segments)


def _metadata_component(value: object) -> str | None:
    """Return a stable metadata component; ``None`` means it is untrustworthy."""
    if value is None:
        return ""
    if not isinstance(value, str):
        return None
    if "\x00" in value or "|" in value:
        return None
    return value


def fingerprint_for_finding(finding: ScanFinding) -> tuple[str | None, int, str]:
    """Derive a matching key only from trustworthy, normalized metadata.

    Line numbers and raw evidence are deliberately excluded so that the same
    defect keeps its identity across scans. Findings without a usable rule and
    location/package identity remain legacy observations with no shared key.
    """
    rule_id = getattr(finding, "rule_id", None)
    if not isinstance(rule_id, str) or not rule_id.strip():
        return None, 1, "legacy"
    if "\x00" in rule_id or "|" in rule_id:
        return None, 1, "legacy"

    raw_path = getattr(finding, "path", None)
    verified = bool(getattr(finding, "location_verified", False))
    package_name = getattr(finding, "package_name", None)

    path = ""
    if raw_path not in (None, ""):
        if not verified:
            # An unverified path must never contribute to issue identity.
            path = ""
        else:
            normalized = _normalize_path(raw_path)
            if normalized is None:
                return None, 1, "legacy"
            path = normalized

    has_path = bool(path)
    has_package = isinstance(package_name, str) and bool(package_name)
    if not (has_path or has_package):
        return None, 1, "legacy"

    symbol = _metadata_component(getattr(finding, "symbol", None))
    package = _metadata_component(package_name)
    package_version = _metadata_component(getattr(finding, "package_version", None))
    if symbol is None or package is None or package_version is None:
        return None, 1, "legacy"

    material = f"pentrai/v1|{rule_id}|{path}|{symbol}|{package}|{package_version}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest(), 1, "fingerprint"


# ---------------------------------------------------------------------------
# Observation attachment


def _finding_title(finding: ScanFinding) -> str:
    for candidate in (getattr(finding, "title", None), getattr(finding, "rule_id", None)):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()[:200]
    return "Untitled finding"


def _finding_severity(finding: ScanFinding) -> str:
    severity = getattr(finding, "severity", None)
    return severity if isinstance(severity, str) and severity in SEVERITIES else "medium"


def _require_scan_scope(session: Session, scan: Scan, finding: ScanFinding) -> None:
    if scan is None or finding is None:
        raise IssueRejected("scan or finding not found", 404)
    if (finding.scan_id != scan.id
            or finding.organization_id != scan.organization_id):
        raise IssueRejected("finding is not part of this scan", 404)
    project = session.scalar(select(Project.id).where(
        Project.id == scan.project_id,
        Project.organization_id == scan.organization_id,
    ))
    if project is None:
        raise IssueRejected("scan project not found", 404)


def attach_finding_issue(
    session: Session,
    scan: Scan,
    finding: ScanFinding,
    *,
    actor_id: str = "pentrai-collector",
    now: datetime | None = None,
) -> IssueObservation:
    """Attach one scan finding to a durable project issue.

    Replays are idempotent on the unique ``scan_finding_id``. Findings with a
    trustworthy fingerprint join the existing issue for that key; otherwise a
    new legacy issue is created so that unrelated observations never merge.
    """
    _require_scan_scope(session, scan, finding)

    existing = session.scalar(select(IssueObservation).where(
        IssueObservation.scan_finding_id == finding.id,
    ))
    if existing is not None:
        if (existing.organization_id != scan.organization_id
                or existing.project_id != scan.project_id):
            raise IssueRejected("finding observation belongs to another scope", 404)
        return existing

    now = now or utcnow()
    fingerprint, fingerprint_version, match_method = fingerprint_for_finding(finding)
    finding.fingerprint = fingerprint
    finding.fingerprint_version = fingerprint_version

    issue_id: str
    if fingerprint is not None:
        matched = session.scalar(select(IssueFingerprint).where(
            IssueFingerprint.organization_id == scan.organization_id,
            IssueFingerprint.project_id == scan.project_id,
            IssueFingerprint.version == fingerprint_version,
            IssueFingerprint.fingerprint == fingerprint,
        ))
        if matched is not None:
            issue_id = matched.issue_id
        else:
            issue_id = new_uuid()
            session.add(ProjectIssue(
                id=issue_id,
                organization_id=scan.organization_id,
                project_id=scan.project_id,
                title=_finding_title(finding),
                severity=_finding_severity(finding),
                triage_state="open",
                created_at=now,
                updated_at=now,
            ))
            session.add(IssueFingerprint(
                organization_id=scan.organization_id,
                project_id=scan.project_id,
                version=fingerprint_version,
                fingerprint=fingerprint,
                issue_id=issue_id,
                created_at=now,
            ))
    else:
        issue_id = new_uuid()
        session.add(ProjectIssue(
            id=issue_id,
            organization_id=scan.organization_id,
            project_id=scan.project_id,
            title=_finding_title(finding),
            severity=_finding_severity(finding),
            triage_state="open",
            created_at=now,
            updated_at=now,
        ))

    observation = IssueObservation(
        organization_id=scan.organization_id,
        project_id=scan.project_id,
        issue_id=issue_id,
        scan_id=scan.id,
        scan_finding_id=finding.id,
        match_method=match_method,
        created_at=now,
    )
    session.add(observation)
    session.add(IssueActivity(
        organization_id=scan.organization_id,
        project_id=scan.project_id,
        issue_id=issue_id,
        actor_id=actor_id,
        event_type="observed",
        before_json=None,
        after_json={
            "scan_id": scan.id,
            "finding_id": finding.id,
            "match_method": match_method,
        },
        comment=None,
        idempotency_key=None,
        created_at=now,
    ))
    session.flush()
    return observation


def attach_scan_findings(
    session: Session,
    scan: Scan,
    findings: list[ScanFinding],
    *,
    now: datetime | None = None,
) -> list[IssueObservation]:
    """Attach every finding from one accepted scan result."""
    return [
        attach_finding_issue(session, scan, finding, now=now)
        for finding in findings
    ]


# ---------------------------------------------------------------------------
# Serialization and cursor helpers


def _iso(value: datetime | None) -> str | None:
    return None if value is None else value.isoformat()


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _encode_cursor(timestamp: datetime, identifier: str) -> str:
    payload = json.dumps(
        {"ts": _as_utc(timestamp).isoformat(), "id": identifier},
        separators=(",", ":"), sort_keys=True,
    ).encode("utf-8")
    return base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")


def _decode_cursor(cursor: str) -> tuple[datetime, str]:
    if not isinstance(cursor, str) or not cursor or len(cursor) > 2048:
        raise IssueRejected("invalid cursor", 400)
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        raw = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
        raise IssueRejected("invalid cursor", 400) from exc
    if not isinstance(data, dict) or set(data) != {"ts", "id"}:
        raise IssueRejected("invalid cursor", 400)
    if not isinstance(data["id"], str) or not data["id"]:
        raise IssueRejected("invalid cursor", 400)
    try:
        timestamp = datetime.fromisoformat(data["ts"])
    except (TypeError, ValueError) as exc:
        raise IssueRejected("invalid cursor", 400) from exc
    return _as_utc(timestamp), data["id"]


def _validate_limit(limit: int | None, *, default: int = DEFAULT_LIST_LIMIT) -> int:
    if limit is None:
        return default
    if type(limit) is not int or not 1 <= limit <= MAX_LIST_LIMIT:
        raise IssueRejected("limit must be between 1 and 100", 400)
    return limit


def _scoped_issue(
    session: Session,
    organization_id: str,
    project_id: str,
    issue_id: str,
    *,
    lock: bool = False,
) -> ProjectIssue:
    statement = select(ProjectIssue).where(
        ProjectIssue.id == issue_id,
        ProjectIssue.organization_id == organization_id,
        ProjectIssue.project_id == project_id,
    )
    if lock:
        statement = statement.with_for_update()
    issue = session.scalar(statement)
    if issue is None:
        raise IssueRejected("issue not found", 404)
    return issue


def _require_write_role(actor_role: str) -> None:
    if actor_role not in WRITE_ROLES:
        raise IssueRejected("owner or security engineer role required", 403)


def _issue_summary(issue: ProjectIssue, observation_count: int,
                   last_observed_at: datetime | None,
                   last_scan_id: str | None) -> dict[str, object]:
    return {
        "id": issue.id,
        "title": issue.title,
        "severity": issue.severity,
        "triage_state": issue.triage_state,
        "assignee_membership_id": issue.assignee_membership_id,
        "due_at": _iso(issue.due_at),
        "version": issue.version,
        "created_at": _iso(issue.created_at),
        "updated_at": _iso(issue.updated_at),
        "observation_count": observation_count,
        "last_observed_at": _iso(last_observed_at),
        "last_scan_id": last_scan_id,
    }


def _activity_dict(activity: IssueActivity) -> dict[str, object]:
    return {
        "id": activity.id,
        "issue_id": activity.issue_id,
        "actor_id": activity.actor_id,
        "event_type": activity.event_type,
        "before_json": activity.before_json,
        "after_json": activity.after_json,
        "comment": activity.comment,
        "created_at": _iso(activity.created_at),
    }


def _scan_state_value(value: object) -> object:
    return getattr(value, "value", value)


def _like_pattern(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped.lower()}%"


# ---------------------------------------------------------------------------
# Reads


def list_issues(
    session: Session,
    organization_id: str,
    project_id: str,
    *,
    state: str | None = None,
    severity: str | None = None,
    owner: str | None = None,
    due: str | None = None,
    query: str | None = None,
    cursor: str | None = None,
    limit: int = DEFAULT_LIST_LIMIT,
) -> dict[str, object]:
    """Return a tenant-scoped, filtered, cursor-paginated issue summary page."""
    limit = _validate_limit(limit)
    if state is not None and state not in ISSUE_STATES:
        raise IssueRejected("unsupported issue state", 400)
    if severity is not None and severity not in SEVERITIES:
        raise IssueRejected("unsupported severity", 400)
    if owner is not None and (not isinstance(owner, str) or not owner):
        raise IssueRejected("owner must be a membership id or 'unassigned'", 400)
    if due is not None and due not in {"overdue", "due_soon", "none"}:
        raise IssueRejected("unsupported due filter", 400)
    if query is not None and not isinstance(query, str):
        raise IssueRejected("query must be text", 400)

    observation_stats = (
        select(
            IssueObservation.issue_id.label("issue_id"),
            func.count(IssueObservation.id).label("observation_count"),
            func.max(IssueObservation.created_at).label("last_observed_at"),
        )
        .where(
            IssueObservation.organization_id == organization_id,
            IssueObservation.project_id == project_id,
        )
        .group_by(IssueObservation.issue_id)
        .subquery()
    )
    last_scan_id = (
        select(IssueObservation.scan_id)
        .where(IssueObservation.issue_id == ProjectIssue.id)
        .order_by(IssueObservation.created_at.desc(), IssueObservation.id.desc())
        .limit(1)
        .correlate(ProjectIssue)
        .scalar_subquery()
    )

    statement = (
        select(
            ProjectIssue,
            func.coalesce(observation_stats.c.observation_count, 0),
            observation_stats.c.last_observed_at,
            last_scan_id,
        )
        .outerjoin(
            observation_stats,
            observation_stats.c.issue_id == ProjectIssue.id,
        )
        .where(
            ProjectIssue.organization_id == organization_id,
            ProjectIssue.project_id == project_id,
        )
    )

    if state is not None:
        statement = statement.where(ProjectIssue.triage_state == state)
    if severity is not None:
        statement = statement.where(ProjectIssue.severity == severity)
    if owner is not None:
        if owner == "unassigned":
            statement = statement.where(ProjectIssue.assignee_membership_id.is_(None))
        else:
            statement = statement.where(ProjectIssue.assignee_membership_id == owner)
    if due is not None:
        now = utcnow()
        if due == "overdue":
            statement = statement.where(
                ProjectIssue.due_at.is_not(None), ProjectIssue.due_at < now,
            )
        elif due == "due_soon":
            statement = statement.where(
                ProjectIssue.due_at.is_not(None),
                ProjectIssue.due_at >= now,
                ProjectIssue.due_at <= now + timedelta(days=DUE_SOON_DAYS),
            )
        else:
            statement = statement.where(ProjectIssue.due_at.is_(None))
    if query is not None and query.strip():
        statement = statement.where(
            func.lower(ProjectIssue.title).like(_like_pattern(query.strip()), escape="\\")
        )
    if cursor is not None:
        cursor_ts, cursor_id = _decode_cursor(cursor)
        statement = statement.where(or_(
            ProjectIssue.updated_at < cursor_ts,
            and_(
                ProjectIssue.updated_at == cursor_ts,
                ProjectIssue.id < cursor_id,
            ),
        ))

    statement = statement.order_by(
        ProjectIssue.updated_at.desc(), ProjectIssue.id.desc(),
    ).limit(limit + 1)
    rows = session.execute(statement).all()

    has_more = len(rows) > limit
    visible = rows[:limit]
    issues = [
        _issue_summary(issue, int(count or 0), last_observed, scan_id)
        for issue, count, last_observed, scan_id in visible
    ]
    next_cursor = None
    if has_more and visible:
        last_issue = visible[-1][0]
        next_cursor = _encode_cursor(last_issue.updated_at, last_issue.id)
    return {"issues": issues, "next_cursor": next_cursor}


def get_issue(
    session: Session,
    organization_id: str,
    project_id: str,
    issue_id: str,
    *,
    activity_limit: int = 10,
) -> dict[str, object]:
    """Return one issue with its observations, linked scans, and recent history."""
    if type(activity_limit) is not int or not 1 <= activity_limit <= MAX_LIST_LIMIT:
        raise IssueRejected("activity_limit must be between 1 and 100", 400)
    issue = _scoped_issue(session, organization_id, project_id, issue_id)

    observation_rows = session.execute(
        select(IssueObservation, ScanFinding, Scan)
        .join(ScanFinding, IssueObservation.scan_finding_id == ScanFinding.id)
        .join(Scan, IssueObservation.scan_id == Scan.id)
        .where(
            IssueObservation.organization_id == organization_id,
            IssueObservation.project_id == project_id,
            IssueObservation.issue_id == issue.id,
        )
        .order_by(IssueObservation.created_at.desc(), IssueObservation.id.desc())
        .limit(50)
    ).all()

    observations = []
    linked_scan_ids: list[str] = []
    for observation, finding, scan in observation_rows:
        if observation.scan_id not in linked_scan_ids:
            linked_scan_ids.append(observation.scan_id)
        observations.append({
            "scan_id": observation.scan_id,
            "scan_state": _scan_state_value(scan.state),
            "title": finding.title,
            "severity": finding.severity,
            "path": finding.path,
            "start_line": finding.start_line,
            "state": finding.state,
            "created_at": _iso(observation.created_at),
        })

    activity = session.scalars(
        select(IssueActivity)
        .where(
            IssueActivity.organization_id == organization_id,
            IssueActivity.project_id == project_id,
            IssueActivity.issue_id == issue.id,
        )
        .order_by(IssueActivity.created_at.desc(), IssueActivity.id.desc())
        .limit(activity_limit)
    ).all()

    observation_count = session.scalar(
        select(func.count()).select_from(IssueObservation).where(
            IssueObservation.organization_id == organization_id,
            IssueObservation.project_id == project_id,
            IssueObservation.issue_id == issue.id,
        )
    ) or 0
    last_observation = observation_rows[0][0] if observation_rows else None

    return {
        "id": issue.id,
        "organization_id": issue.organization_id,
        "project_id": issue.project_id,
        "title": issue.title,
        "severity": issue.severity,
        "triage_state": issue.triage_state,
        "assignee_membership_id": issue.assignee_membership_id,
        "due_at": _iso(issue.due_at),
        "version": issue.version,
        "created_at": _iso(issue.created_at),
        "updated_at": _iso(issue.updated_at),
        "observation_count": int(observation_count),
        "last_observed_at": (
            _iso(last_observation.created_at) if last_observation is not None else None
        ),
        "last_scan_id": last_observation.scan_id if last_observation is not None else None,
        "observations": observations,
        "linked_scan_ids": linked_scan_ids,
        "recent_activity": [_activity_dict(item) for item in activity],
        "allowed_actions": list(ALLOWED_ACTIONS),
    }


def list_issue_activity(
    session: Session,
    organization_id: str,
    project_id: str,
    issue_id: str,
    *,
    cursor: str | None = None,
    limit: int = DEFAULT_LIST_LIMIT,
) -> dict[str, object]:
    """Return the issue timeline in stable newest-first cursor order."""
    limit = _validate_limit(limit)
    issue = _scoped_issue(session, organization_id, project_id, issue_id)

    statement = select(IssueActivity).where(
        IssueActivity.organization_id == organization_id,
        IssueActivity.project_id == project_id,
        IssueActivity.issue_id == issue.id,
    )
    if cursor is not None:
        cursor_ts, cursor_id = _decode_cursor(cursor)
        statement = statement.where(or_(
            IssueActivity.created_at < cursor_ts,
            and_(
                IssueActivity.created_at == cursor_ts,
                IssueActivity.id < cursor_id,
            ),
        ))
    statement = statement.order_by(
        IssueActivity.created_at.desc(), IssueActivity.id.desc(),
    ).limit(limit + 1)
    rows = session.scalars(statement).all()

    has_more = len(rows) > limit
    visible = rows[:limit]
    next_cursor = None
    if has_more and visible:
        next_cursor = _encode_cursor(visible[-1].created_at, visible[-1].id)
    return {
        "activity": [_activity_dict(item) for item in visible],
        "next_cursor": next_cursor,
    }


# ---------------------------------------------------------------------------
# Mutations


def _coerce_due_at(value: object) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return _as_utc(value)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise IssueRejected("due_at must be an ISO-8601 timestamp", 400) from exc
        return _as_utc(parsed)
    raise IssueRejected("due_at must be an ISO-8601 timestamp or null", 400)


def _coerce_changes(
    session: Session, organization_id: str, changes: dict[str, object],
) -> dict[str, object]:
    if not isinstance(changes, dict):
        raise IssueRejected("changes must be an object", 400)
    unknown = set(changes) - UPDATABLE_FIELDS
    if unknown:
        raise IssueRejected("unsupported issue field: " + ", ".join(sorted(unknown)), 400)
    if not changes:
        raise IssueRejected("no issue fields supplied", 400)

    normalized: dict[str, object] = {}
    if "title" in changes:
        title = changes["title"]
        if not isinstance(title, str):
            raise IssueRejected("title must be text", 400)
        title = title.strip()
        if not 1 <= len(title) <= 200:
            raise IssueRejected("title must be between 1 and 200 characters", 400)
        normalized["title"] = title
    if "severity" in changes:
        severity = changes["severity"]
        if severity not in SEVERITIES:
            raise IssueRejected("unsupported severity", 400)
        normalized["severity"] = severity
    if "triage_state" in changes:
        state = changes["triage_state"]
        if state not in ISSUE_STATES:
            raise IssueRejected("unsupported issue state", 400)
        normalized["triage_state"] = state
    if "assignee_membership_id" in changes:
        assignee = changes["assignee_membership_id"]
        if assignee is not None:
            if not isinstance(assignee, str) or not assignee:
                raise IssueRejected("assignee must be an active membership or null", 400)
            membership = session.scalar(select(Membership.id).where(
                Membership.id == assignee,
                Membership.organization_id == organization_id,
            ))
            if membership is None:
                raise IssueRejected("assignee must be an active membership in this organization", 400)
        normalized["assignee_membership_id"] = assignee
    if "due_at" in changes:
        normalized["due_at"] = _coerce_due_at(changes["due_at"])
    return normalized


def _comparable(field: str, value: object) -> object:
    if field == "due_at" and value is not None:
        return _as_utc(value)  # type: ignore[arg-type]
    return value


def _activity_value(field: str, value: object) -> object:
    if field == "due_at":
        return _iso(value)  # type: ignore[arg-type]
    return value


def update_issue(
    session: Session,
    organization_id: str,
    project_id: str,
    issue_id: str,
    *,
    actor_id: str,
    actor_role: str,
    expected_version: int,
    changes: dict[str, object],
    reason: str | None = None,
) -> ProjectIssue:
    """Apply one optimistic-concurrency triage update and append history."""
    _require_write_role(actor_role)
    if type(expected_version) is not int:
        raise IssueRejected("expected_version is required", 400)

    issue = _scoped_issue(session, organization_id, project_id, issue_id, lock=True)
    if expected_version != issue.version:
        raise IssueRejected("issue version conflict", 409)

    normalized = _coerce_changes(session, organization_id, changes)
    if (normalized.get("triage_state") == "accepted_risk"
            and actor_role != "owner"):
        raise IssueRejected("only an owner can accept risk", 403)

    reason_text: str | None = None
    if reason is not None:
        if not isinstance(reason, str):
            raise IssueRejected("reason must be text", 400)
        reason_text = reason.strip() or None
        if reason_text is not None and len(reason_text) > 2000:
            raise IssueRejected("reason must be at most 2000 characters", 400)

    old_state = issue.triage_state
    new_state = normalized.get("triage_state", old_state)
    state_change = new_state != old_state
    requires_reason = (
        state_change and (
            new_state in CLOSED_ISSUE_STATES
            or old_state in CLOSED_ISSUE_STATES
        )
    )
    if requires_reason and reason_text is None:
        raise IssueRejected("a reason is required for this triage change", 400)

    changed_fields = [
        field for field, value in normalized.items()
        if _comparable(field, getattr(issue, field)) != _comparable(field, value)
    ]
    if not changed_fields:
        return issue

    before_json = {
        field: _activity_value(field, getattr(issue, field)) for field in changed_fields
    }
    for field in normalized:
        setattr(issue, field, normalized[field])
    after_json = {
        field: _activity_value(field, getattr(issue, field)) for field in changed_fields
    }

    event_type = "state_changed" if "triage_state" in changed_fields else "updated"
    issue.version += 1
    issue.updated_at = utcnow()

    session.add(IssueActivity(
        organization_id=organization_id,
        project_id=project_id,
        issue_id=issue.id,
        actor_id=actor_id,
        event_type=event_type,
        before_json=before_json,
        after_json=after_json,
        comment=reason_text,
        idempotency_key=None,
        created_at=issue.updated_at,
    ))
    session.add(AuditEvent(
        organization_id=organization_id,
        scan_id=None,
        actor_id=actor_id,
        action="issue.update",
        payload={"issue_id": issue.id, "fields": changed_fields},
    ))
    session.flush()
    return issue


def _validate_comment_text(text: object) -> str:
    if not isinstance(text, str):
        raise IssueRejected("comment must be text", 400)
    if any(ord(char) < 32 and char not in "\n\r\t" for char in text):
        raise IssueRejected("comment must be plain text", 400)
    clean = text.strip()
    if not 1 <= len(clean) <= 2000:
        raise IssueRejected("comment must be between 1 and 2000 characters", 400)
    return clean


def _validate_idempotency_key(key: object) -> str:
    if not isinstance(key, str) or not key.strip() or len(key) > 200:
        raise IssueRejected("idempotency key must be between 1 and 200 characters", 400)
    if any(ord(char) < 32 for char in key):
        raise IssueRejected("invalid idempotency key", 400)
    return key


def add_issue_comment(
    session: Session,
    organization_id: str,
    project_id: str,
    issue_id: str,
    *,
    actor_id: str,
    actor_role: str,
    text: str,
    idempotency_key: str,
) -> IssueActivity:
    """Append a bounded plain-text comment, replaying the same key safely."""
    _require_write_role(actor_role)
    clean = _validate_comment_text(text)
    key = _validate_idempotency_key(idempotency_key)
    issue = _scoped_issue(session, organization_id, project_id, issue_id)

    existing = session.scalar(select(IssueActivity).where(
        IssueActivity.issue_id == issue.id,
        IssueActivity.idempotency_key == key,
    ))
    if existing is not None:
        if existing.event_type == "comment" and existing.comment == clean:
            return existing
        raise IssueRejected("idempotency key reused with a different payload", 409)

    activity = IssueActivity(
        organization_id=organization_id,
        project_id=project_id,
        issue_id=issue.id,
        actor_id=actor_id,
        event_type="comment",
        before_json=None,
        after_json=None,
        comment=clean,
        idempotency_key=key,
    )
    session.add(activity)
    session.flush()
    session.add(AuditEvent(
        organization_id=organization_id,
        scan_id=None,
        actor_id=actor_id,
        action="issue.comment",
        payload={"issue_id": issue.id, "activity_id": activity.id},
    ))
    session.flush()
    return activity
