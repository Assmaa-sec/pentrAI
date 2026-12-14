"""Authenticate and persist one HexStrike runner result without raw tool output."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import html
import hmac
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from pentrai_pipeline.agents.hexstrike_findings import FindingDraft
from pentrai_pipeline.source_review_mcp import SOURCE_REVIEW_TOOL_NAMES
from .events import append_visible_event
from .grants import GrantError, verify_grant
from .hexstrike_findings import persist_finding_drafts
from .credits import CreditRejected, settle_scan_credits
from .models import AuditEvent, OutboxEvent, RunnerLease, Scan, ScanFinding, ScanReport, ScanState
from .source_review_modes import LOCAL_REVIEW_LABELS


class RunnerResultRejected(ValueError):
    pass


def _sha256(value: object) -> bool:
    return (isinstance(value, str) and len(value) == 64
            and all(char in "0123456789abcdef" for char in value))


def _parse_payload(payload: object) -> tuple[dict, list[FindingDraft], str | None]:
    required = {"scan_id", "organization_id", "lease_id", "scope_digest", "usage", "events", "findings"}
    if (not isinstance(payload, dict) or not required <= payload.keys()
            or payload.keys() - required - {"report_markdown", "coverage"}):
        raise RunnerResultRejected("invalid runner result envelope")
    coverage = payload.get("coverage")
    if coverage is not None:
        if (not isinstance(coverage, dict)
                or set(coverage) - {"complete", "partitions", "notes"}
                or type(coverage.get("complete")) is not bool
                or not isinstance(coverage.get("partitions", []), list)
                or any(not isinstance(item, str) or len(item) > 500
                       for item in coverage.get("partitions", []))
                or not isinstance(coverage.get("notes", ""), str)
                or len(coverage.get("notes", "")) > 2000):
            raise RunnerResultRejected("invalid coverage metadata")
    report_markdown = payload.get("report_markdown")
    if (report_markdown is not None and (
            not isinstance(report_markdown, str) or not report_markdown.strip()
            or len(report_markdown.encode("utf-8")) > 2 * 1024 * 1024
            or any(ord(char) < 32 and char not in "\n\r\t" for char in report_markdown))):
        raise RunnerResultRejected("invalid agent report")
    if not _sha256(payload["scope_digest"]):
        raise RunnerResultRejected("invalid scope digest")
    try:
        for key in ("scan_id", "organization_id", "lease_id"):
            if not isinstance(payload[key], str) or str(UUID(payload[key])) != payload[key]:
                raise ValueError(key)
    except ValueError as exc:
        raise RunnerResultRejected("invalid runner identity") from exc
    usage = payload["usage"]
    if (not isinstance(usage, dict) or set(usage) - {
        "prompt_tokens", "completion_tokens", "total_tokens"
    } or any(type(value) is not int or value < 0 or value > 10_000_000
             for value in usage.values())):
        raise RunnerResultRejected("invalid model usage")
    events = payload["events"]
    if not isinstance(events, list) or len(events) > 64:
        raise RunnerResultRejected("invalid tool event count")
    evidence: set[str] = set()
    for event in events:
        if (not isinstance(event, dict) or set(event) != {
            "tool", "arguments_sha256", "output_sha256", "output_chars", "is_error"
        } or not isinstance(event["tool"], str) or not 1 <= len(event["tool"]) <= 100
                or not _sha256(event["arguments_sha256"]) or not _sha256(event["output_sha256"])
                or type(event["output_chars"]) is not int or not 0 <= event["output_chars"] <= 10_000_000
                or type(event["is_error"]) is not bool):
            raise RunnerResultRejected("invalid tool evidence event")
        if not event["is_error"]:
            evidence.add(event["output_sha256"])
    items = payload["findings"]
    if not isinstance(items, list) or len(items) > 100:
        raise RunnerResultRejected("invalid finding count")
    drafts: list[FindingDraft] = []
    legacy_fields = {"title", "severity", "explanation", "evidence_sha256"}
    metadata_fields = {"rule_id", "path", "start_line", "end_line", "symbol",
                       "package_name", "package_version", "location_verified"}
    agent_fields = legacy_fields | {"reproduction", "state", "validation_evidence_sha256"} | metadata_fields
    for item in items:
        expected = agent_fields if report_markdown is not None else legacy_fields
        if (not isinstance(item, dict) or not legacy_fields <= item.keys()
                or item.keys() - expected):
            raise RunnerResultRejected("invalid finding")
        title, severity, explanation, digests = (
            item["title"], item["severity"], item["explanation"], item["evidence_sha256"])
        validation = item.get("validation_evidence_sha256", [])
        reproduction = item.get("reproduction", "")
        state = item.get("state", "detected")
        rule_id = item.get("rule_id", "")
        path = item.get("path", "")
        symbol = item.get("symbol", "")
        package_name = item.get("package_name", "")
        package_version = item.get("package_version", "")
        start_line = item.get("start_line")
        end_line = item.get("end_line")
        location_verified = item.get("location_verified", False)
        if (not isinstance(title, str) or not 1 <= len(title.strip()) <= 200
                or not isinstance(severity, str)
                or severity not in {"critical", "high", "medium", "low", "info"}
                or not isinstance(explanation, str) or not 1 <= len(explanation.strip()) <= 8000
                or not isinstance(digests, list) or not 1 <= len(digests) <= 8
                or len(set(digests)) != len(digests)
                or any(not isinstance(digest, str) or digest not in evidence for digest in digests)
                or not isinstance(validation, list) or len(validation) > 8
                or len(set(validation)) != len(validation)
                or any(not isinstance(digest, str) or digest not in evidence for digest in validation)
                or set(validation) & set(digests)
                or state not in ({"detected", "validated"} if validation else {"detected"})
                or (report_markdown is not None and (
                    not isinstance(reproduction, str) or not 1 <= len(reproduction.strip()) <= 8000))
                or not isinstance(rule_id, str) or len(rule_id) > 200
                or not isinstance(path, str) or len(path) > 2048
                or not isinstance(symbol, str) or len(symbol) > 500
                or not isinstance(package_name, str) or len(package_name) > 500
                or not isinstance(package_version, str) or len(package_version) > 500
                or (path and ("\\" in path or path.startswith("/") or ":" in path
                              or any(part in {"", ".", ".."} for part in path.split("/"))))
                or (start_line is not None and (type(start_line) is not int or not 1 <= start_line <= 10_000_000))
                or (end_line is not None and (type(end_line) is not int or not 1 <= end_line <= 10_000_000))
                or (start_line is not None and end_line is not None and end_line < start_line)
                or type(location_verified) is not bool):
            raise RunnerResultRejected("finding lacks valid current-run evidence or source metadata")
        drafts.append(FindingDraft(
            title.strip(), severity, explanation.strip(), tuple(digests),
            reproduction=reproduction.strip(),
            # Preserve the model's recorded conclusion; never infer it from evidence hashes.
            state=state,
            validation_evidence_sha256=tuple(validation),
            rule_id=rule_id.strip(), path=path, start_line=start_line, end_line=end_line,
            symbol=symbol.strip(), package_name=package_name.strip(),
            package_version=package_version.strip(), location_verified=location_verified,
        ))
    return payload, drafts, report_markdown


def _report_markdown(drafts: list[FindingDraft], event_count: int, *, source_review: bool,
                     local_review_summary: str = "") -> str:
    tool_label = "Source review" if source_review else "HexStrike"
    lines = ["# PentrAI assessment", "",
             f"Findings below are detected hypotheses supported by {tool_label} tool results. "
             "They have not been independently validated against a running application.", "",
             f"{tool_label} tool calls: {event_count}.", ""]
    if source_review:
        if local_review_summary:
            lines.extend([local_review_summary, ""])
        lines.extend(["Coverage: Only the submitted snapshot was available. "
                      "The assessment budget limits which paths the model can inspect. "
                      "Text tools support UTF-8 files up to 256 KiB per file. "
                      "Uploaded code was never executed.", ""])
    if not drafts:
        lines.extend(["No findings were detected within this scan's scope, tools, and work budget.", ""])
    for draft in drafts:
        lines.extend([f"## {html.escape(draft.title)}", "",
                      f"Severity: {draft.severity}", "",
                      html.escape(draft.explanation), "",
                      "Evidence SHA-256: " + ", ".join(draft.evidence_sha256), ""])
    markdown = "\n".join(lines)
    if len(markdown.encode("utf-8")) > 2 * 1024 * 1024:
        raise RunnerResultRejected("runner report exceeds size limit")
    return markdown


def accept_runner_result(
    session: Session, payload: object, token: str, signing_key: bytes, *,
    release_dynamic_enabled: bool = False, now: datetime | None = None,
) -> ScanReport:
    result, drafts, agent_markdown = _parse_payload(payload)
    now = now or datetime.now(timezone.utc)
    scan = session.scalar(select(Scan).where(
        Scan.id == result["scan_id"], Scan.organization_id == result["organization_id"]
    ).with_for_update())
    if (scan is None or scan.execution_backend not in {"hexstrike", "hexstrike_local"}
            or scan.scope_digest != result["scope_digest"]):
        raise RunnerResultRejected("runner scan binding mismatch")
    if scan.target_url and not release_dynamic_enabled:
        raise RunnerResultRejected("URL scan release gate is closed")
    lease = session.scalar(select(RunnerLease).where(
        RunnerLease.id == result["lease_id"], RunnerLease.scan_id == scan.id,
        RunnerLease.organization_id == scan.organization_id,
    ).with_for_update())
    if (lease is None or lease.cleaned_at is not None
            or (lease.expires_at.replace(tzinfo=timezone.utc)
                if lease.expires_at.tzinfo is None else lease.expires_at) <= now):
        raise RunnerResultRejected("live runner lease is required")
    try:
        claims = verify_grant(session, token, signing_key, scan.source_digest, now=now)
    except GrantError as exc:
        raise RunnerResultRejected("valid runner grant is required") from exc
    if (claims.scan_id != scan.id or claims.organization_id != scan.organization_id
            or claims.record.id != lease.scan_grant_id):
        raise RunnerResultRejected("runner grant does not match lease")
    existing = session.scalar(select(ScanReport).where(ScanReport.scan_id == scan.id))
    source_review = scan.target_url is None and (existing is None or not any(
        line.startswith("HexStrike tool calls: ") for line in existing.markdown.splitlines()[:5]
    ))
    if (source_review and agent_markdown is None
            and any(event["tool"] not in SOURCE_REVIEW_TOOL_NAMES for event in result["events"])):
        raise RunnerResultRejected("result contains an unsupported legacy source review tool")
    local_review_summary = ""
    if (source_review and scan.execution_backend == "hexstrike_local"
            and (existing is None or "\nReview mode: " in existing.markdown)):
        label = LOCAL_REVIEW_LABELS[scan.profile]
        limit = timedelta(seconds=claims.expires_at - claims.issued_at)
        local_review_summary = f"Review mode: {label}. Runner time limit: {limit}."
    markdown = agent_markdown or _report_markdown(
        drafts, len(result["events"]), source_review=source_review,
        local_review_summary=local_review_summary,
    )
    coverage = result.get("coverage")
    digest = hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    if existing is not None:
        if scan.state in {ScanState.CLEANUP, ScanState.COMPLETED} and hmac.compare_digest(existing.sha256, digest):
            return existing
        raise RunnerResultRejected("scan already has a different result")
    if scan.state is not ScanState.QUEUED:
        raise RunnerResultRejected("scan is not awaiting a runner result")
    try:
        settle_scan_credits(session, scan, result["usage"])
    except CreditRejected as exc:
        raise RunnerResultRejected(str(exc)) from exc
    scan.state = ScanState.REPORTING
    persist_finding_drafts(session, scan.organization_id, scan.id, drafts, source_review=source_review)
    session.flush()
    from .issues import attach_scan_findings
    findings = session.scalars(select(ScanFinding).where(
        ScanFinding.organization_id == scan.organization_id,
        ScanFinding.scan_id == scan.id,
    )).all()
    attach_scan_findings(session, scan, list(findings))
    report = ScanReport(organization_id=scan.organization_id, scan_id=scan.id,
                        markdown=markdown, sha256=digest, kind="complete", coverage=coverage)
    session.add(report)
    append_visible_event(session, scan.id, scan.organization_id, "analysis",
                         "Analysis of the approved scope has finished. Review the report for coverage and limitations.")
    append_visible_event(session, scan.id, scan.organization_id, "report", "Assessment report ready")
    session.add(AuditEvent(
        organization_id=scan.organization_id, scan_id=scan.id,
        actor_id="hexstrike-runner", action="scan.hexstrike_complete",
        payload={"lease_id": lease.id, "report_sha256": digest,
                 "finding_count": len(drafts), "usage": result["usage"]},
    ))
    session.add(OutboxEvent(
        organization_id=scan.organization_id, scan_id=scan.id,
        kind="scan.hexstrike_complete", payload={"scan_id": scan.id, "report_sha256": digest},
    ))
    scan.state = ScanState.CLEANUP
    append_visible_event(session, scan.id, scan.organization_id, "status",
                         "Assessment results ready; isolated runner cleanup in progress")
    session.flush()
    return report
