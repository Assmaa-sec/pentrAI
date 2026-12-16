"""Store evidence-linked runner findings in an authorized scan."""

from __future__ import annotations

import hashlib
from sqlalchemy import select
from sqlalchemy.orm import Session

from pentrai_pipeline.agents.hexstrike_findings import FindingDraft
from .models import Scan, ScanFinding, ScanState


def persist_finding_drafts(
    session: Session,
    organization_id: str,
    scan_id: str,
    drafts: list[FindingDraft],
    *,
    source_review: bool = False,
) -> int:
    """Persist drafts after the caller validates its runner grant and evidence.

    This internal function does not grant scan access. It checks the scan
    binding and active state again before writing and leaves commit to caller.
    """
    scan = session.scalar(select(Scan).where(
        Scan.id == scan_id, Scan.organization_id == organization_id))
    if scan is None or scan.state not in {ScanState.STATIC, ScanState.VALIDATING, ScanState.REPORTING}:
        raise PermissionError("scan is not active for runner findings")
    inserted = 0
    for draft in drafts:
        if not isinstance(draft, FindingDraft) or not draft.evidence_sha256:
            raise ValueError("Runner finding lacks verified run evidence")
        all_evidence = (*draft.evidence_sha256, *draft.validation_evidence_sha256)
        identity = hashlib.sha256((draft.title + "\0" + "\0".join(all_evidence)).encode()).hexdigest()
        advisory_id = ("SR-" if source_review else "HS-") + identity[:32]
        existing = session.scalar(select(ScanFinding.id).where(
            ScanFinding.scan_id == scan_id, ScanFinding.dependency == "",
            ScanFinding.advisory_id == advisory_id))
        if existing:
            continue
        explanation = draft.explanation
        if draft.reproduction:
            explanation += "\n\nReproduction:\n" + draft.reproduction
        session.add(ScanFinding(
            organization_id=organization_id, scan_id=scan_id,
            state="detected", source="source_review" if source_review else "hexstrike", dependency="",
            advisory_id=advisory_id, source_manifest="",
            scanner_version="HexStrike MCP", database_version="",
            scanner_output_sha256=draft.evidence_sha256[0],
            title=draft.title, severity=draft.severity,
            explanation=explanation, evidence_sha256=list(all_evidence),
            rule_id=draft.rule_id or None, path=draft.path or None,
            start_line=draft.start_line, end_line=draft.end_line,
            symbol=draft.symbol or None, package_name=draft.package_name or None,
            package_version=draft.package_version or None,
            location_verified=draft.location_verified,
        ))
        inserted += 1
    return inserted
