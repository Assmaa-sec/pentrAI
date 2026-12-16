"""Export persisted scan findings as schema-safe SARIF 2.1.0.

The exporter is deliberately read-only: it consumes already-stored ``ScanFinding``
rows and never runs a scanner, reads submitted source, or emits raw evidence.
Only verified findings with relative source coordinates become SARIF results.
"""

from __future__ import annotations

import hashlib
import re
from typing import TYPE_CHECKING, Iterable

if TYPE_CHECKING:
    from .models import Scan, ScanFinding

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "PentrAI"
TOOL_VERSION = "0.1.0"
TOOL_INFORMATION_URI = "https://pentrai.app"
HELP_TEXT = "Review the source location and apply remediation guidance from the PentrAI report."

_SEVERITY_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}
_SAFE_RULE_ID = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:/+-]{0,199}$")
_DRIVE_PATH = re.compile(r"^[A-Za-z]:")
_ENCODED_SEPARATOR = re.compile(r"%(?:2e|2f|5c)", re.IGNORECASE)
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean_text(value: object, limit: int | None = None) -> str:
    """Return printable single-line-safe text without control characters."""
    if value is None:
        return ""
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    text = _CONTROL_CHARACTERS.sub(" ", text).strip()
    if limit is not None:
        text = text[:limit]
    return text


def _positive_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if value >= 1 else None


def _optional_line(value: object, start_line: int) -> int | None:
    line = _positive_int(value)
    if line is None or line <= start_line:
        return None
    return line


def _normalize_path(value: object) -> str | None:
    """Return a safe relative POSIX path, or ``None`` when the path is unsafe.

    Absolute paths, Windows drive paths, backslashes, traversal segments, URI
    schemes, fragments, and control characters are rejected rather than rewritten
    so host paths and encoded traversal never leak into the SARIF document.
    """
    if not isinstance(value, str):
        return None
    path = value.strip()
    if not path or _CONTROL_CHARACTERS.search(path):
        return None
    if "\\" in path or ":" in path or "://" in path or "?" in path or "#" in path:
        return None
    if path.startswith(("/", "~")) or _DRIVE_PATH.match(path):
        return None
    if _ENCODED_SEPARATOR.search(path):
        return None

    parts: list[str] = []
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None
        parts.append(part)
    if not parts:
        return None
    normalized = "/".join(parts)
    if normalized.startswith(("/", "~")) or "\\" in normalized or _DRIVE_PATH.match(normalized):
        return None
    return normalized


def _rule_id(finding: object) -> str:
    raw = getattr(finding, "rule_id", None)
    if isinstance(raw, str):
        candidate = raw.strip()
        if _SAFE_RULE_ID.fullmatch(candidate):
            return candidate
    source = _clean_text(getattr(finding, "source", None)).upper()
    if source and _SAFE_RULE_ID.fullmatch(f"PENTRAI.{source}"):
        return f"PENTRAI.{source}"
    safe_source = re.sub(r"[^A-Z0-9_]+", "_", source).strip("_")
    if not safe_source:
        safe_source = "UNKNOWN"
    return f"PENTRAI.{safe_source[:100]}"


def _rule_name(rule_id: str) -> str:
    name = re.sub(r"[^A-Za-z0-9_-]+", "_", rule_id).strip("_")
    if not name:
        name = "PentrAI"
    if not name[0].isalpha():
        name = f"Rule_{name}"
    return name[:200]


def _level(severity: object) -> str:
    if isinstance(severity, str):
        return _SEVERITY_LEVELS.get(severity.strip().lower(), "note")
    return "note"


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _candidate(finding: object, path: str, start_line: int) -> dict[str, object]:
    rule_id = _rule_id(finding)
    symbol = _clean_text(getattr(finding, "symbol", None), 500)
    title = _clean_text(getattr(finding, "title", None)) or "PentrAI finding"
    explanation = _clean_text(getattr(finding, "explanation", None))
    full_description = explanation[:500] or title
    message = title if not explanation else f"{title}: {explanation}"
    message = message[:1000] or "PentrAI finding"

    supplied_fingerprint = _clean_text(getattr(finding, "fingerprint", None), 200)
    fingerprint = supplied_fingerprint or _sha256(f"{rule_id}|{path}|{symbol}")[:32]
    line_hash = _sha256(f"{rule_id}|{path}|{symbol}|{start_line}")[:16] + ":1"

    return {
        "rule_id": rule_id,
        "path": path,
        "start_line": start_line,
        "end_line": _optional_line(getattr(finding, "end_line", None), start_line),
        "title": title,
        "full_description": full_description,
        "message": message,
        "level": _level(getattr(finding, "severity", None)),
        "fingerprint": fingerprint,
        "line_hash": line_hash,
    }


def build_sarif(scan: Scan | None, findings: Iterable[ScanFinding]) -> tuple[dict, int]:
    """Build a SARIF 2.1.0 log from persisted findings.

    Returns ``(sarif_log, omitted_count)``. Findings without a safe relative
    path, a positive start line, or a strictly ``True`` verification flag are
    counted as omitted and never emitted.
    """
    del scan  # The log is defined entirely by persisted findings.

    candidates: dict[tuple[str, str, int, str], dict[str, object]] = {}
    omitted = 0
    for finding in findings or ():
        path = _normalize_path(getattr(finding, "path", None))
        start_line = _positive_int(getattr(finding, "start_line", None))
        if path is None or start_line is None or getattr(finding, "location_verified", False) is not True:
            omitted += 1
            continue
        candidate = _candidate(finding, path, start_line)
        key = (str(candidate["rule_id"]), path, start_line, str(candidate["fingerprint"]))
        candidates.setdefault(key, candidate)

    ordered = sorted(
        candidates.values(),
        key=lambda item: (
            str(item["path"]),
            int(item["start_line"]),
            str(item["rule_id"]),
            str(item["fingerprint"]),
        ),
    )

    rule_by_id: dict[str, dict[str, object]] = {}
    for item in ordered:
        rule_id = str(item["rule_id"])
        if rule_id not in rule_by_id:
            rule_by_id[rule_id] = {
                "id": rule_id,
                "name": _rule_name(rule_id),
                "shortDescription": {"text": str(item["title"])},
                "fullDescription": {"text": str(item["full_description"])},
                "help": {"text": HELP_TEXT},
                "defaultConfiguration": {"level": str(item["level"])},
            }
    rules = [rule_by_id[rule_id] for rule_id in sorted(rule_by_id)]
    rule_index = {rule["id"]: index for index, rule in enumerate(rules)}

    results: list[dict[str, object]] = []
    for item in ordered:
        rule_id = str(item["rule_id"])
        region: dict[str, int] = {
            "startLine": int(item["start_line"]),
            "startColumn": 1,
        }
        if item["end_line"] is not None:
            region["endLine"] = int(item["end_line"])
        results.append({
            "ruleId": rule_id,
            "ruleIndex": rule_index[rule_id],
            "level": str(item["level"]),
            "message": {"text": str(item["message"])},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(item["path"])},
                    "region": region,
                },
            }],
            "partialFingerprints": {
                "pentrai/v1": str(item["fingerprint"]),
                "primaryLocationLineHash": str(item["line_hash"]),
            },
        })

    log = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": TOOL_VERSION,
                    "informationUri": TOOL_INFORMATION_URI,
                    "rules": rules,
                },
            },
            "results": results,
        }],
    }
    return log, omitted
