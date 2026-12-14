"""Public web-target normalization and DNS proof of control."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import re
import secrets
from urllib.parse import urlsplit, urlunsplit

import dns.exception
import dns.resolver

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Membership, Project, WebTargetProof


class WebTargetRejected(ValueError):
    pass


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def normalize_target_url(value: str) -> tuple[str, str]:
    if not isinstance(value, str) or len(value) > 2048 or value != value.strip():
        raise WebTargetRejected("invalid web target URL")
    try:
        parsed = urlsplit(value)
        port = parsed.port
        host = parsed.hostname
    except ValueError as exc:
        raise WebTargetRejected("invalid web target URL") from exc
    if (parsed.scheme not in {"http", "https"} or not host or parsed.username is not None
            or parsed.password is not None or parsed.fragment or not parsed.netloc):
        raise WebTargetRejected("web target must be an HTTP or HTTPS URL without credentials or fragment")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise WebTargetRejected("invalid web target host") from exc
        if (len(host) > 253 or not re.fullmatch(r"[a-z0-9.-]+", host)
                or any(not label or len(label) > 63 or label[0] == "-" or label[-1] == "-"
                       for label in host.split("."))):
            raise WebTargetRejected("invalid web target host")
    else:
        if not address.is_global:
            raise WebTargetRejected("web target address must be public")
        host = address.compressed
    if port is not None and not 1 <= port <= 65535:
        raise WebTargetRejected("invalid web target port")
    default_port = 443 if parsed.scheme == "https" else 80
    origin_host = f"[{host}]" if ":" in host else host
    origin = f"{parsed.scheme}://{origin_host}"
    if port and port != default_port:
        origin += f":{port}"
    path = parsed.path or "/"
    normalized = urlunsplit((parsed.scheme, origin[len(parsed.scheme) + 3:], path, parsed.query, ""))
    if len(normalized) > 2048:
        raise WebTargetRejected("web target URL is too long")
    return normalized, origin


def start_web_proof(
    session: Session, organization_id: str, project_id: str, actor_id: str,
    target_url: str, *, now: datetime | None = None,
) -> tuple[WebTargetProof, str]:
    _, origin = normalize_target_url(target_url)
    membership = session.scalar(select(Membership).where(
        Membership.organization_id == organization_id, Membership.user_id == actor_id))
    project = session.scalar(select(Project).where(
        Project.id == project_id, Project.organization_id == organization_id))
    if membership is None or membership.role not in {"owner", "security_engineer"} or project is None:
        raise WebTargetRejected("project or authorized member not found")
    token = secrets.token_urlsafe(32)
    now = now or datetime.now(timezone.utc)
    proof = WebTargetProof(
        organization_id=organization_id, project_id=project_id, created_by=actor_id,
        origin=origin, token_sha256=hashlib.sha256(token.encode()).hexdigest(),
        expires_at=now + timedelta(minutes=15),
    )
    session.add(proof)
    session.flush()
    return proof, token


def dns_record_name(origin: str) -> str:
    host = urlsplit(origin).hostname
    if not host:
        raise WebTargetRejected("invalid proof origin")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return f"_pentrai-verification.{host}"
    raise WebTargetRejected("DNS proof requires a domain name rather than an IP address")


def fetch_dns_challenge(origin: str, proof_id: str) -> bytes:
    del proof_id
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = 2
    resolver.lifetime = 5
    try:
        answer = resolver.resolve(dns_record_name(origin), "TXT", search=False, raise_on_no_answer=True)
        records = []
        for record in answer:
            strings = getattr(record, "strings", None)
            if not isinstance(strings, (list, tuple)) or not strings:
                raise WebTargetRejected("invalid DNS proof record")
            records.append(b"".join(strings))
    except WebTargetRejected:
        raise
    except (dns.exception.DNSException, OSError, ValueError) as exc:
        raise WebTargetRejected("DNS proof record could not be read") from exc
    if not records or len(records) > 8:
        raise WebTargetRejected("DNS proof record count is invalid")
    body = b"\n".join(records)
    if len(body) > 4096:
        raise WebTargetRejected("DNS proof response is too large")
    return body


def verify_web_proof(
    session: Session, organization_id: str, project_id: str, actor_id: str,
    proof_id: str, *, now: datetime | None = None, fetcher=fetch_dns_challenge,
) -> WebTargetProof:
    proof = session.scalar(select(WebTargetProof).where(
        WebTargetProof.id == proof_id, WebTargetProof.organization_id == organization_id,
        WebTargetProof.project_id == project_id))
    membership = session.scalar(select(Membership).where(
        Membership.organization_id == organization_id, Membership.user_id == actor_id))
    if proof is None or membership is None or membership.role not in {"owner", "security_engineer"}:
        raise WebTargetRejected("web target proof not found")
    now = now or datetime.now(timezone.utc)
    if now >= _aware(proof.expires_at):
        raise WebTargetRejected("web target proof expired")
    if proof.verified_at is not None:
        return proof
    body = fetcher(proof.origin, proof.id)
    if not isinstance(body, bytes) or len(body) > 4096:
        raise WebTargetRejected("invalid web target proof response")
    try:
        supplied = body.strip().decode("ascii")
    except UnicodeError as exc:
        raise WebTargetRejected("invalid web target proof response") from exc
    if not secrets.compare_digest(hashlib.sha256(supplied.encode()).hexdigest(), proof.token_sha256):
        raise WebTargetRejected("web target proof token did not match")
    proof.verified_at = now
    proof.verified_until = now + timedelta(days=1)
    session.flush()
    return proof
