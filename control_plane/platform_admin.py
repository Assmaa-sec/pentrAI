"""Platform operations and tenant-scoped support endpoints."""
from __future__ import annotations

import os
from threading import BoundedSemaphore
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .auth import CurrentActor, current_actor
from .credits import CreditRejected, grant_credits
from .db import get_session
from .local_hexstrike_readiness import local_worker_available
from .model_catalog import model_options, priced_model_options
from .models import (
    Membership, Organization, OrganizationCreditAccount, PlatformAuditEvent,
    PlatformModelPricing, PlatformOperator, RunnerLease, Scan, SupportTicket, utcnow,
)
from .platform_auth import (
    COOKIE, SESSION_PATH, SESSION_SECONDS, authenticate, get_operator, require_transport, revoke_session,
)
from .runner_readiness import runner_available


_password_checks = BoundedSemaphore(4)


def _private(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


def _same_origin_mutation(request: Request) -> None:
    if request.method in {"GET", "HEAD"}:
        return
    origin = request.headers.get("Origin")
    if request.headers.get("X-PentrAI-Platform") != "1" or (
        origin is not None and origin != f"{request.url.scheme}://{request.url.netloc}"
    ):
        raise HTTPException(403, "Developer request header required.")


router = APIRouter(prefix=SESSION_PATH, dependencies=[Depends(_private), Depends(_same_origin_mutation)])
support = APIRouter(prefix="/v1/organizations/{organization_id}/support-tickets",
                    dependencies=[Depends(_private)])


def operator_for(request: Request, session: Session = Depends(get_session)) -> PlatformOperator:
    return get_operator(request, session)


class Input(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid", hide_input_in_errors=True)


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    email: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=256)


class NewTicket(Input):
    title: str = Field(min_length=1, max_length=160)
    message: str = Field(min_length=1, max_length=4000)


TicketStatus = Literal["open", "in_progress", "resolved"]
TicketPriority = Literal["normal", "high"]


class TicketUpdate(Input):
    version: int = Field(ge=1)
    status: TicketStatus
    priority: TicketPriority
    response: str = Field(max_length=4000)


class CreditGrant(Input):
    amount: int = Field(strict=True, ge=1, le=10_000_000)
    reason: str = Field(min_length=3, max_length=240)


class ModelUpdate(Input):
    version: int = Field(ge=0)
    label: str = Field(min_length=1, max_length=80)
    prompt_credit_rate: int = Field(strict=True, ge=1, le=1000)
    completion_credit_rate: int = Field(strict=True, ge=1, le=1000)


def _membership(session: Session, organization_id: str, user_id: str) -> None:
    if session.scalar(select(Membership.id).where(
        Membership.user_id == user_id, Membership.organization_id == organization_id,
    )) is None:
        raise HTTPException(404, "Workspace not found.")


def _ticket(row: SupportTicket, organization: str | None = None) -> dict:
    return {
        "id": row.id, "organization_id": row.organization_id, "organization": organization,
        "title": row.title, "message": row.message, "status": row.status, "priority": row.priority,
        "response": row.response, "version": row.version,
        "updated_at": row.updated_at.isoformat() if row.updated_at.tzinfo else row.updated_at.isoformat() + "Z",
    }


def _audit(session: Session, actor: PlatformOperator, action: str, resource_id: str,
           payload: dict, key: str | None = None) -> None:
    session.add(PlatformAuditEvent(operator_id=actor.id, action=action, resource_id=resource_id,
                                   payload=payload, idempotency_key=key))


@router.post("/session")
def sign_in(data: Login, request: Request, response: Response, session: Session = Depends(get_session)):
    secure = require_transport(request)
    if not _password_checks.acquire(blocking=False):
        raise HTTPException(429, "Too many sign-in requests. Try again shortly.",
                            headers={"Retry-After": "5", "Cache-Control": "no-store"})
    try:
        token = authenticate(session, data.email, data.password, local_test=not secure)
    finally:
        _password_checks.release()
    if not token:
        raise HTTPException(401, "Invalid email or password. Try again later if your account is locked.",
                            headers={"Cache-Control": "no-store"})
    response.set_cookie(COOKIE, token, max_age=SESSION_SECONDS, httponly=True, secure=secure,
                        samesite="strict", path=SESSION_PATH)
    return {"email": data.email.strip().lower()}


@router.get("/session")
def session_status(operator: PlatformOperator = Depends(operator_for)):
    return {"email": operator.email}


@router.delete("/session")
def sign_out(request: Request, response: Response, session: Session = Depends(get_session)):
    secure = require_transport(request)
    revoke_session(session, request.cookies.get(COOKIE, ""))
    response.delete_cookie(COOKIE, path=SESSION_PATH, secure=secure, httponly=True, samesite="strict")
    return {"signed_out": True}


@support.get("")
def list_customer_tickets(organization_id: str, actor: CurrentActor = Depends(current_actor),
                          session: Session = Depends(get_session), offset: int = Query(0, ge=0, le=10_000)):
    _membership(session, organization_id, actor.user_id)
    rows = session.scalars(select(SupportTicket).where(
        SupportTicket.organization_id == organization_id,
    ).order_by(SupportTicket.updated_at.desc(), SupportTicket.id).offset(offset).limit(26)).all()
    return {"items": [_ticket(row) for row in rows[:25]], "more": len(rows) > 25}


@support.post("", status_code=201)
def create_customer_ticket(organization_id: str, data: NewTicket, actor: CurrentActor = Depends(current_actor),
                           session: Session = Depends(get_session)):
    _membership(session, organization_id, actor.user_id)
    row = SupportTicket(organization_id=organization_id, title=data.title, message=data.message)
    session.add(row)
    session.flush()
    result = _ticket(row)
    session.commit()
    return result


@router.get("/tickets")
def list_tickets(operator: PlatformOperator = Depends(operator_for), session: Session = Depends(get_session),
                 status: TicketStatus | None = None, offset: int = Query(0, ge=0, le=10_000)):
    query = select(SupportTicket, Organization.name).join(Organization)
    if status:
        query = query.where(SupportTicket.status == status)
    rows = session.execute(query.order_by(SupportTicket.updated_at.desc(), SupportTicket.id)
                           .offset(offset).limit(26)).all()
    return {"items": [_ticket(row, org) for row, org in rows[:25]], "more": len(rows) > 25}


@router.patch("/tickets/{ticket_id}")
def update_ticket(ticket_id: UUID, data: TicketUpdate, operator: PlatformOperator = Depends(operator_for),
                  session: Session = Depends(get_session)):
    row = session.get(SupportTicket, str(ticket_id))
    if row is None:
        raise HTTPException(404, "Ticket not found.")
    changed = session.execute(update(SupportTicket).where(
        SupportTicket.id == row.id, SupportTicket.version == data.version,
    ).values(status=data.status, response=data.response, priority=data.priority,
             version=data.version + 1, updated_at=utcnow()))
    if not changed.rowcount:
        raise HTTPException(409, "This ticket changed. Refresh before saving.")
    _audit(session, operator, "ticket.updated", row.id, {"status": data.status, "priority": data.priority})
    session.commit()
    return _ticket(row, session.get(Organization, row.organization_id).name)


@router.get("/overview")
def overview(request: Request, operator: PlatformOperator = Depends(operator_for),
             session: Session = Depends(get_session)):
    now = utcnow()
    settings = request.app.state.settings
    totals = session.execute(select(
        func.coalesce(func.sum(OrganizationCreditAccount.available), 0),
        func.coalesce(func.sum(OrganizationCreditAccount.reserved), 0),
        func.coalesce(func.sum(OrganizationCreditAccount.spent), 0),
    )).one()
    counts = {state.value: count for state, count in session.execute(
        select(Scan.state, func.count()).group_by(Scan.state)
    )}
    open_tickets = session.scalar(select(func.count()).select_from(SupportTicket).where(
        SupportTicket.status.in_(("open", "in_progress")),
    ))
    stale_leases = session.scalar(select(func.count()).select_from(RunnerLease).where(
        RunnerLease.cleaned_at.is_(None), RunnerLease.expires_at <= now,
    ))
    recent = session.execute(select(Scan.id, Scan.state, Scan.execution_backend, Scan.created_at, Organization.name)
                             .join(Organization).order_by(Scan.created_at.desc(), Scan.id).limit(12)).all()
    local_ready = local_worker_available(session, now=now) if settings.local_hexstrike_enabled else False
    cluster_ready = runner_available(session, now=now) if settings.native_runner_ready else False
    return {
        "checked_at": now, "organizations": session.scalar(select(func.count()).select_from(Organization)),
        "open_tickets": open_tickets, "overdue_leases": stale_leases, "states": counts,
        "credits": dict(zip(("available", "reserved", "spent"), totals)),
        "services": {
            "control_plane": "ready",
            "local_runner": "ready" if local_ready else "offline" if settings.local_hexstrike_enabled else "disabled",
            "cluster_runner": "ready" if cluster_ready else "offline" if settings.native_runner_ready else "disabled",
        },
        "recent": [{"id": id_, "state": state.value, "backend": backend, "organization": org,
                    "created_at": created.isoformat() if created.tzinfo else created.isoformat() + "Z"}
                   for id_, state, backend, created, org in recent],
    }


@router.get("/billing")
def billing(operator: PlatformOperator = Depends(operator_for), session: Session = Depends(get_session),
            offset: int = Query(0, ge=0, le=10_000)):
    rows = session.execute(select(Organization, OrganizationCreditAccount).outerjoin(OrganizationCreditAccount)
                           .order_by(Organization.name, Organization.id).offset(offset).limit(26)).all()
    return {"items": [{"id": org.id, "name": org.name,
                       "available": account.available if account else 0, "reserved": account.reserved if account else 0,
                       "spent": account.spent if account else 0} for org, account in rows[:25]], "more": len(rows) > 25}


@router.post("/billing/{organization_id}/grants", status_code=201)
def add_credits(organization_id: UUID, data: CreditGrant, key: UUID = Header(alias="Idempotency-Key"),
                operator: PlatformOperator = Depends(operator_for), session: Session = Depends(get_session)):
    organization_id = str(organization_id)
    org = session.scalar(select(Organization).where(Organization.id == organization_id).with_for_update())
    if org is None:
        raise HTTPException(404, "Workspace not found.")
    audit_data = {"amount": data.amount, "reason": data.reason}
    prior = session.scalar(select(PlatformAuditEvent).where(PlatformAuditEvent.idempotency_key == str(key)))
    if prior is not None:
        if (prior.operator_id, prior.action, prior.resource_id, prior.payload) != (
            operator.id, "credits.granted", organization_id, audit_data,
        ):
            raise HTTPException(409, "This request ID has already been used.")
        return {"granted": data.amount}
    try:
        grant_credits(session, organization_id, data.amount, actor_id=operator.id, reason=data.reason)
        _audit(session, operator, "credits.granted", organization_id, audit_data, str(key))
        session.commit()
    except CreditRejected as exc:
        raise HTTPException(400, "Credit grant rejected.") from exc
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(409, "The grant changed concurrently. Retry with the same request ID.") from exc
    return {"granted": data.amount}


@router.get("/models")
def list_models(operator: PlatformOperator = Depends(operator_for), session: Session = Depends(get_session)):
    try:
        models, versions = priced_model_options(session)
    except ValueError as exc:
        raise HTTPException(503, "Check the deployment model catalog.") from exc
    return {"items": [{**option.public(), "provider_model": option.provider_model,
                       "credential_configured": bool(os.getenv(option.key_env, "").strip()),
                       "version": versions.get(option.id, 0)} for option in models.values()]}


@router.put("/models/{model_id}")
def update_model(model_id: str, data: ModelUpdate, operator: PlatformOperator = Depends(operator_for),
                 session: Session = Depends(get_session)):
    try:
        option = model_options().get(model_id)
    except ValueError as exc:
        raise HTTPException(503, "Check the deployment model catalog.") from exc
    if option is None:
        raise HTTPException(404, "Model not found.")
    fields = data.model_dump(exclude={"version"})
    if data.version == 0:
        session.add(PlatformModelPricing(model_id=option.id, **fields))
    else:
        changed = session.execute(update(PlatformModelPricing).where(
            PlatformModelPricing.model_id == option.id, PlatformModelPricing.version == data.version,
        ).values(**fields, version=data.version + 1))
        if not changed.rowcount:
            raise HTTPException(409, "This model changed. Refresh before saving.")
    _audit(session, operator, "model.updated", option.id, fields)
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(409, "This model changed. Refresh before saving.") from exc
    return {"version": data.version + 1}


@router.get("/audit")
def list_audit(operator: PlatformOperator = Depends(operator_for), session: Session = Depends(get_session),
               offset: int = Query(0, ge=0, le=10_000)):
    rows = session.execute(select(PlatformAuditEvent, PlatformOperator.email).join(PlatformOperator)
                           .order_by(PlatformAuditEvent.created_at.desc(), PlatformAuditEvent.id)
                           .offset(offset).limit(26)).all()
    return {"items": [{"id": row.id, "action": row.action, "actor": email, "resource_id": row.resource_id,
                       "created_at": row.created_at.isoformat() if row.created_at.tzinfo else row.created_at.isoformat() + "Z"}
                      for row, email in rows[:25]], "more": len(rows) > 25}
