"""Password authentication for the developer console."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from getpass import getpass

from fastapi import HTTPException, Request
from sqlalchemy import create_engine, delete, select
from sqlalchemy.orm import Session

from .models import PlatformOperator, PlatformSession, utcnow


COOKIE = "pentrai_platform"
SESSION_PATH = "/v1/platform"
SESSION_SECONDS = 8 * 60 * 60
LOCAL_TEST_EMAIL = "test"
_LOOPBACK = {"127.0.0.1", "::1", "localhost", "testclient", "testserver"}


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def normalize_email(email: str) -> str:
    email = email.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9._+%-]{0,63}@[a-z0-9.-]+\.[a-z]{2,63}", email) or len(email) > 254:
        raise ValueError("Enter a valid developer email address.")
    return email


def _password_digest(password: str, salt: bytes) -> str:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**16, r=8, p=1,
                          maxmem=96 * 1024 * 1024, dklen=32).hex()


def set_password(session: Session, email: str, password: str, *, local_test: bool = False) -> None:
    email = LOCAL_TEST_EMAIL if local_test and email == LOCAL_TEST_EMAIL else normalize_email(email)
    minimum = 4 if email == LOCAL_TEST_EMAIL else 15
    if not minimum <= len(password) <= 256:
        raise ValueError(f"Use a password between {minimum} and 256 characters.")
    salt = secrets.token_bytes(16)
    password_hash = f"{salt.hex()}${_password_digest(password, salt)}"
    operator = session.scalar(select(PlatformOperator).where(PlatformOperator.email == email).with_for_update())
    if operator is None:
        session.add(PlatformOperator(email=email, password_hash=password_hash))
        return
    operator.password_hash = password_hash
    operator.failed_attempts = 0
    operator.locked_until = None
    operator.active = True
    session.execute(delete(PlatformSession).where(PlatformSession.operator_id == operator.id))


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def require_transport(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    if (request.app.state.settings.local_dev_auth and request.client
            and request.client.host in _LOOPBACK and request.url.hostname in _LOOPBACK):
        return False
    raise HTTPException(403, "Developer sign-in requires HTTPS.")


def authenticate(session: Session, email: str, password: str, *, local_test: bool = False) -> str | None:
    try:
        email = LOCAL_TEST_EMAIL if local_test and email == LOCAL_TEST_EMAIL else normalize_email(email)
    except ValueError:
        email = ""
    now = utcnow()
    operator = session.scalar(select(PlatformOperator).where(PlatformOperator.email == email).with_for_update())
    if operator and operator.locked_until and _utc(operator.locked_until) > now:
        return None
    salt, _, digest = (operator.password_hash if operator else "0" * 32 + "$" + "0" * 64).partition("$")
    matches = hmac.compare_digest(_password_digest(password, bytes.fromhex(salt)), digest)
    if not operator or not operator.active:
        return None
    if not matches:
        operator.failed_attempts = (0 if operator.locked_until else operator.failed_attempts) + 1
        operator.locked_until = (now + timedelta(minutes=15) if operator.failed_attempts >= 5 else None)
        session.commit()
        return None
    operator.failed_attempts = 0
    operator.locked_until = None
    token = secrets.token_urlsafe(32)
    session.execute(delete(PlatformSession).where(PlatformSession.expires_at <= now))
    session.add(PlatformSession(token_digest=_token_digest(token), operator_id=operator.id,
                                expires_at=now + timedelta(seconds=SESSION_SECONDS)))
    session.commit()
    return token


def get_operator(request: Request, session: Session) -> PlatformOperator:
    secure = require_transport(request)
    token = request.cookies.get(COOKIE, "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise HTTPException(401, "Sign in to the developer console.")
    operator = session.scalar(select(PlatformOperator).join(PlatformSession).where(
        PlatformSession.token_digest == _token_digest(token),
        PlatformSession.expires_at > utcnow(), PlatformOperator.active.is_(True),
    ))
    if operator is None or (secure and operator.email == LOCAL_TEST_EMAIL):
        raise HTTPException(401, "Sign in to the developer console.")
    return operator


def revoke_session(session: Session, token: str) -> None:
    if re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        session.execute(delete(PlatformSession).where(PlatformSession.token_digest == _token_digest(token)))
        session.commit()


def main() -> None:
    parser = argparse.ArgumentParser(description="Provision, reset, or deactivate a developer account")
    parser.add_argument("email")
    parser.add_argument("--disable", action="store_true")
    args = parser.parse_args()
    database_url = os.getenv("PENTRAI_DATABASE_URL")
    if not database_url:
        parser.error("Set PENTRAI_DATABASE_URL to the control-plane database.")
    engine = create_engine(database_url)
    try:
        email = normalize_email(args.email)
        with Session(engine) as session:
            if args.disable:
                operator = session.scalar(select(PlatformOperator).where(
                    PlatformOperator.email == email).with_for_update())
                if operator is None:
                    raise ValueError("Developer account does not exist.")
                operator.active = False
                session.execute(delete(PlatformSession).where(PlatformSession.operator_id == operator.id))
            else:
                password = getpass("Developer password: ")
                if password != getpass("Confirm password: "):
                    raise ValueError("The passwords do not match.")
                set_password(session, email, password)
            session.commit()
    except ValueError as exc:
        parser.error(str(exc))
    finally:
        engine.dispose()
    print(f"Developer account {'disabled' if args.disable else 'saved'}.")


if __name__ == "__main__":
    main()
