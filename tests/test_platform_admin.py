from __future__ import annotations

import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from control_plane.app import create_app
from control_plane.auth import mint_local_token
from control_plane.models import Base, Membership, Organization, PlatformAuditEvent, User
from control_plane.platform_auth import set_password
from control_plane.settings import Settings


class PlatformAdminTests(unittest.TestCase):
    email = "developer@example.test"
    password = "fixture developer password only"
    header = {"X-PentrAI-Platform": "1", "Origin": "http://testserver"}
    platform = "/v1/platform"

    def setUp(self):
        self.key = "a" * 32
        self.app = create_app(Settings(database_url="sqlite+pysqlite://", grant_signing_key=self.key,
                                       local_dev_auth=True))
        from sqlalchemy import create_engine
        from sqlalchemy.pool import StaticPool
        self.app.state.engine.dispose()
        self.app.state.engine = create_engine("sqlite+pysqlite://", poolclass=StaticPool,
                                              connect_args={"check_same_thread": False})
        Base.metadata.create_all(self.app.state.engine)
        self.client = TestClient(self.app)
        self.addCleanup(self.client.close)
        self.addCleanup(self.app.state.engine.dispose)
        with Session(self.app.state.engine) as session:
            org, other = Organization(name="Local test"), Organization(name="Another org")
            user = User(oidc_subject="urn:pentrai:local|test-customer")
            session.add_all([org, other, user])
            session.flush()
            self.org_id, self.other_id = org.id, other.id
            session.add(Membership(organization_id=org.id, user_id=user.id, role="owner"))
            set_password(session, self.email, self.password)
            session.commit()
        bearer = mint_local_token("test-customer", self.key.encode(), int(time.time()) + 600)
        self.customer_headers = {"Authorization": "Bearer " + bearer}
        self.ticket_path = f"/v1/organizations/{self.org_id}/support-tickets"

    def sign_in(self):
        result = self.client.post(self.platform + "/session", headers=self.header,
                                  json={"email": self.email.upper(), "password": self.password})
        self.assertEqual(200, result.status_code, result.text)
        self.assertIn("HttpOnly", result.headers["set-cookie"])
        self.assertIn("SameSite=strict", result.headers["set-cookie"])
        self.assertEqual("no-store", result.headers["cache-control"])

    def test_console_authentication_is_separate_and_signout_revokes_session(self):
        self.assertEqual(401, self.client.get(self.platform + "/overview", headers=self.customer_headers).status_code)
        self.assertEqual(403, self.client.post(self.platform + "/session", json={
            "email": self.email, "password": self.password,
        }).status_code)
        self.assertEqual(403, self.client.post(self.platform + "/session", headers={
            **self.header, "Origin": "http://other.test",
        }, json={"email": self.email, "password": self.password}).status_code)
        invalid = "fixture-secret-error-value" * 15
        response = self.client.post(self.platform + "/session", headers=self.header,
                                    json={"email": self.email, "password": invalid})
        self.assertEqual(422, response.status_code)
        self.assertNotIn(invalid, response.text)
        self.sign_in()
        overview = self.client.get(self.platform + "/overview").json()
        self.assertEqual(2, overview["organizations"])
        self.assertEqual("ready", overview["services"]["control_plane"])
        original = self.client.cookies.get("pentrai_platform")
        self.assertEqual(200, self.client.delete(self.platform + "/session", headers=self.header).status_code)
        response = self.client.get(self.platform + "/overview", headers={"Cookie": "pentrai_platform=" + original})
        self.assertEqual(401, response.status_code)

    def test_ticket_response_is_scoped_to_the_customer_workspace(self):
        self.assertEqual(404, self.client.get(
            f"/v1/organizations/{self.other_id}/support-tickets", headers=self.customer_headers,
        ).status_code)
        ticket = self.client.post(self.ticket_path, headers=self.customer_headers, json={
            "title": "A billing question", "message": "Could you review our credits?",
        })
        self.assertEqual(201, ticket.status_code, ticket.text)
        self.sign_in()
        ticket_url = self.platform + "/tickets/" + ticket.json()["id"]
        update = {"status": "resolved", "priority": "high", "response": "Reviewed.", "version": 1}
        response = self.client.patch(ticket_url, headers=self.header, json=update)
        self.assertEqual(200, response.status_code, response.text)
        self.assertEqual(409, self.client.patch(ticket_url, headers=self.header, json=update).status_code)
        response = self.client.get(self.ticket_path, headers=self.customer_headers)
        self.assertEqual("Reviewed.", response.json()["items"][0]["response"])

    def test_secure_cookie_and_password_reset_revoke_sessions(self):
        with TestClient(self.app, base_url="https://testserver") as secure:
            response = secure.post(self.platform + "/session", headers={
                **self.header, "Origin": "https://testserver",
            }, json={"email": self.email, "password": self.password})
            self.assertEqual(200, response.status_code)
            self.assertIn("Secure", response.headers["set-cookie"])
            self.assertEqual(200, secure.get(self.platform + "/session").status_code)
            with Session(self.app.state.engine) as session:
                set_password(session, self.email, "replacement fixture password")
                session.commit()
            self.assertEqual(401, secure.get(self.platform + "/session").status_code)

    def test_explicit_test_account_is_loopback_only(self):
        with Session(self.app.state.engine) as session:
            set_password(session, "test", "test", local_test=True)
            session.commit()
        login = {"email": "test", "password": "test"}
        response = self.client.post(self.platform + "/session", headers=self.header, json=login)
        self.assertEqual(200, response.status_code)
        self.assertEqual(200, self.client.get(self.platform + "/overview").status_code)
        cookie = self.client.cookies.get("pentrai_platform")
        with TestClient(self.app, base_url="https://testserver") as secure:
            self.assertEqual(401, secure.post(self.platform + "/session", headers={
                **self.header, "Origin": "https://testserver",
            }, json=login).status_code)
            self.assertEqual(401, secure.get(self.platform + "/overview", headers={
                "Cookie": "pentrai_platform=" + cookie,
            }).status_code)

    def test_grants_are_idempotent_and_model_config_applies_without_returning_secrets(self):
        self.sign_in()
        grant_url = f"{self.platform}/billing/{self.org_id}/grants"
        headers = {**self.header, "Idempotency-Key": str(uuid4())}
        grant = {"amount": 100, "reason": "Fixture credit"}
        self.assertEqual(201, self.client.post(grant_url, headers=headers, json=grant).status_code)
        self.assertEqual(201, self.client.post(grant_url, headers=headers, json=grant).status_code)
        self.assertEqual(409, self.client.post(grant_url, headers=headers, json={**grant, "amount": 101}).status_code)
        self.assertEqual(100, self.client.get(f"/v1/organizations/{self.org_id}/credits",
                                              headers=self.customer_headers).json()["available"])
        with patch.dict("os.environ", {"PENTRAI_LLM_API_KEY": "provider-secret-fixture-only"}):
            data = self.client.get(self.platform + "/models")
            self.assertNotIn("provider-secret-fixture-only", data.text)
            self.assertNotIn("PENTRAI_LLM_API_KEY", data.text)
            self.assertTrue(data.json()["items"][0]["credential_configured"])
        body = {"version": 0, "label": "Fixture tier", "prompt_credit_rate": 3, "completion_credit_rate": 5}
        model_url = self.platform + "/models/managed"
        self.assertEqual(200, self.client.put(model_url, headers=self.header, json=body).status_code)
        self.assertEqual(409, self.client.put(model_url, headers=self.header, json=body).status_code)
        models = self.client.get(f"/v1/organizations/{self.org_id}/models", headers=self.customer_headers).json()
        self.assertEqual(3, models[0]["prompt_credit_rate"])
        self.assertEqual("Fixture tier", models[0]["label"])
        with Session(self.app.state.engine) as session:
            entries = session.scalars(select(PlatformAuditEvent)).all()
            self.assertEqual({"credits.granted", "model.updated"}, {entry.action for entry in entries})
