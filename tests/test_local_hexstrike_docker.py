"""Opt-in Docker workflow from authenticated upload to a source MCP finding."""

from __future__ import annotations

from io import BytesIO
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
import threading
import time
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from sqlalchemy.orm import Session

from control_plane.assessment_health import AssessmentFailure
from control_plane.local_hexstrike_worker import run_once
from control_plane.local_hexstrike_readiness import publish_local_heartbeat
from control_plane.auth import current_actor, mint_local_token
from control_plane.local_store import LocalObjectStore
from control_plane.models import OrganizationCreditAccount, RunnerLease, Scan, ScanFinding, ScanState, User
from runner.assessment_smoke import FixtureModel
from pentrai_pipeline.agents.llm import LLMClient
from pentrai_pipeline.config import LLMSettings


@unittest.skipUnless(os.getenv("PENTRAI_DOCKER_INTEGRATION") == "true", "requires local Docker image")
class LocalHexStrikeDockerTest(unittest.TestCase):
    def setUp(self):
        from tests.test_control_plane_api import ControlPlaneApiTests
        self.api = ControlPlaneApiTests(methodName="test_local_upload_to_authorized_scan")
        self.api.setUp()
        self.api.client.app.state.settings.local_hexstrike_enabled = True
        self.api.client.app.dependency_overrides.pop(current_actor)
        self.assertEqual(401, self.api.client.get(
            f"/v1/organizations/{self.api.org_id}/projects/{self.api.project_id}").status_code)
        with Session(self.api.engine) as session:
            session.get(User, self.api.user_id).oidc_subject = "urn:pentrai:local|docker-owner"
            publish_local_heartbeat(session, "11111111-1111-4111-8111-111111111111")
            session.commit()
        token = mint_local_token("docker-owner", b"k" * 32, int(time.time()) + 300)
        self.api.client.headers.update({"Authorization": f"Bearer {token}"})
        self.assertEqual(200, self.api.client.get(
            f"/v1/organizations/{self.api.org_id}/projects/{self.api.project_id}").status_code)
        self.api._authorize_org()

    def tearDown(self):
        self.api.tearDown()

    def _upload_scan(self, profile="quick"):
        archive_io = BytesIO()
        with ZipFile(archive_io, "w") as archive:
            archive.writestr("app.py", "PASSWORD = 'fixture-password'\n")
        payload = archive_io.getvalue()
        digest = hashlib.sha256(payload).hexdigest()
        prefix = f"/v1/organizations/{self.api.org_id}"
        grant = self.api.client.post(
            f"{prefix}/projects/{self.api.project_id}/uploads",
            json={"content_type": "application/zip", "declared_bytes": len(payload)},
            headers={"Idempotency-Key": f"native-docker-upload-{profile}"})
        self.assertEqual(201, grant.status_code, grant.text)
        uploaded = self.api.client.put(f"{prefix}/uploads/{grant.json()['id']}", content=payload,
                                       headers={"Content-Type": "application/zip"})
        self.assertEqual(204, uploaded.status_code, uploaded.text)
        artifact = self.api.client.post(f"{prefix}/uploads/{grant.json()['id']}/finalize",
                                        json={"sha256": digest})
        self.assertEqual(201, artifact.status_code, artifact.text)
        created = self.api.client.post(
            f"{prefix}/projects/{self.api.project_id}/scans",
            json={"source_artifact_id": artifact.json()["id"], "scope_note": "owned fixture",
                  "profile": profile},
            headers={"Idempotency-Key": f"native-docker-scan-{profile}"})
        self.assertEqual(201, created.status_code, created.text)
        return created.json()["id"]

    def test_upload_scan_native_finding(self):
        scan_id = self._upload_scan()
        with Session(self.api.engine) as session:
            self.assertEqual("hexstrike_local", session.get(Scan, scan_id).execution_backend)
        report_id = run_once(self.api.engine, self.api.org_id, scan_id,
                             self.api.client.app.state.settings,
                             LocalObjectStore(self.api.artifact_dir), FixtureModel())
        self.assertTrue(report_id)
        findings = self.api.client.get(f"/v1/organizations/{self.api.org_id}/scans/{scan_id}/findings")
        self.assertEqual(200, findings.status_code, findings.text)
        self.assertEqual("source_review", findings.json()[0]["source"])
        self.assertEqual("Hardcoded fixture credential", findings.json()[0]["title"])
        with Session(self.api.engine) as session:
            self.assertEqual(ScanState.COMPLETED, session.get(Scan, scan_id).state)
            self.assertEqual(1, session.query(ScanFinding).filter_by(scan_id=scan_id).count())
            account = session.get(OrganizationCreditAccount, self.api.org_id)
            self.assertGreater(account.spent, 0)
            self.assertEqual(0, account.reserved)

    def _website_scan(self):
        self.api.client.app.state.settings.dynamic_scans_enabled = True
        prefix = f"/v1/organizations/{self.api.org_id}/projects/{self.api.project_id}"
        target = "https://example.com/app"
        proof = self.api.client.post(f"{prefix}/web-target-proofs", json={"target_url": target})
        self.assertEqual(201, proof.status_code, proof.text)
        proof_data = proof.json()
        self.assertEqual("_pentrai-verification.example.com", proof_data["dns_name"])
        from control_plane.web_targets import verify_web_proof as real_verify

        def verified(session, organization_id, project_id, actor_id, proof_id):
            return real_verify(session, organization_id, project_id, actor_id, proof_id,
                               fetcher=lambda _origin, _proof_id: proof_data["dns_value"].encode())

        with patch("control_plane.app.verify_web_proof", side_effect=verified):
            response = self.api.client.post(f"{prefix}/web-target-proofs/{proof_data['id']}/verify")
        self.assertEqual(200, response.status_code, response.text)
        created = self.api.client.post(
            f"{prefix}/scans",
            json={"target_url": target, "web_target_proof_id": proof_data["id"],
                  "scope_note": "owned synthetic website scope", "profile": "quick"},
            headers={"Idempotency-Key": "local-website-fixture"},
        )
        self.assertEqual(201, created.status_code, created.text)
        return created.json()["id"]

    def test_dns_verified_website_uses_same_hexstrike_harness(self):
        scan_id = self._website_scan()
        model = FixtureModel(
            command="printf website-fixture", expected="website-fixture",
            title="Website fixture finding",
            coverage="The authorized example.com scope was reviewed with the HexStrike harness.",
            limitations="No external request was made by this synthetic fixture.",
        )
        with patch("control_plane.local_hexstrike_worker.resolve_target_ips", return_value=(("8.8.8.8",), 443)):
            run_once(self.api.engine, self.api.org_id, scan_id,
                     self.api.client.app.state.settings,
                     LocalObjectStore(self.api.artifact_dir), model)
        with Session(self.api.engine) as session:
            scan = session.get(Scan, scan_id)
            self.assertEqual("hexstrike_local", scan.execution_backend)
            self.assertEqual("https://example.com/app", scan.target_url)
            self.assertEqual(ScanState.COMPLETED, scan.state)
        report = self.api.client.get(f"/v1/organizations/{self.api.org_id}/scans/{scan_id}/report")
        self.assertEqual(200, report.status_code, report.text)
        self.assertIn("Website fixture finding", report.json()["markdown"])

    def test_model_failure_cleans_container_and_allows_retry(self):
        scan_id = self._upload_scan()

        class FailingModel:
            def chat_tools(self, messages, *, tools):
                raise ValueError("owned fixture model failed")

        with self.assertRaises(AssessmentFailure) as failure:
            run_once(self.api.engine, self.api.org_id, scan_id,
                     self.api.client.app.state.settings,
                     LocalObjectStore(self.api.artifact_dir), FailingModel())
        self.assertEqual("provider", failure.exception.code)
        self.assertNotIn("owned fixture model failed", str(failure.exception))
        with Session(self.api.engine) as session:
            scan = session.get(Scan, scan_id)
            lease = session.query(RunnerLease).filter_by(scan_id=scan_id).one()
            self.assertEqual(ScanState.FAILED, scan.state)
            self.assertIsNotNone(lease.cleaned_at)
            self.assertEqual(0, session.query(ScanFinding).filter_by(scan_id=scan_id).count())
        retried = self.api.client.post(f"/v1/organizations/{self.api.org_id}/scans/{scan_id}/retry",
                                       headers={"Idempotency-Key": "retry-failed-fixture"})
        self.assertEqual(201, retried.status_code, retried.text)
        self.assertEqual("authorized", retried.json()["state"])

    def test_openai_compatible_model_exchange(self):
        scan_id = self._upload_scan()

        class FixtureEndpoint(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                self.server.turns += 1
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.server.turns == 1:
                    assert {"execute_command", "nmap_scan", "publish_report"} <= {
                        tool["function"]["name"] for tool in request["tools"]
                    }
                    message = {"role": "assistant", "content": None, "tool_calls": [{
                        "id": "fixture-http-1", "type": "function", "function": {
                            "name": "execute_command", "arguments": json.dumps({
                                "command": "cat /job/tmp/source/app.py", "use_cache": False})}}]}
                else:
                    tool_result = json.loads(request["messages"][-1]["content"])
                    assert "fixture-password" in tool_result["result_excerpt"]
                    finding = {
                        "title": "Model endpoint fixture credential", "severity": "low",
                        "explanation": "The source contains a hardcoded fixture credential in app.py line 1.",
                        "reproduction": "Read app.py line 1 with the recorded HexStrike command.",
                        "evidence_sha256": [tool_result["output_sha256"]],
                        "validation_evidence_sha256": [],
                    }
                    markdown = ("# Agent endpoint report\n\n## Coverage\n\nRead the synthetic app.py.\n\n"
                                "## Findings\n\nModel endpoint fixture credential.\n\n## Limitations\n\nNo live target.")
                    message = {"role": "assistant", "content": None, "tool_calls": [{
                        "id": "fixture-report", "type": "function", "function": {
                            "name": "publish_report", "arguments": json.dumps({
                                "markdown": markdown, "findings": [finding]})}}]}
                response = json.dumps({"choices": [{"message": message}], "usage": {
                    "prompt_tokens": 11, "completion_tokens": 7}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(response)))
                self.end_headers()
                self.wfile.write(response)

        server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureEndpoint)
        server.turns = 0
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            model = LLMClient(LLMSettings(base_url=f"http://127.0.0.1:{server.server_port}/v1",
                                          model="owned-fixture", api_key="local-test"))
            run_once(self.api.engine, self.api.org_id, scan_id,
                     self.api.client.app.state.settings,
                     LocalObjectStore(self.api.artifact_dir), model)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        self.assertEqual(2, server.turns)
        response = self.api.client.get(
            f"/v1/organizations/{self.api.org_id}/scans/{scan_id}/findings")
        self.assertEqual("Model endpoint fixture credential", response.json()[0]["title"])


if __name__ == "__main__":
    unittest.main()
