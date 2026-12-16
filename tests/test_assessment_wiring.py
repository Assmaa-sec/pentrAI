"""Portable source workflow with real MCP and a fixture model endpoint.

Uses real API authorization/upload, worker entry point/model selection, loopback
model HTTP, source staging, MCP transport, evidence checks, ledger, report
persistence, cleanup state transitions, and dashboard API responses. Docker
launch and cleanup are mocked.
"""
import asyncio
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.util import find_spec
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time
import unittest
from unittest.mock import AsyncMock, MagicMock, call, patch

from sqlalchemy import select
from sqlalchemy.orm import Session

from control_plane.local_hexstrike_worker import _docker_assessment, main
from control_plane.models import OrganizationCreditAccount, RunnerLease, Scan, ScanReport, ScanState
from execution_manager.admission import prepare_runner_job
from execution_manager.job_agent import run_job
from execution_manager.stage_source import stage_source
from pentrai_pipeline.agents.llm import LLMToolTurn


VERIFY_PACKAGED_RUNNER = os.getenv("PENTRAI_VERIFY_PACKAGED_RUNNER") == "1"


@unittest.skipUnless(find_spec("mcp"), "runner MCP dependency is not installed")
class AssessmentWiringTests(unittest.TestCase):
    def setUp(self):
        from tests.test_local_hexstrike_docker import LocalHexStrikeDockerTest
        self.fixture = LocalHexStrikeDockerTest()
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        self.api = self.fixture.api
        self.scan_id = self.fixture._upload_scan()
        self.path = f"/v1/organizations/{self.api.org_id}/scans/{self.scan_id}"

    def run_workflow(self, *, invalid_findings=False, effort=None, duration_minutes=10,
                     runner_subprocess=False, tool_session=None):
        outer = self
        requests = []
        endpoint_errors = []
        remaining_by_turn = []

        class ModelEndpoint(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                try:
                    outer.assertEqual("/v1/chat/completions", self.path)
                    outer.assertEqual("Bearer owned-wiring-key", self.headers["Authorization"])
                    request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    requests.append(request)
                    outer.assertEqual("owned-wiring-model", request["model"])
                    instruction = request["messages"][0]
                    outer.assertEqual("system", instruction["role"])
                    outer.assertIn("call publish_report exactly once", instruction["content"])
                    budget = re.search(r"Time budget: (\d+) seconds total, (\d+) seconds remaining",
                                       instruction["content"])
                    outer.assertIsNotNone(budget)
                    total, remaining = map(int, budget.groups())
                    outer.assertEqual(duration_minutes * 60, total)
                    outer.assertGreaterEqual(remaining, 0)
                    outer.assertLessEqual(remaining, total)
                    outer.assertIn("make no new investigation tool calls", instruction["content"])
                    outer.assertIn("call publish_report immediately", instruction["content"])
                    remaining_by_turn.append(remaining)
                    if runner_subprocess and len(requests) == 1:
                        time.sleep(1.05)
                    if effort:
                        outer.assertEqual(effort, request["reasoning_effort"])
                        outer.assertEqual({"type": "enabled"}, request["thinking"])
                        outer.assertNotIn("temperature", request)
                        for turn in request["messages"]:
                            if turn["role"] == "assistant":
                                outer.assertEqual("fixture reasoning", turn["reasoning_content"])
                    else:
                        outer.assertNotIn("reasoning_effort", request)
                    names = {tool["function"]["name"] for tool in request["tools"]}
                    outer.assertTrue({"list_files", "execute_command", "nmap_scan", "publish_report"} <= names)
                    if len(requests) == 1:
                        message = {"role": "assistant", "content": None, "tool_calls": [{
                            "id": "list-source", "type": "function", "function": {
                                "name": "list_files", "arguments": json.dumps({"directory": "/job/tmp/source"})}}]}
                    elif len(requests) == 2:
                        result = json.loads(request["messages"][-1]["content"])
                        outer.assertIn("app.py", result["result_excerpt"])
                        message = {"role": "assistant", "content": None, "tool_calls": [{
                            "id": "read-source", "type": "function", "function": {
                                "name": "execute_command", "arguments": json.dumps({
                                    "command": "cat /job/tmp/source/app.py", "use_cache": False})}}]}
                    else:
                        outer.assertEqual(3, len(requests))
                        tool_result = json.loads(request["messages"][-1]["content"])
                        outer.assertIn("fixture-password", tool_result["result_excerpt"])
                        finding = {
                            "title": "Owned wiring finding", "severity": "low",
                            "explanation": "An owned fixture credential appears in app.py line 1.",
                            "reproduction": "Read app.py line 1 with the same HexStrike command.",
                            "evidence_sha256": ["f" * 64 if invalid_findings
                                                else tool_result["output_sha256"]],
                            "validation_evidence_sha256": [],
                        }
                        label = {10: "Fast", 30: "Medium", 60: "Full"}[duration_minutes]
                        markdown = (f"# Agent-authored wiring report\n\n## Scope\n\nOwned synthetic source.\n\n"
                                    f"Review mode: {label}. Runner time limit: {timedelta(minutes=duration_minutes)}.\n\n"
                                    "## Coverage\n\nListed and read app.py with HexStrike.\n\n"
                                    "## Findings\n\nOwned wiring finding with reproduction details.\n\n"
                                    "## Limitations\n\nNo external target was tested.")
                        message = {"role": "assistant", "content": None, "tool_calls": [{
                            "id": "publish-report", "type": "function", "function": {
                                "name": "publish_report", "arguments": json.dumps({
                                    "markdown": markdown, "findings": [finding]})}}]}
                    if effort and message.get("tool_calls"):
                        message["reasoning_content"] = "fixture reasoning"
                    body = json.dumps({"choices": [{"message": message}],
                                       "usage": {"prompt_tokens": 11, "completion_tokens": 7}}).encode()
                    status = 200
                except Exception as exc:
                    endpoint_errors.append(exc)
                    body, status = b'{"error":"owned fixture assertion failed"}', 500
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def assess(prepared, archive, model, **kwargs):
            outer.assertFalse(kwargs["is_cancelled"]())
            outer.assertEqual(duration_minutes * 60,
                              prepared.claims.expires_at - prepared.claims.issued_at)
            if runner_subprocess:
                spawn = subprocess.Popen

                def launch(command, **options):
                    # The enclosing fixture command already supplies the offline sandbox.
                    outer.assertEqual("bridge", command[command.index("--network") + 1])
                    outer.assertIn("--read-only", command)
                    fixtures = Path(__file__).resolve().parents[1]
                    entry = (Path("/opt/pentrai/local_assessment.py") if VERIFY_PACKAGED_RUNNER
                             else fixtures / "runner/local_assessment.py")
                    return spawn([sys.executable, str(entry)],
                                 env={"PATH": os.environ["PATH"], "PYTHONPATH": f"{fixtures}:/opt/pentrai",
                                      "TMPDIR": "/job/tmp", "PYTHONDONTWRITEBYTECODE": "1"}, **options)

                with patch("control_plane.local_hexstrike_worker.subprocess.Popen", side_effect=launch):
                    return _docker_assessment(prepared, archive, model, **kwargs)
            with TemporaryDirectory(prefix="assessment-wiring-", dir=".tmp") as directory:
                workspace = Path(directory).resolve()
                archive_path = workspace / "source.zip"
                archive_path.write_bytes(archive)
                source, _ = stage_source(archive_path, workspace,
                                         prepared.scope.source_digest, len(archive))

                session = tool_session or MagicMock()
                if tool_session is None:
                    session.__aenter__.return_value = session
                    session.list_tools = AsyncMock(return_value=[
                        {"name": name, "inputSchema": {"type": "object"}}
                        for name in ("list_files", "execute_command", "nmap_scan")
                    ])
                    session.call_tool = AsyncMock(side_effect=[
                        {"success": True, "files": ["app.py"]},
                        {"success": True, "stdout": "PASSWORD = 'fixture-password'"},
                    ])
                with patch("execution_manager.job_agent.HexStrikeMCP", return_value=session), \
                     patch("execution_manager.job_agent._wait_for_server", new=AsyncMock()):
                    result = asyncio.run(run_job(prepared.scope, model, source_root=source,
                                                 on_stage=kwargs["on_stage"]))
                outer.assertEqual(["list_files", "execute_command"],
                                  [event["tool"] for event in result["events"]])
                return result

        server = ThreadingHTTPServer(("127.0.0.1", 0), ModelEndpoint)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        catalog = [{"id": "managed", "label": "Owned wiring fixture",
                    "provider_model": "owned-wiring-model",
                    "base_url": f"http://127.0.0.1:{server.server_port}/v1",
                    "key_env": "PENTRAI_LLM_API_KEY",
                    "prompt_credit_rate": 1, "completion_credit_rate": 1}]
        if effort:
            catalog[0]["reasoning_adapter"] = "deepseek"
        # Keep platform variables needed by the real HTTP/TLS libraries while
        # isolating every application/provider setting from the user's session.
        env = {name: os.environ[name] for name in ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP")
               if name in os.environ}
        env.update({"PENTRAI_DATABASE_URL": "sqlite+pysqlite:///:memory:",
               "PENTRAI_GRANT_SIGNING_KEY": "k" * 32,
               "PENTRAI_LOCAL_DEV_AUTH": "true", "PENTRAI_LOCAL_HEXSTRIKE_ENABLED": "true",
               "PENTRAI_LOCAL_ARTIFACT_ROOT": str(self.api.artifact_dir),
               "PENTRAI_LLM_API_KEY": "owned-wiring-key",
               "PENTRAI_MODEL_OPTIONS_JSON": json.dumps(catalog)})
        try:
            with patch.dict(os.environ, env, clear=True), \
                 patch("sys.argv", ["worker", "--organization-id", self.api.org_id,
                                    "--scan-id", self.scan_id]), \
                 patch("control_plane.local_hexstrike_worker.create_engine", return_value=self.api.engine), \
                 patch("control_plane.local_hexstrike_worker.check_local_dependencies"), \
                 patch("control_plane.local_hexstrike_worker._docker_assessment", side_effect=assess), \
                 patch("control_plane.local_hexstrike_worker.LocalDockerClient.delete_namespace") as cleanup, \
                 patch("builtins.print"):
                model_options = self.api.client.get(f"/v1/organizations/{self.api.org_id}/models")
                self.assertEqual(200, model_options.status_code)
                option = model_options.json()[0]
                self.assertEqual({"quick": 10, "standard": 30, "deep": 60}, option["review_minutes"])
                self.assertEqual({"quick": "low", "standard": "high", "deep": "max"} if effort else None,
                                 option["review_effort"])
                self.assertNotIn("key_env", option)
                if invalid_findings:
                    with patch("sys.stderr"), self.assertRaises(SystemExit) as error:
                        main()
                    self.assertEqual(1, error.exception.code)
                else:
                    main()
                cleanup.assert_called_once()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        self.assertEqual([], endpoint_errors)
        self.assertEqual(3, len(requests))
        self.assertEqual(sorted(remaining_by_turn, reverse=True), remaining_by_turn)
        if runner_subprocess:
            self.assertLess(remaining_by_turn[1], remaining_by_turn[0])

    def test_upload_to_worker_model_evidence_report_and_dashboard(self):
        self.run_workflow()
        response = self.api.client.get(self.path)
        self.assertEqual(200, response.status_code)
        self.assertEqual("completed", response.json()["state"])
        self.assertEqual("completed", response.json()["progress"]["health"])
        self.assertTrue(response.json()["progress"]["report_ready"])
        findings = self.api.client.get(self.path + "/findings")
        self.assertEqual(200, findings.status_code)
        self.assertEqual("Owned wiring finding", findings.json()[0]["title"])
        self.assertEqual("detected", findings.json()[0]["state"])
        report = self.api.client.get(self.path + "/report")
        self.assertEqual(200, report.status_code)
        self.assertIn("Owned wiring finding", report.json()["markdown"])
        self.assertIn("# Agent-authored wiring report", report.json()["markdown"])
        for extension, signature in (("md", b"# Agent-authored"), ("pdf", b"%PDF-"), ("docx", b"PK")):
            exported = self.api.client.get(self.path + "/report." + extension)
            self.assertEqual(200, exported.status_code)
            self.assertTrue(exported.content.startswith(signature))
        events = self.api.client.get(self.path + "/events?follow=false")
        self.assertEqual(200, events.status_code)
        self.assertIn("Assessment completed", events.text)
        self.assertNotIn("owned-wiring-key", events.text)
        with Session(self.api.engine) as session:
            scan = session.get(Scan, self.scan_id)
            self.assertEqual("hexstrike_local", scan.execution_backend)
            lease = session.scalar(select(RunnerLease).where(RunnerLease.scan_id == self.scan_id))
            self.assertIsNotNone(lease.cleaned_at)
            account = session.get(OrganizationCreditAccount, self.api.org_id)
            self.assertEqual((54, 0), (account.spent, account.reserved))

    def test_unbound_model_evidence_fails_and_dashboard_explains_failure(self):
        self.run_workflow(invalid_findings=True)
        response = self.api.client.get(self.path)
        self.assertEqual(200, response.status_code)
        self.assertEqual("failed", response.json()["state"])
        self.assertEqual("failed", response.json()["progress"]["health"])
        self.assertFalse(response.json()["progress"]["report_ready"])
        self.assertTrue(response.json()["progress"]["message"])
        self.assertEqual([], self.api.client.get(self.path + "/findings").json())
        with Session(self.api.engine) as session:
            self.assertEqual(ScanState.FAILED, session.get(Scan, self.scan_id).state)
            self.assertIsNone(session.scalar(select(ScanReport).where(ScanReport.scan_id == self.scan_id)))
            account = session.get(OrganizationCreditAccount, self.api.org_id)
            self.assertEqual((54, 0), (account.spent, account.reserved))

    def test_mock_hexstrike_tools_publish_agent_report_with_fixture_model(self):
        session = MagicMock()
        session.__aenter__.return_value = session
        session.list_tools = AsyncMock(return_value=[
            {"name": name, "inputSchema": {"type": "object"}}
            for name in ("list_files", "execute_command", "nmap_scan")
        ])
        session.call_tool = AsyncMock(side_effect=[
            {"success": True, "files": ["app.py"]},
            {"success": True, "stdout": "PASSWORD = 'fixture-password'"},
        ])
        self.run_workflow(tool_session=session)

        self.assertEqual([
            call("list_files", {"directory": "/job/tmp/source"}),
            call("execute_command", {"command": "cat /job/tmp/source/app.py", "use_cache": False}),
        ], session.call_tool.await_args_list)
        session.__aexit__.assert_awaited_once()
        report = self.api.client.get(self.path + "/report")
        self.assertEqual(200, report.status_code)
        self.assertIn("Owned wiring finding", report.json()["markdown"])

    def test_source_review_rejects_unlisted_tools_before_dispatch(self):
        with Session(self.api.engine) as database:
            prepared = prepare_runner_job(database, self.api.org_id, self.scan_id, b"k" * 32)
            scope = prepared.scope

        session = MagicMock()
        session.__aenter__.return_value = session
        session.list_tools = AsyncMock(return_value=[
            {"name": "nmap_scan", "inputSchema": {"type": "object"}},
        ])
        session.call_tool = AsyncMock()
        model = MagicMock()
        model.chat_tools.return_value = LLMToolTurn({
            "role": "assistant",
            "tool_calls": [{"function": {"name": "unlisted_fixture_tool", "arguments": "{}"}}],
        }, {})

        with patch("execution_manager.job_agent.HexStrikeMCP", return_value=session), \
             patch("execution_manager.job_agent._wait_for_server", new=AsyncMock()), \
             patch("execution_manager.job_agent._source_inventory", return_value='["app.py"]'):
            with self.assertRaisesRegex(ValueError, "unknown .* tool"):
                asyncio.run(run_job(scope, model))
        session.call_tool.assert_not_awaited()
        session.__aexit__.assert_awaited_once()

    def test_local_source_modes_resolve_provider_effort_and_signed_duration(self):
        for profile, label, effort, minutes in (("quick", "Fast", "low", 10),
                                                 ("standard", "Medium", "high", 30),
                                                 ("deep", "Full", "max", 60)):
            with self.subTest(profile=profile):
                if profile != "quick":
                    self.scan_id = self.fixture._upload_scan(profile)
                    self.path = f"/v1/organizations/{self.api.org_id}/scans/{self.scan_id}"
                self.run_workflow(effort=effort, duration_minutes=minutes)
                report = self.api.client.get(self.path + "/report")
                self.assertEqual(200, report.status_code, report.text)
                self.assertIn(f"Review mode: {label}. Runner time limit: {timedelta(minutes=minutes)}.",
                              report.json()["markdown"])
                self.assertNotIn("fixture reasoning", report.json()["markdown"])

    @unittest.skipUnless(os.getenv("PENTRAI_OFFLINE_FIXTURE_SANDBOX") == "1",
                         "requires the offline source-review fixture container")
    def test_real_runner_process_exchanges_source_and_model_frames(self):
        self.run_workflow(effort="low", runner_subprocess=True)
        report = self.api.client.get(self.path + "/report")
        self.assertEqual(200, report.status_code, report.text)
        self.assertIn("# Agent-authored wiring report", report.json()["markdown"])
