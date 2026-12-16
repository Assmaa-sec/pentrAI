"""Exercise bounded container stdio and stalled model calls without Docker."""
from datetime import timedelta
from io import BytesIO
import json
import shutil
import struct
import threading
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from control_plane.assessment_health import AssessmentFailure
from control_plane.local_hexstrike_worker import SOURCE_REVIEW_IMAGE, _docker_assessment
from control_plane.models import utcnow


class Process:
    def __init__(self, lines):
        self.stdin = BytesIO()
        self.stdout = BytesIO(b"".join(lines))
        self.returncode = None
        self.killed = False

    def poll(self):
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9

    def wait(self, timeout=None):
        if self.returncode is None:
            self.returncode = 0
        return self.returncode


def prepared(seconds=60):
    return SimpleNamespace(lease=SimpleNamespace(namespace="scan-" + "a" * 32),
        scope=SimpleNamespace(scan_id="scan", organization_id="org", lease_id="lease",
            source_digest="a" * 64, scope_digest="b" * 64, source_present=True,
            target_url=None, scope_note="owned source", profile="quick",
            expires_at=utcnow() + timedelta(seconds=seconds)))


class LocalAssessmentProtocolTests(unittest.TestCase):
    def execute(self, process, model=None, scope=None, **kwargs):
        with patch("control_plane.local_hexstrike_worker.subprocess.Popen", return_value=process):
            return _docker_assessment(scope or prepared(), b"zip", model or Mock(),
                image=SOURCE_REVIEW_IMAGE, docker="docker", **kwargs)

    def test_local_runner_rejects_legacy_image_and_empty_scope(self):
        with patch("control_plane.local_hexstrike_worker.subprocess.Popen") as spawn:
            with self.assertRaises(ValueError):
                _docker_assessment(prepared(), b"zip", Mock(),
                                   image="pentrai/source-review-runner:local", docker="docker")
            empty = prepared()
            empty.scope.source_present = False
            with self.assertRaises(ValueError):
                _docker_assessment(empty, b"", Mock(), image=SOURCE_REVIEW_IMAGE, docker="docker")
        spawn.assert_not_called()

    def test_source_only_runner_keeps_tool_network(self):
        process = Process([b'PENTRAI_RESULT {"owned": true}\n'])
        with patch("control_plane.local_hexstrike_worker.subprocess.Popen", return_value=process) as spawn:
            self.assertEqual({"owned": True}, _docker_assessment(
                prepared(), b"zip", Mock(), image=SOURCE_REVIEW_IMAGE, docker="docker",
            ))
        command = spawn.call_args.args[0]
        self.assertEqual("bridge", command[command.index("--network") + 1])
        self.assertNotIn("--add-host", command)

    def test_local_code_root_mounts_runner_packages_read_only(self):
        root = (Path(__file__).parents[1] / ".tmp" / f"code-root-{uuid4().hex}").resolve()
        root.mkdir(parents=True)
        try:
            for name in ("control_plane", "execution_manager", "pentrai_pipeline"):
                (root / name).mkdir()
            process = Process([b'PENTRAI_RESULT {"owned": true}\n'])
            with patch("control_plane.local_hexstrike_worker.subprocess.Popen",
                       return_value=process) as spawn:
                self.assertEqual({"owned": True}, _docker_assessment(
                    prepared(), b"zip", Mock(), image=SOURCE_REVIEW_IMAGE, docker="docker",
                    code_root=str(root),
                ))
            command = spawn.call_args.args[0]
            mounts = [command[index + 1] for index, item in enumerate(command) if item == "--mount"]
            self.assertEqual(3, len(mounts))
            for name in ("control_plane", "execution_manager", "pentrai_pipeline"):
                self.assertTrue(any(f"target=/opt/pentrai/{name},readonly" in mount for mount in mounts))
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_local_code_root_must_contain_runner_packages(self):
        root = (Path(__file__).parents[1] / ".tmp" / f"bad-code-root-{uuid4().hex}").resolve()
        root.mkdir(parents=True)
        try:
            with patch("control_plane.local_hexstrike_worker.subprocess.Popen") as spawn:
                with self.assertRaises(ValueError):
                    _docker_assessment(prepared(), b"zip", Mock(), image=SOURCE_REVIEW_IMAGE,
                                       docker="docker", code_root=str(root))
            spawn.assert_not_called()
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_website_runner_uses_network_and_pins_public_target(self):
        website = prepared()
        website.scope.target_url = "https://example.com/app"
        process = Process([b'PENTRAI_RESULT {"owned": true}\n'])
        with patch("control_plane.local_hexstrike_worker.subprocess.Popen", return_value=process) as spawn, \
             patch("control_plane.local_hexstrike_worker.resolve_target_ips", return_value=(("8.8.8.8",), 443)):
            self.assertEqual({"owned": True}, _docker_assessment(
                website, b"", Mock(), image=SOURCE_REVIEW_IMAGE, docker="docker",
            ))
        command = spawn.call_args.args[0]
        self.assertEqual("bridge", command[command.index("--network") + 1])
        self.assertIn("example.com:8.8.8.8", command[command.index("--add-host") + 1])

    def test_stage_and_error_messages_are_allowlisted(self):
        stage = Mock()
        process = Process([b"PENTRAI_STATUS archive\n", b"PENTRAI_ERROR archive\n"])
        with self.assertRaisesRegex(AssessmentFailure, "archive could not be prepared"):
            self.execute(process, on_stage=stage)
        stage.assert_called_once_with("archive")
        for message in (b"PENTRAI_STATUS private-source-content\n",
                        b"PENTRAI_ERROR SECRET-API-KEY\n", b"unexpected bytes\n", b""):
            with self.subTest(message=message):
                with self.assertRaises(ValueError) as error:
                    self.execute(Process([message]))
                self.assertNotIn("SECRET-API-KEY", str(error.exception))
                self.assertNotIn("private-source", str(error.exception))

    def test_success_keeps_existing_result_protocol(self):
        process = Process([b'PENTRAI_RESULT {"owned": true}\n'])
        self.assertEqual({"owned": True}, self.execute(process))
        self.assertTrue(process.stdin.closed)
        self.assertTrue(process.stdout.closed)

    def test_partial_pipe_writes_do_not_truncate_the_uploaded_source(self):
        class ShortWriter(BytesIO):
            captured = b""

            def write(self, data):
                return super().write(data[:3])

            def close(self):
                self.captured = self.getvalue()
                super().close()

        process = Process([b'PENTRAI_RESULT {"owned": true}\n'])
        process.stdin = ShortWriter()
        self.execute(process)
        payload = process.stdin.captured
        self.assertGreater(len(payload), 4)
        header_size = struct.unpack("!I", payload[:4])[0]
        header = json.loads(payload[4:4 + header_size])
        self.assertEqual(3, header["archive_bytes"])
        self.assertEqual(b"zip", payload[4 + header_size:])

    def test_stalled_model_is_bounded_by_job_deadline(self):
        release = threading.Event()
        done = threading.Event()

        def hang(*args, **kwargs):
            try:
                release.wait(5)
                return SimpleNamespace(message={}, usage={})
            finally:
                done.set()

        model = Mock()
        model.chat_tools.side_effect = hang
        process = Process([b'PENTRAI_MODEL {"messages": [], "tools": [{}]}\n'])
        try:
            with self.assertRaisesRegex(AssessmentFailure, "time limit"):
                self.execute(process, model, prepared(0.1))
            self.assertTrue(process.killed)
        finally:
            release.set()
            self.assertTrue(done.wait(2))

    def test_cancellation_interrupts_waiting_model(self):
        release = threading.Event()
        finished = threading.Event()
        model = Mock()

        def hang(*args, **kwargs):
            try:
                release.wait(5)
                return SimpleNamespace(message={}, usage={})
            finally:
                finished.set()

        model.chat_tools.side_effect = hang
        process = Process([b'PENTRAI_MODEL {"messages": [], "tools": [{}]}\n'])
        try:
            with self.assertRaises(AssessmentFailure):
                self.execute(process, model, is_cancelled=lambda: True)
            self.assertTrue(process.killed)
        finally:
            release.set()
            self.assertTrue(finished.wait(2))
