"""Read-only source review policy and real MCP stdio contract."""

from __future__ import annotations

import importlib.util
import os
import shutil
import sys
import unittest
from pathlib import Path
from uuid import uuid4

from pentrai_pipeline.source_review_mcp import Snapshot


class SourceReviewTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        scratch = Path(".tmp").resolve() / f"source-review-{uuid4().hex}"
        scratch.mkdir(parents=True)
        self.addCleanup(shutil.rmtree, scratch)
        self.root = scratch / "source"
        self.root.mkdir()
        self.outside = scratch / "outside.txt"
        self.outside.write_text("outside snapshot", encoding="utf-8")
        (self.root / "src").mkdir()
        (self.root / "src" / "app.py").write_text("target = 'owned'\n# target\n", encoding="utf-8")
        (self.root / "src-extra.txt").write_text("target elsewhere", encoding="utf-8")

    def test_listing_and_read_are_bounded_to_snapshot(self):
        snapshot = Snapshot(self.root)
        first = snapshot.list_source_files(limit=1)
        self.assertEqual("src-extra.txt", first["files"][0]["path"])
        self.assertEqual(1, first["next_offset"])
        self.assertEqual("src/app.py", snapshot.list_source_files("src/")["files"][0]["path"])
        self.assertEqual("# target", snapshot.read_source_file("src/app.py", start_line=2)["text"])
        for path in ("../outside.txt", str(self.outside), "src/../outside.txt", "src\\app.py"):
            with self.subTest(path=path), self.assertRaises(ValueError) as error:
                snapshot.read_source_file(path)
            self.assertNotIn(str(self.outside), str(error.exception))

    def test_link_and_snapshot_changes_cannot_read_other_content(self):
        link = self.root / "link.txt"
        os.link(self.outside, link)
        symlink = self.root / "symlink.txt"
        try:
            symlink.symlink_to(self.outside)
        except OSError:
            pass  # Windows can deny unprivileged symlink creation.
        snapshot = Snapshot(self.root)
        with self.assertRaises(ValueError):
            snapshot.read_source_file("link.txt")
        with self.assertRaises(ValueError):
            snapshot.read_source_file("symlink.txt")
        (self.root / "src-extra.txt").write_text("changed after indexing", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "changed after staging"):
            snapshot.read_source_file("src-extra.txt")

    def test_search_pages_matches_and_reports_unreviewable_content(self):
        (self.root / "binary.dat").write_bytes(b"\x00\xff")
        (self.root / "large.txt").write_bytes(b"x" * (256 * 1024 + 1))
        snapshot = Snapshot(self.root)
        first = snapshot.search_source_text("target", "src", max_matches=1)
        self.assertEqual(1, first["matches"][0]["line"])
        second = snapshot.search_source_text(
            "target", "src", max_matches=1, offset=first["next_offset"],
            start_line=first["next_start_line"],
        )
        self.assertEqual(2, second["matches"][0]["line"])
        self.assertIsNone(second["next_offset"])
        self.assertEqual(2, snapshot.search_source_text("target")["skipped_files"])
        for filename in ("binary.dat", "large.txt"):
            with self.subTest(filename=filename), self.assertRaises(ValueError):
                snapshot.read_source_file(filename)

    def test_read_pages_text_before_the_output_limit(self):
        (self.root / "long.txt").write_text("a" * 4000 + "\n" + "b" * 4000, encoding="utf-8")
        result = Snapshot(self.root).read_source_file("long.txt")
        self.assertEqual(4000, len(result["text"]))
        self.assertEqual(2, result["next_line"])

    def test_read_resumes_in_long_lines_without_dropping_content(self):
        content = '"\\' * 4000
        (self.root / "minified.js").write_text(content, encoding="utf-8")
        snapshot = Snapshot(self.root)
        remaining = content
        line, column = 1, 1
        while line is not None:
            result = snapshot.read_source_file("minified.js", start_line=line, start_column=column)
            self.assertTrue(result["text"])
            self.assertTrue(remaining.startswith(result["text"]))
            remaining = remaining[len(result["text"]):]
            line, column = result["next_line"], result["next_column"]
        self.assertEqual("", remaining)

    def test_evaluator_answer_key_is_rejected_before_reading(self):
        folder = self.root / "wrapped" / "Guinea_Pig"
        folder.mkdir(parents=True)
        (folder / "solutions.md").write_text("synthetic fixture marker", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "answer key"):
            Snapshot(self.root)

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "requires the runner MCP extra")
    async def test_real_stdio_exposes_only_read_only_source_tools(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        params = StdioServerParameters(
            command=sys.executable,
            args=["-B", "-m", "pentrai_pipeline.source_review_mcp", "--source-root", str(self.root)],
            env={name: os.environ[name] for name in (
                "PATH", "PYTHONPATH", "SystemRoot", "WINDIR", "TEMP", "TMP",
            ) if name in os.environ},
        )
        async with stdio_client(params) as (reader, writer):
            async with ClientSession(reader, writer) as client:
                await client.initialize()
                tools = (await client.list_tools()).tools
                self.assertEqual(
                    ["list_source_files", "read_source_file", "search_source_text"],
                    [tool.name for tool in tools],
                )
                listed = await client.call_tool("list_source_files", {"path_prefix": "src"})
                self.assertFalse(listed.isError)
                self.assertEqual("src/app.py", listed.structuredContent["files"][0]["path"])
                result = await client.call_tool("read_source_file", {"path": "src/app.py"})
                self.assertFalse(result.isError)
                self.assertIn("owned", result.structuredContent["text"])
                rejected = await client.call_tool("read_source_file", {"path": "../outside.txt"})
                self.assertTrue(rejected.isError)
                self.assertNotIn(str(self.outside), str(rejected.content))
                self.assertNotIn("outside snapshot", str(rejected.content))
