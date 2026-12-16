import json
import asyncio
import unittest

from pentrai_pipeline.agents.hexstrike_findings import (
    _parse_report_submission, parse_finding_drafts, run_hexstrike_assessment, validate_report_evidence,
)
from pentrai_pipeline.agents.hexstrike_loop import LoopResult
from pentrai_pipeline.agents.llm import LLMToolTurn


class HexStrikeFindingTests(unittest.TestCase):
    def test_unrelated_same_run_output_does_not_promote_finding(self):
        observation, unrelated = "a" * 64, "b" * 64
        markdown = "# Agent report\n\nThe observation has not been reproduced."
        submission = _parse_report_submission({"markdown": markdown, "findings": [{
            "title": "Fixture observation", "severity": "low", "explanation": "Observed in the fixture.",
            "reproduction": "No reproduction was performed.", "evidence_sha256": [observation],
            "validation_evidence_sha256": [unrelated],
        }]})
        findings = validate_report_evidence(submission, [
            {"output_sha256": observation}, {"output_sha256": unrelated},
        ])
        self.assertEqual("detected", findings[0].state)
        self.assertEqual((unrelated,), findings[0].validation_evidence_sha256)
        self.assertEqual(markdown, submission.markdown)

    def test_model_explanation_becomes_evidence_linked_draft(self):
        digest = "a" * 64
        result = LoopResult(json.dumps({"findings": [{
            "title": "Possible unsafe query", "severity": "high",
            "explanation": "The query includes unsanitized input.",
            "evidence_sha256": [digest]}]}), events=[{"output_sha256": digest}])
        draft = parse_finding_drafts(result)[0]
        self.assertEqual(draft.source, "hexstrike")
        self.assertEqual(draft.state, "detected")
        self.assertEqual(draft.explanation, "The query includes unsanitized input.")

    def test_invented_evidence_rejected(self):
        result = LoopResult(json.dumps({"findings": [{
            "title": "Issue", "severity": "high", "explanation": "Claim",
            "evidence_sha256": ["b" * 64]}]}), events=[{"output_sha256": "a" * 64}])
        with self.assertRaisesRegex(ValueError, "evidence"):
            parse_finding_drafts(result)

    def test_empty_finding_list_is_valid(self):
        self.assertEqual(parse_finding_drafts(LoopResult('{"findings": []}')), [])

    def test_agent_publishes_report_through_harness_tool(self):
        class Session:
            def __init__(self):
                self.calls = []

            async def list_tools(self):
                return [{"name": "scan", "inputSchema": {"type": "object"}}]

            async def call_tool(self, name, arguments):
                self.calls.append((name, arguments))
                return {"stdout": "observed fixture evidence"}

        class Model:
            def __init__(self):
                self.turns = 0

            def chat_tools(self, messages, *, tools):
                self.turns += 1
                if self.turns == 1:
                    self.asserted = (messages[0]["role"] == "developer"
                                     and "publish_report" in messages[0]["content"]
                                     and "publish_report" in {tool["function"]["name"] for tool in tools})
                    return LLMToolTurn({"role": "assistant", "content": None, "tool_calls": [{
                        "id": "scan-1", "type": "function", "function": {
                            "name": "scan", "arguments": "{}"}}]}, {})
                evidence = json.loads(messages[-1]["content"])["output_sha256"]
                report = "# Agent report\n\n## Coverage\n\nOne synthetic scan."
                finding = {"title": "Agent finding", "severity": "high",
                           "explanation": "The agent observed the fixture issue.",
                           "reproduction": "Run the same synthetic scan.",
                           "evidence_sha256": [evidence], "validation_evidence_sha256": []}
                return LLMToolTurn({"role": "assistant", "content": None, "tool_calls": [{
                    "id": "report-1", "type": "function", "function": {
                        "name": "publish_report", "arguments": json.dumps({
                            "markdown": report, "findings": [finding]})}}]}, {})

        async def guard(_name, _arguments):
            pass
        model = Model()
        session = Session()
        result, findings = asyncio.run(run_hexstrike_assessment(model, session, [], guard))
        self.assertTrue(model.asserted)
        self.assertEqual([("scan", {})], session.calls)
        self.assertIn("# Agent report", result.report_markdown)
        self.assertEqual("detected", findings[0].state)
        self.assertEqual("Run the same synthetic scan.", findings[0].reproduction)

    def test_assessment_requires_report_publication(self):
        class Session:
            async def list_tools(self):
                return [{"name": "scan", "inputSchema": {"type": "object"}}]

        class Model:
            def chat_tools(self, messages, *, tools):
                return LLMToolTurn({"role": "assistant", "content": "text-only response"}, {})

        async def guard(_name, _arguments):
            pass
        with self.assertRaisesRegex(ValueError, "did not publish"):
            asyncio.run(run_hexstrike_assessment(Model(), Session(), [], guard))

    def test_empty_agent_report_requires_security_limitation(self):
        class Session:
            async def list_tools(self):
                return [{"name": "scan", "inputSchema": {"type": "object"}}]

        valid_markdown = (
            "# Empty assessment\n\nNo validated findings were identified within the declared scope, coverage, "
            "tools, and budget. This does not establish that the software is secure."
        )

        class Model:
            def __init__(self):
                self.calls = 0

            def chat_tools(self, messages, *, tools):
                self.calls += 1
                markdown = "# Empty\n\nNothing was checked." if self.calls == 1 else valid_markdown
                return LLMToolTurn({"role": "assistant", "content": None, "tool_calls": [{
                    "id": f"report-{self.calls}", "type": "function", "function": {
                        "name": "publish_report", "arguments": json.dumps({
                            "markdown": markdown, "findings": []})}}]}, {})

        async def guard(_name, _arguments):
            pass
        model = Model()
        result, findings = asyncio.run(run_hexstrike_assessment(model, Session(), [], guard))
        self.assertEqual(2, model.calls)
        self.assertEqual(valid_markdown, result.report_markdown)
        self.assertEqual([], findings)
