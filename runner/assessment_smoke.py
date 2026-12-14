"""Local source-to-model-to-HexStrike assessment probe; never calls a provider."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path

from execution_manager.job_agent import JobScope, run_job
from pentrai_pipeline.agents.llm import LLMToolTurn


class FixtureModel:
    def __init__(self, *, command="cat /job/tmp/source/app.py", expected="fixture-password",
                 title="Hardcoded fixture credential", coverage="Synthetic app.py was inspected with HexStrike.",
                 limitations="No running application or external target was assessed.") -> None:
        self.turns = 0
        self.command = command
        self.expected = expected
        self.title = title
        self.coverage = coverage
        self.limitations = limitations

    def chat_tools(self, messages, *, tools):
        self.turns += 1
        if self.turns == 1:
            names = {item["function"]["name"] for item in tools}
            if len(tools) < 170 or not {"execute_command", "nmap_scan", "publish_report"} <= names:
                raise AssertionError("full HexStrike and report tool catalog is incomplete")
            return LLMToolTurn({
                "role": "assistant", "content": None,
                "tool_calls": [{"id": "fixture-call-1", "type": "function", "function": {
                    "name": "execute_command",
                    "arguments": json.dumps({"command": self.command, "use_cache": False}),
                }}],
            }, {"prompt_tokens": 20, "completion_tokens": 8})
        if messages[-1]["role"] != "tool":
            raise AssertionError("HexStrike tool result was not returned to the model")
        tool_result = json.loads(messages[-1]["content"])
        if self.expected not in tool_result["result_excerpt"]:
            raise AssertionError("fixture evidence was not returned by HexStrike")
        finding = {"title": self.title, "severity": "low",
                   "explanation": f"The synthetic fixture observed: {self.expected}.",
                   "reproduction": f"Repeat the recorded HexStrike command: {self.command}",
                   "evidence_sha256": [tool_result["output_sha256"]],
                   "validation_evidence_sha256": []}
        markdown = ("# Agent-authored fixture assessment\n\n"
                    f"## Scope and coverage\n\n{self.coverage}\n\n"
                    f"## Findings\n\n{self.title}. See the structured finding for reproduction.\n\n"
                    f"## Limitations\n\n{self.limitations}")
        return LLMToolTurn({
            "role": "assistant", "content": None,
            "tool_calls": [{"id": "fixture-report", "type": "function", "function": {
                "name": "publish_report",
                "arguments": json.dumps({"markdown": markdown, "findings": [finding]}),
            }}],
        }, {"prompt_tokens": 16, "completion_tokens": 5})


async def main() -> None:
    source = Path("/job/tmp/source")
    source.mkdir(exist_ok=False)
    fixture = b"PASSWORD = 'fixture-password'\n"
    (source / "app.py").write_bytes(fixture)
    scope = JobScope.from_dict({
        "scan_id": "11111111-1111-4111-8111-111111111111",
        "organization_id": "22222222-2222-4222-8222-222222222222",
        "lease_id": "33333333-3333-4333-8333-333333333333",
        "source_digest": hashlib.sha256(fixture).hexdigest(),
        "scope_digest": hashlib.sha256(b"fixture scope").hexdigest(),
        "source_present": True, "target_url": None,
        "scope_note": "Inspect fixture source only", "profile": "quick",
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
    })
    result = await run_job(scope, FixtureModel(), source_root=source)
    if (len(result["events"]) != 1 or result["events"][0]["tool"] != "execute_command"
            or result["events"][0]["is_error"] or len(result["findings"]) != 1
            or result["findings"][0]["title"] != "Hardcoded fixture credential"
            or not result["report_markdown"].startswith("# Agent-authored fixture assessment")):
        raise AssertionError("model-selected HexStrike assessment failed")
    print("source-to-model-to-HexStrike assessment passed")


if __name__ == "__main__":
    asyncio.run(main())
