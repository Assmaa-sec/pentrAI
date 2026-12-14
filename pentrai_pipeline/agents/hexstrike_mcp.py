"""Runner-local stdio MCP clients."""

from __future__ import annotations

from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any, Self
from urllib.parse import urlsplit
import sys


class _StdioMCP:
    def __init__(self, args: list[str]):
        self._args = args
        self._stack: AsyncExitStack | None = None
        self._session: Any = None

    async def __aenter__(self) -> Self:
        try:
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client
        except ImportError as exc:
            raise RuntimeError("install the runner extra to use MCP") from exc
        stack = AsyncExitStack()
        try:
            params = StdioServerParameters(
                command=sys.executable,
                args=self._args,
            )
            reader, writer = await stack.enter_async_context(stdio_client(params))
            self._session = await stack.enter_async_context(ClientSession(reader, writer))
            await self._session.initialize()
        except BaseException:
            await stack.aclose()
            self._session = None
            raise
        self._stack = stack
        return self

    async def __aexit__(self, *_exc: object) -> None:
        if self._stack is not None:
            await self._stack.aclose()
        self._stack = None
        self._session = None

    async def list_tools(self) -> list[dict[str, Any]]:
        if self._session is None:
            raise RuntimeError("MCP session is not connected")
        response = await self._session.list_tools()
        return [tool.model_dump(mode="json", by_alias=True) for tool in response.tools]

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if self._session is None:
            raise RuntimeError("MCP session is not connected")
        response = await self._session.call_tool(name, arguments)
        return response.model_dump(mode="json", by_alias=True)


class HexStrikeMCP(_StdioMCP):
    """Connect to the HexStrike bridge inside an isolated runner."""

    def __init__(self, bridge_path: Path, server_url: str):
        parsed = urlsplit(server_url)
        if (parsed.scheme != "http" or parsed.hostname not in {"localhost", "127.0.0.1", "::1"}
                or parsed.username or parsed.password or parsed.path not in {"", "/"}
                or parsed.query or parsed.fragment or parsed.port is None):
            raise ValueError("HexStrike server must be runner-local HTTP")
        if not bridge_path.is_file() or bridge_path.name != "pentrai_mcp.py":
            raise ValueError("native HexStrike MCP bridge is missing")
        super().__init__([str(bridge_path.resolve()), "--server", server_url])


class SourceReviewMCP(_StdioMCP):
    """Connect to read-only tools rooted at the staged source snapshot."""

    def __init__(self, source_root: Path):
        super().__init__(["-m", "pentrai_pipeline.source_review_mcp", "--source-root", str(source_root.absolute())])

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        result = await super().call_tool(name, arguments)
        data = result.get("structuredContent")
        if isinstance(data, dict) and not result.get("isError"):
            return {"structuredContent": data, "isError": False}
        return result
