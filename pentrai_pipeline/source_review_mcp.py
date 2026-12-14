"""Read-only MCP tools for one staged source snapshot."""

from __future__ import annotations

import argparse
import json
import os
import stat
import time
from pathlib import Path
from typing import Any

from .source_intake import IntakeLimits, MAX_SOURCE_PATH_CHARS, is_evaluator_answer_key


_LIMITS = IntakeLimits()
_MAX_TEXT_BYTES = 256 * 1024
_MAX_OUTPUT_CHARS = 6000
_MAX_SEARCH_BYTES = 4 * 1024 * 1024
_MAX_SEARCH_FILES = 250
_MAX_SEARCH_SECONDS = 2
SOURCE_REVIEW_TOOL_NAMES = ("list_source_files", "read_source_file", "search_source_text")


def _relative_path(value: str, *, prefix: bool = False) -> str:
    if prefix and not value:
        return ""
    if prefix:
        value = value.removesuffix("/")
    if (not value or len(value) > MAX_SOURCE_PATH_CHARS or "\\" in value or ":" in value
            or any(ord(character) < 32 or ord(character) == 127 for character in value)):
        raise ValueError("Use a relative path from the source listing.")
    parts = value.split("/")
    if len(parts) > _LIMITS.max_depth or any(part in {"", ".", ".."} for part in parts):
        raise ValueError("Use a relative path from the source listing.")
    return value


def _is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    )


def _fingerprint(info: os.stat_result) -> tuple[int, int, int, int, int, int]:
    # Windows lstat and fstat can report different creation-time precision for
    # the same file. File identity, size, modification time and link count agree.
    changed_at = 0 if os.name == "nt" else info.st_ctime_ns
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, changed_at, info.st_nlink


def _json_chars(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False))


class Snapshot:
    """Index regular files once and reject changes when reading them."""

    def __init__(self, root: Path):
        self.root, self.files = self._index(root)

    @staticmethod
    def _index(root: Path) -> tuple[Path, dict[str, os.stat_result]]:
        files = {}
        entries = 0
        try:
            root_info = root.lstat()
            if _is_link(root_info) or not stat.S_ISDIR(root_info.st_mode):
                raise ValueError("The source snapshot must be a real directory.")
            root = root.resolve(strict=True)
            pending = [root]
            while pending:
                directory = pending.pop()
                with os.scandir(directory) as children:
                    for child in children:
                        entries += 1
                        if entries > _LIMITS.max_members * _LIMITS.max_depth:
                            raise ValueError("The source snapshot exceeds the inventory limit.")
                        path = Path(child.path)
                        relative = path.relative_to(root).as_posix()
                        if is_evaluator_answer_key(relative) or is_evaluator_answer_key(f"{root.name}/{relative}"):
                            raise ValueError("The evaluator answer key must not enter the source review.")
                        try:
                            _relative_path(relative)
                        except ValueError:
                            continue
                        info = path.lstat()
                        if _is_link(info):
                            continue
                        if stat.S_ISDIR(info.st_mode):
                            pending.append(path)
                        elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                            files[relative] = info
                            if len(files) > _LIMITS.max_members:
                                raise ValueError("The source snapshot exceeds the file limit.")
        except OSError:
            raise ValueError("The source snapshot could not be indexed.") from None
        return root, dict(sorted(files.items()))

    def _paths(self, prefix: str) -> list[str]:
        prefix = _relative_path(prefix, prefix=True)
        return [path for path in self.files
                if not prefix or path == prefix or path.startswith(prefix + "/")]

    def _text(self, path: str, info: os.stat_result) -> str:
        if info.st_size > _MAX_TEXT_BYTES:
            raise ValueError("This file exceeds the text review size limit.")
        candidate = self.root.joinpath(*path.split("/"))
        try:
            if candidate.resolve(strict=True) != candidate:
                raise ValueError("This source file is no longer available.")
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
            flags |= getattr(os, "O_NONBLOCK", 0)
            with os.fdopen(os.open(candidate, flags), "rb") as stream:
                opened = os.fstat(stream.fileno())
                if (not stat.S_ISREG(opened.st_mode) or _is_link(opened)
                        or _fingerprint(opened) != _fingerprint(info)):
                    raise ValueError("This source file changed after staging.")
                content = stream.read(_MAX_TEXT_BYTES + 1)
                if len(content) != info.st_size or _fingerprint(os.fstat(stream.fileno())) != _fingerprint(info):
                    raise ValueError("This source file changed after staging.")
        except OSError:
            raise ValueError("This source file is no longer available.") from None
        try:
            if b"\0" in content:
                raise ValueError("This source file is not UTF-8 text.")
            return content.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise ValueError("This source file is not UTF-8 text.") from None

    def list_source_files(self, path_prefix: str = "", offset: int = 0, limit: int = 100) -> dict[str, Any]:
        """List submitted files under a relative directory or at a relative file path."""
        if not 0 <= offset <= _LIMITS.max_members or not 1 <= limit <= 100:
            raise ValueError("Offset must be nonnegative and limit must be between 1 and 100.")
        paths = self._paths(path_prefix)
        files = []
        used_chars = 0
        for path in paths[offset:offset + limit]:
            info = self.files[path]
            item = {"path": path, "size_bytes": info.st_size,
                    "text_size_supported": info.st_size <= _MAX_TEXT_BYTES}
            used_chars += _json_chars(item) + 2
            if used_chars > _MAX_OUTPUT_CHARS:
                break
            files.append(item)
        end = offset + len(files)
        return {
            "files": files,
            "next_offset": end if end < len(paths) else None,
            "total_files": len(paths),
        }

    def read_source_file(self, path: str, start_line: int = 1, line_count: int = 100,
                         start_column: int = 1) -> dict[str, Any]:
        """Read a bounded range of UTF-8 lines from a submitted file."""
        path = _relative_path(path)
        if start_line < 1 or start_column < 1 or not 1 <= line_count <= 100:
            raise ValueError("Use positive line and column numbers and a line count between 1 and 100.")
        info = self.files.get(path)
        if info is None:
            raise ValueError("This file is not in the submitted source snapshot.")
        lines = self._text(path, info).splitlines()
        excerpt = []
        used_chars = _json_chars(path)
        next_column = 1
        for line_number, line in enumerate(lines[start_line - 1:start_line - 1 + line_count], start=start_line):
            column = start_column if line_number == start_line else 1
            if column > len(line) + 1:
                raise ValueError("Start column exceeds the requested source line.")
            text = line[column - 1:]
            line_size = _json_chars(text)
            if used_chars + line_size > _MAX_OUTPUT_CHARS:
                if not excerpt:
                    count = (_MAX_OUTPUT_CHARS - used_chars - 2) // 6
                    excerpt.append(text[:count])
                    next_column = column + count
                break
            used_chars += line_size
            excerpt.append(text)
        end = start_line - 1 + len(excerpt)
        next_line = end if next_column > 1 else end + 1 if end < len(lines) else None
        return {
            "path": path,
            "start_line": start_line,
            "start_column": start_column,
            "end_line": end if excerpt else None,
            "text": "\n".join(excerpt),
            "next_line": next_line,
            "next_column": next_column if next_line is not None else None,
        }

    def search_source_text(self, query: str, path_prefix: str = "", max_matches: int = 30,
                           offset: int = 0, start_line: int = 1) -> dict[str, Any]:
        """Find literal, case-sensitive UTF-8 text in the submitted snapshot."""
        if (not query or len(query) > 128 or query.splitlines() != [query]
                or not 1 <= max_matches <= 50 or not 0 <= offset <= _LIMITS.max_members or start_line < 1):
            raise ValueError("Use a single-line search of up to 128 characters and valid search limits.")
        paths = self._paths(path_prefix)
        matches = []
        used_bytes = 0
        used_chars = 0
        skipped = 0
        deadline = time.monotonic() + _MAX_SEARCH_SECONDS
        for index, path in enumerate(paths[offset:offset + _MAX_SEARCH_FILES], start=offset):
            info = self.files[path]
            if time.monotonic() >= deadline or used_bytes + min(info.st_size, _MAX_TEXT_BYTES) > _MAX_SEARCH_BYTES:
                break
            try:
                used_bytes += min(info.st_size, _MAX_TEXT_BYTES)
                lines = self._text(path, info).splitlines()
            except ValueError:
                skipped += 1
                continue
            first_line = start_line if index == offset else 1
            for line_number, line in enumerate(lines[first_line - 1:], start=first_line):
                if time.monotonic() >= deadline:
                    return {"matches": matches, "skipped_files": skipped,
                            "next_offset": index, "next_start_line": line_number}
                column = line.find(query)
                if column >= 0:
                    start = max(0, column - 60)
                    match = {"path": path, "line": line_number, "column": column + 1,
                             "excerpt": line[start:start + 160]}
                    used_chars += _json_chars(match) + 2
                    if len(matches) == max_matches or used_chars > _MAX_OUTPUT_CHARS:
                        return {"matches": matches, "skipped_files": skipped,
                                "next_offset": index, "next_start_line": line_number}
                    matches.append(match)
        else:
            index = min(offset + _MAX_SEARCH_FILES, len(paths))
        return {"matches": matches, "skipped_files": skipped,
                "next_offset": index if index < len(paths) else None, "next_start_line": 1}


def main() -> None:
    from mcp.server.fastmcp import FastMCP
    from mcp.types import ToolAnnotations

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", required=True, type=Path)
    args = parser.parse_args()
    try:
        snapshot = Snapshot(args.source_root)
    except ValueError as exc:
        parser.error(str(exc))
    server = FastMCP("pentrai-source-review", log_level="ERROR")
    annotations = ToolAnnotations(
        readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False,
    )
    for name in SOURCE_REVIEW_TOOL_NAMES:
        server.add_tool(getattr(snapshot, name), annotations=annotations, structured_output=True)
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
