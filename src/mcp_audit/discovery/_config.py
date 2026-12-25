"""Shared config decoding and value-free diagnostics."""

import json
import re
import stat
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import json5

from mcp_audit.discovery.base import ConfigParseError, logger
from mcp_audit.models import ClientType


def record_issue(issue: ConfigParseError, parse_errors: list[ConfigParseError] | None) -> None:
    if parse_errors is None:
        logger.warning("%s", issue)
    else:
        parse_errors.append(issue)


_NO_SERVER_AFFECTED = "last values retained; none is in a server map or on the way to one"


def may_hide_servers(finding_type: str, reason: str) -> bool:
    """Whether servers can be missing because of this diagnostic. A repeated editor option hides none."""
    return finding_type != "duplicate_config_key" or not reason.endswith(_NO_SERVER_AFFECTED)


class _Object(dict[str, object]):
    """A decoded JSON object that remembers which of its keys were repeated."""

    def __init__(self, pairs: Iterable[tuple[str, object]]) -> None:
        super().__init__()
        self.repeated: list[str] = []
        for key, value in pairs:
            if key in self:
                self.repeated.append(key)
            self[key] = value


def _repeats_in_server_maps(data: object, client: ClientType, *, any_layout: bool) -> bool:
    """Whether a key is repeated in a server map or on the way to one."""
    # None means "everything from here on", "*" any key.
    ways: dict[str, Any] = {"mcpServers": None}
    if any_layout or client == ClientType.VSCODE:
        ways |= {"servers": None, "mcp": {"servers": None}}
    if any_layout or client == ClientType.CLAUDE_CODE:
        ways |= {"projects": {"*": {"mcpServers": None}}}
    stack: list[tuple[object, dict[str, Any] | None]] = [(data, ways)]
    while stack:
        node, way = stack.pop()
        if isinstance(node, list) and way is None:
            stack.extend((item, None) for item in node)
        if not isinstance(node, _Object):
            continue
        if any(way is None or key in way or "*" in way for key in node.repeated):
            return True
        for key, value in node.items():
            if way is None or key in way or "*" in way:
                stack.append((value, None if way is None else way.get(key, way.get("*"))))
    return False


def _says_nothing(text: str) -> bool:
    """Whether the parser sees no value here: it then reads one put on the next line, and nothing else."""
    try:
        return bool(json5.loads(text + "\n{}") == {})
    except ValueError:
        return False


def decode_config(
    text: str,
    source: str,
    client: ClientType,
    parse_errors: list[ConfigParseError] | None = None,
    *,
    jsonc: bool = False,
) -> dict[str, object]:
    text = text.lstrip("\ufeff")
    # Only comments say "no servers". No text at all does not, except in VS Code's settings.json,
    # which holds every editor setting and is often empty.
    settings = client == ClientType.VSCODE and Path(source).name == "settings.json"
    may_say_nothing = settings or (client in (ClientType.CURSOR, ClientType.VSCODE) and "/" in text)
    if not text.strip() and not settings:
        raise ConfigParseError(source, client, "empty config file")
    duplicates = 0

    def pairs_hook(pairs: Iterable[tuple[str, object]]) -> dict[str, object]:
        nonlocal duplicates
        result = _Object(pairs)
        duplicates += len(result.repeated)
        return result

    try:
        data: object
        if jsonc:
            try:
                data = json.loads(text, object_pairs_hook=pairs_hook)
            except ValueError:
                # A failed partial decode may already have counted nested keys.
                duplicates = 0
                try:
                    data = json5.loads(text, object_pairs_hook=pairs_hook)
                except ValueError:
                    if not may_say_nothing or not _says_nothing(text):
                        raise
                    data = {"mcpServers": {}}
        else:
            data = json.loads(text, object_pairs_hook=pairs_hook)
    except (ValueError, RecursionError) as exc:
        # Parser exceptions can quote credential-bearing input; retain only
        # their type and the line, never the source excerpt.
        line = re.match(r"<string>:(\d+) ", str(exc))  # as json5 words it
        number = line[1] if line else getattr(exc, "lineno", None)
        where = f" in line {number}" if number else ""
        raise ConfigParseError(source, client, f"invalid JSON: {type(exc).__name__}{where}") from exc
    if not isinstance(data, dict):
        raise ConfigParseError(source, client, "top-level structure is not an object")
    if duplicates:
        # Only an explicitly named file is Claude Code's and JSONC. It may have any client's layout.
        any_layout = jsonc and client == ClientType.CLAUDE_CODE
        affected = _repeats_in_server_maps(data, client, any_layout=any_layout)
        retained = "last values retained; earlier definitions not audited"
        record_issue(
            ConfigParseError(
                source,
                client,
                f"{duplicates} duplicate object key(s); {retained if affected else _NO_SERVER_AFFECTED}",
                finding_type="duplicate_config_key",
            ),
            parse_errors,
        )
    return data


def read_config(
    path: Path,
    client: ClientType,
    parse_errors: list[ConfigParseError] | None = None,
    *,
    jsonc: bool = False,
) -> dict[str, object]:
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            raise ConfigParseError(str(path), client, "config path is not a regular file")
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as exc:
        raise ConfigParseError(str(path), client, f"unreadable config file: {type(exc).__name__}") from exc
    return decode_config(text, str(path), client, parse_errors, jsonc=jsonc)
