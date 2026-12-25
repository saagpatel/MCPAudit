"""Shared config decoding and value-free diagnostics."""

import json
import re
from collections.abc import Iterable
from pathlib import Path

import json5

from mcp_audit.discovery.base import ConfigParseError, logger
from mcp_audit.models import ClientType


def record_issue(issue: ConfigParseError, parse_errors: list[ConfigParseError] | None) -> None:
    if parse_errors is None:
        logger.warning("%s", issue)
    else:
        parse_errors.append(issue)


SETTINGS_FILE = "settings.json"  # VS Code's settings for everything, of which a few keys are about MCP
_MCP_KEYS = ("mcpServers", "servers", "mcp")
_ONLY_COMMENTS = re.compile(r"(?:\s++|//[^\n\r]*+|/\*(?s:.*?)\*/)*+")  # possessive: never goes back


class _Object(dict[str, object]):
    """A JSON object that remembers which of its keys were repeated."""

    repeated: list[str]


def _repeated_keys(*values: object) -> int:
    count, todo = 0, list(values)
    while todo:  # not recursive: a config can be nested deeper than Python calls may be
        value = todo.pop()
        if isinstance(value, _Object):
            count += len(value.repeated)
            todo.extend(value.values())
        elif isinstance(value, list):
            todo.extend(value)
    return count


def decode_config(
    text: str,
    source: str,
    client: ClientType,
    parse_errors: list[ConfigParseError] | None = None,
    *,
    jsonc: bool = False,
) -> dict[str, object]:
    text = text.lstrip("\ufeff")
    settings = client == ClientType.VSCODE and Path(source).name == SETTINGS_FILE
    if settings and _ONLY_COMMENTS.fullmatch(text):
        return {}
    if not text.strip():
        raise ConfigParseError(source, client, "empty config file")

    def pairs_hook(pairs: Iterable[tuple[str, object]]) -> _Object:
        result = _Object()
        result.repeated = []
        for key, value in pairs:
            if key in result:
                result.repeated.append(key)
            result[key] = value
        return result

    try:
        data: object
        if jsonc:
            try:
                data = json.loads(text, object_pairs_hook=pairs_hook)
            except ValueError:
                data = json5.loads(text, object_pairs_hook=pairs_hook)
        else:
            data = json.loads(text, object_pairs_hook=pairs_hook)
    except (ValueError, RecursionError) as exc:
        # Parser exceptions can quote credential-bearing input; retain only
        # their type, never the source excerpt.
        raise ConfigParseError(source, client, f"invalid JSON: {type(exc).__name__}") from exc
    if not isinstance(data, dict):
        raise ConfigParseError(source, client, "top-level structure is not an object")
    if settings:
        # The other settings are none of our business, and null means "not set" here.
        top = sum(key in _MCP_KEYS for key in data.repeated) if isinstance(data, _Object) else 0
        data = {key: data[key] for key in _MCP_KEYS if data.get(key) is not None}
        duplicates = top + _repeated_keys(*data.values())
        section = data.get("mcp")
        if isinstance(section, dict) and section.get("servers", ...) is None:
            del section["servers"]
    else:
        duplicates = _repeated_keys(data)
    if duplicates:
        record_issue(
            ConfigParseError(
                source,
                client,
                f"{duplicates} duplicate object key(s); last values retained; "
                "earlier definitions not audited",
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
        if not path.is_file():
            raise ConfigParseError(str(path), client, "config path is not a regular file")
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as exc:
        raise ConfigParseError(str(path), client, f"unreadable config file: {type(exc).__name__}") from exc
    return decode_config(text, str(path), client, parse_errors, jsonc=jsonc)
