"""Read `claude mcp list`: names, transports and whether a server is disabled, never a target."""

from __future__ import annotations

import re
import tempfile
from typing import Literal

from mcp_audit.redaction import redact_text
from mcp_audit.sightings import ProgramOutput, Sighting, Transport, run_program

# A name with a space is taken only in the form Claude Code gives to claude.ai connectors.
_ENTRY = re.compile(r"(?P<name>claude\.ai [\w .&'()+-]{1,80}?|[\w@][\w.@:/+-]{0,119}?):\s+")
# A status starts with one of Claude Code's marks. "!" and "-" are common in arguments, so they need
# a known text too.
_STATUS = re.compile(
    r".*(\s-\s+(?:[✓✔✗✘⚠⏸○●]|[!-]\s*(?:Connected|Connection|Failed|Needs|Not configured|Pending|Disabled)\b)"
    r".*)"
)
_COLOR = re.compile(r"\x1b\[[0-9;:?]*[ -/]*[@-~]|[\ufe0e\ufe0f]")  # terminal colors, emoji variants
_HINT = re.compile(r"\((HTTP|SSE|STDIO|WS)\)\s*$", re.IGNORECASE)
_HEADER = re.compile(r"Checking MCP server health\W*")
_EMPTY = re.compile(r"No MCP servers configured\b.*")
_SCHEMES: dict[str, Transport] = {"http": "http", "https": "http", "ws": "ws", "wss": "ws"}


def _transport(target: str) -> Transport:
    hint = _HINT.search(target)
    if hint:
        kinds: dict[str, Transport] = {"http": "http", "sse": "sse", "stdio": "stdio", "ws": "ws"}
        return kinds[hint.group(1).lower()]
    scheme = re.match(r"(\w+)://", target)
    if scheme:
        return _SCHEMES.get(scheme.group(1).lower(), "unknown")
    return "stdio" if target.strip() else "unknown"


def _two_part_name(target: str) -> bool:
    """True when ``a: b: target`` could also be a server called ``a: b``."""
    before, colon, _ = target.partition(": ")
    return bool(colon) and not any(word.startswith("-") for word in before.split())


def parse_claude_mcp_list(text: str) -> tuple[list[Sighting], int]:
    """The servers listed as ``name: target - status``, and the number of lines not understood.

    An argument can hold a line break, and its next line must not pass for a
    server. So after a line without a status, everything up to and including the
    next status is unread. An argument with a copied status in it can fool this.
    """
    found: list[Sighting] = []
    unread = 0
    inside = said_empty = False
    for line in (_COLOR.sub("", raw).strip() for raw in text.split("\n")):
        if not line:
            continue
        if not (inside or found or unread) and (_HEADER.fullmatch(line) or _EMPTY.fullmatch(line)):
            said_empty = _EMPTY.fullmatch(line) is not None
            continue
        entry, status = _ENTRY.match(line), _STATUS.fullmatch(line)
        if entry and status and not inside:
            target = line[entry.end() : max(status.start(1), entry.end())]
            if not _two_part_name(target):
                name = redact_text(entry["name"])
                off: Literal[False] | None = None
                if re.match(r"\s-\s+[^\w\s]\s*Disabled\b", status.group(1), re.IGNORECASE):
                    off = False
                found.append(
                    Sighting(name=name, origin="claude_cli", transport=_transport(target), enabled=off)
                )
                continue
        unread += 1
        inside = status is None
    if not (found or unread or said_empty):
        raise ValueError("no list")
    return found, unread


def run_claude_mcp_list() -> ProgramOutput:
    # This command checks health, so it may start and contact servers of Claude
    # Code. That is why it runs only when asked for. The empty folder only keeps
    # the current project's own .mcp.json out of it.
    with tempfile.TemporaryDirectory(prefix="mcp-audit-list-") as empty:
        return run_program(["claude", "mcp", "list"], cwd=empty)
