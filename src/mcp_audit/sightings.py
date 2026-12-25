"""Sightings: servers seen by `claude mcp list` or in the process table.

A sighting is a fact to list, never a launch config. It holds a name, where it
was seen and, for a process, whether a known client started it. Command lines
can hold secrets in any shape, and ps prints them without quotes, so no part of
one is kept except the package or server name found at a known position. A
line whose name is not certain is counted, never quoted. Failures carry fixed
text, never the output that failed.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, ConfigDict

from mcp_audit.redaction import redact_text

Runner = Callable[[], "tuple[int, str]"]
Transport = Literal["stdio", "http", "sse", "ws", "unknown"]

MAX_OUTPUT_CHARS = 8 * 1024 * 1024
MAX_SIGHTINGS = 500
UNNAMED = "(unnamed)"  # a process that mentions MCP in a form this module does not recognize
_TIMEOUT_SECONDS = 30


class Sighting(BaseModel):
    """One server seen at runtime or in Claude Code's own list. List only."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    origin: Literal["claude_cli", "process"]
    transport: Transport = "unknown"
    host_managed: bool | None = None  # process only: started by a known MCP client; None if not known


@dataclass
class SightingResult:
    sightings: list[Sighting] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------- claude mcp list

# A name with a space is taken only in the form Claude Code gives to claude.ai connectors.
_ENTRY = re.compile(r"(?P<name>claude\.ai [\w .&'()+-]{1,80}?|[\w@][\w.@:/+-]{0,119}?):\s+")
_STATUS = re.compile(
    r".*(\s-\s+[^\w\s]\s*(?:Connected|Connection \w+|Failed to connect|Needs authentication"
    r"|Not configured|Pending approval|Disabled)\b[^:]{0,80})"
)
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
    next status is unread. Only an argument that copies a whole status can fool this.
    """
    found: list[Sighting] = []
    unread = 0
    inside = said_empty = False
    for line in (raw.strip() for raw in text.split("\n")):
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
                found.append(Sighting(name=name, origin="claude_cli", transport=_transport(target)))
                continue
        unread += 1
        inside = status is None
    if not (found or unread or said_empty):
        raise ValueError("no list")
    return found, unread


def _run(argv: list[str], cwd: str | None = None) -> tuple[int, str]:
    """Exit status and output. Bytes that are not UTF-8 are replaced: any process can hold some."""
    try:
        proc = subprocess.run(
            argv,
            cwd=cwd,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=_TIMEOUT_SECONDS,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except FileNotFoundError:
        return (127, "")
    except (OSError, subprocess.SubprocessError):
        return (1, "")
    return (proc.returncode, proc.stdout or "")


def _run_claude_mcp_list() -> tuple[int, str]:
    # This command checks health, so it may start and contact servers of Claude
    # Code. That is why it runs only when asked for. The empty folder only keeps
    # the current project's own .mcp.json out of it.
    with tempfile.TemporaryDirectory(prefix="mcp-audit-list-") as empty:
        return _run(["claude", "mcp", "list"], cwd=empty)


# ---------------------------------------------------------------- process table

_PID_ROW = re.compile(r"\s*(\d+)\s+(\d+)\s+(\S.*)")
_WORD = re.compile(r"(?!-)[\w./@+~-]+")
_PACKAGE = re.compile(r"(?:@[\w.-]+/)?\w[\w.-]*(?=$|@|==|\[)")
_PYTHON = re.compile(r"python[\d.]*")
_SHELLS = {"sh", "bash", "zsh", "dash"}
_PACKAGE_RUNNERS: dict[str, list[str]] = {
    "npx": [],
    "bunx": [],
    "pnpx": [],
    "uvx": [],
    "npm": ["exec"],
    "pnpm": ["dlx"],
    "yarn": ["dlx"],
    "pipx": ["run"],
    "uv": ["tool", "run"],
}
# The flag whose value is the package. `uvx -p` is a Python version, so it is not here.
_NPM_PACKAGE_FLAGS = {"-p", "--package"}
_PACKAGE_FLAGS: dict[str, set[str]] = {"uvx": {"--from"}, "uv": {"--from"}, "pipx": set()}
# Flags that take no value. Any other flag ends the search: ps shows no quotes, so
# where a flag's value stops cannot be known.
_RUNNER_FLAGS = {"-y", "--yes", "-q", "--quiet", "--"}
_PYTHON_FLAGS = {"-u", "-I", "-B", "-E", "-s"}
_NODE_FLAGS = {"--no-warnings", "--enable-source-maps"}
_SCRIPT_SUFFIXES = (".js", ".mjs", ".cjs", ".ts", ".py", ".sh")
_GENERIC = {"", ".", "..", "app", "bin", ".bin", "build", "cli", "contents", "darwin", "dist", "helpers"}
_GENERIC |= {"index", "lib", "macos", "main", "__main__", "mcp", "mcp-server", "mcp_server", "mcpserver"}
_GENERIC |= {"out", "run", "server", "src", "start", ".venv", "venv"}
_GENERIC |= {"opt", "usr", "local", "users", "home", "root", "tmp", "var", "private"}
_HOST = re.compile(
    r"(?:\S*/)?(?:claude|codex|cursor|windsurf)(?:\s|$)"
    r"|(?:/[^\s/]+)*/(?:claude|codex|cursor|windsurf|visual studio code)\.app/",
    re.IGNORECASE,
)


def _mentions_mcp(text: str) -> bool:
    low = text.lower()
    return "mcp" in low or "modelcontextprotocol" in low


def _package_name(word: str) -> str | None:
    match = _PACKAGE.match(word)
    return match.group(0) if match and _mentions_mcp(match.group(0)) else None


def _script_name(path: str) -> str | None:
    """The package, script or project folder a script path names. Generic names are passed over."""
    parts = path.split("/")
    if "node_modules" in parts[:-1]:
        inside = parts[len(parts) - parts[::-1].index("node_modules") :]
        if inside[0] != ".bin":
            return _package_name("/".join(inside[: 2 if inside[0].startswith("@") else 1]))
    stem = parts[-1]
    for suffix in _SCRIPT_SUFFIXES:
        stem = stem.removesuffix(suffix)
    installed = parts[-2:-1] in (["bin"], [".bin"])
    if stem == parts[-1] and not installed:
        return None  # not a script: a folder name with a space in it ends here
    if stem.lower() not in _GENERIC and _mentions_mcp(stem):
        return stem
    if installed:
        return None  # some other tool, such as a test runner, inside a project
    for index in range(len(parts) - 2, -1, -1):
        if parts[index].lower() not in _GENERIC:
            # A person's home folder says who they are, not which server this is.
            own_home = parts[max(index - 1, 0)] in ("Users", "home")
            return None if own_home or not _mentions_mcp("/".join(parts[index:])) else parts[index]
    return None


def process_name(command: str) -> str | None:
    """The server name in a command line as ps prints it, or None when it is not certain."""
    words = command.split(" ", 16)[:16]  # an empty argument leaves an empty word, which is no name
    for _ in range(4):  # a shell can start a runner that starts a script
        if not words or not _WORD.fullmatch(words[0]):
            return None
        program = words[0].rsplit("/", 1)[-1]
        base, rest = program.lower(), words[1:]
        prefix = _PACKAGE_RUNNERS.get(base)
        if prefix is not None and rest[: len(prefix)] == prefix:
            rest = _after_flags(rest[len(prefix) :], _RUNNER_FLAGS)
            if rest and rest[0] in _PACKAGE_FLAGS.get(base, _NPM_PACKAGE_FLAGS):
                rest = rest[1:]
            return _package_name(rest[0]) if rest else None
        if base == "uv" and rest[:1] == ["run"]:
            words = rest[1:]
        elif base == "uv" and rest[:1] == ["--directory"] and rest[2:3] == ["run"]:
            words = rest[3:]
        elif base in _SHELLS and rest[:1] == ["-c"]:
            words = rest[1:]
        elif _PYTHON.fullmatch(base) and (rest := _after_flags(rest, _PYTHON_FLAGS))[:1] == ["-m"]:
            module = rest[1] if len(rest) > 1 else ""
            return module if re.fullmatch(r"\w[\w.]*", module) and _mentions_mcp(module) else None
        elif base in _SHELLS or base in ("node", "bun", "deno") or _PYTHON.fullmatch(base):
            rest = _after_flags(rest, _NODE_FLAGS) if base == "node" else rest
            return _script_name(rest[0]) if rest and _WORD.fullmatch(rest[0]) else None
        elif base.endswith(_SCRIPT_SUFFIXES):
            return _script_name(words[0])
        else:
            return program if _mentions_mcp(program) else None
    return None


def _after_flags(words: list[str], flags: set[str]) -> list[str]:
    while words and words[0] in flags:
        words = words[1:]
    return words


def _is_launcher(command: str) -> bool:
    base = command.split(None, 1)[0].rsplit("/", 1)[-1].lower()
    return base in _SHELLS or base in _PACKAGE_RUNNERS


def _host_managed(pid: str, table: dict[str, tuple[str, str]]) -> bool | None:
    """Climb past `uv run`, `npx` or a shell to the process that started the server."""
    for _ in range(10):
        parent = table[pid][0]
        if parent in ("0", "1"):
            return False
        if parent not in table:
            return None
        if _HOST.match(table[parent][1]):
            return True
        if not _is_launcher(table[parent][1]):
            return False
        pid = parent
    return None


def _own_pids(table: dict[str, tuple[str, str]]) -> set[str]:
    """This process, and the `uv run mcp-audit` or `uvx mcp-audits` that started it."""
    pid = str(os.getpid())
    own = {pid}
    while pid in table:
        pid = table[pid][0]
        if pid in own or pid not in table or not _is_launcher(table[pid][1]):
            break
        if process_name(table[pid][1]) not in ("mcp-audit", "mcp-audits"):
            break
        own.add(pid)
    return own


def parse_ps_output(text: str) -> tuple[list[Sighting], int]:
    """One sighting for each process that mentions MCP, and the number of rows not understood.

    One row is one process: ps on macOS prints a line break in an argument as ``\\012``.
    """
    table: dict[str, tuple[str, str]] = {}
    unread = 0
    for line in text.split("\n"):
        row = _PID_ROW.fullmatch(line)
        if row and row.group(1) not in table:
            table[row.group(1)] = (row.group(2), row.group(3))
        elif line.strip():
            unread += 1
    if not table:
        raise ValueError("process listing had no rows")
    own = _own_pids(table)
    found = [
        Sighting(
            name=redact_text(process_name(command) or UNNAMED),
            origin="process",
            host_managed=_host_managed(pid, table),
        )
        for pid, (_parent, command) in table.items()
        if pid not in own and _mentions_mcp(command)
    ]
    return found, unread


def _run_ps() -> tuple[int, str]:
    return _run(["ps", "-axww", "-o", "pid=,ppid=,command="])


def collect_sightings(
    *,
    from_claude_cli: bool = False,
    running: bool = False,
    claude_runner: Runner | None = None,
    ps_runner: Runner | None = None,
) -> SightingResult:
    """Run only the sources asked for. Errors are fixed text and counts, never program output."""
    result = SightingResult()
    # The process table comes first, so servers that `claude mcp list` starts are not in it.
    sources: list[tuple[str, Runner, Callable[[str], tuple[list[Sighting], int]]]] = []
    if running:
        sources.append(("process listing", ps_runner or _run_ps, parse_ps_output))
    if from_claude_cli:
        sources.append(("claude mcp list", claude_runner or _run_claude_mcp_list, parse_claude_mcp_list))
    for label, runner, parse in sources:
        code, text = runner()
        try:
            if code != 0:
                raise ValueError
            found, unread = parse(text[:MAX_OUTPUT_CHARS])
        except ValueError:
            result.errors.append(f"{label} unavailable (exit status {code}); no servers listed from it")
            continue
        result.sightings.extend(found[:MAX_SIGHTINGS])
        if len(text) > MAX_OUTPUT_CHARS:
            result.errors.append(f"{label}: output over {MAX_OUTPUT_CHARS} characters; the rest was not read")
        if len(found) > MAX_SIGHTINGS:
            extra = len(found) - MAX_SIGHTINGS
            result.errors.append(f"{label}: {extra} servers over the {MAX_SIGHTINGS} limit are not listed")
        if unread:
            result.errors.append(f"{label}: {unread} lines not understood; servers on them are not listed")
    return result
