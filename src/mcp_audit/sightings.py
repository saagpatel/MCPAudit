"""Sightings: servers seen by `claude mcp list` or in the process table.

A sighting is a fact to list, never a launch config. It has no command, no
argument list and no URL field, it is not a ``ServerConfig``, and nothing here
imports the connector. Every command line is redacted before a sighting is
built, so no later output (console, JSON, HTML, SARIF or an error) can carry
a secret from it. Failures carry fixed text, never the output that failed.
"""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, ConfigDict

from mcp_audit.redaction import redact_argv, redact_text, redact_url
from mcp_audit.source_identity import LAUNCHERS, PACKAGE_RUNNERS, SHIMS, signature
from mcp_audit.terminal_text import strip_controls

Origin = Literal["claude_cli", "process"]
Runner = Callable[[], "tuple[int, str]"]

MAX_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_LINES = 50_000
MAX_SIGHTINGS = 500
MAX_LAUNCH_CHARS = 240
MAX_LINE_CHARS = 16_384  # a longer line is skipped whole, never cut: a cut could split a secret
_TIMEOUT_SECONDS = 30
_REDACTED_NAME = "<redacted>"


class Sighting(BaseModel):
    """One server seen at runtime or in Claude Code's own list. List only."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    origin: Origin
    transport: Literal["stdio", "http", "sse", "unknown"] = "unknown"
    launch: str  # redacted and shortened display text
    match_key: str  # from redacted values; used only to group sightings
    host_managed: bool | None = None  # process only: started by a known MCP host
    parent: str | None = None  # process only: redacted parent command


@dataclass
class SightingResult:
    sightings: list[Sighting] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _clean(text: str) -> str:
    return redact_text(strip_controls(text))


def _short(text: str) -> str:
    return text if len(text) <= MAX_LAUNCH_CHARS else text[: MAX_LAUNCH_CHARS - 3] + "..."


GENERIC_TOKENS = LAUNCHERS | SHIMS | PACKAGE_RUNNERS | {"run", "unknown", "exec", "start", "serve"}


def _key(argv: list[str], name: str) -> str:
    """Group key from the redacted launch; a bare launcher word would merge unrelated servers."""
    key = signature(argv[0], argv[1:], None)
    return f"name:{name}" if key.removeprefix("cmd:") in GENERIC_TOKENS else key


def _split(command_line: str) -> list[str]:
    try:
        return shlex.split(command_line)
    except ValueError:
        return command_line.split()


def _redacted_argv(command_line: str) -> list[str]:
    return [str(token) for token in redact_argv([strip_controls(t) for t in _split(command_line)])]


# ---------------------------------------------------------------- claude mcp list

_NAME_LINE = re.compile(r"^(?P<name>\S.*?):\s+(?P<rest>\S.*)$")
_STATUS_TAIL = re.compile(r"\s+-\s+.*$")
_TRANSPORT_HINT = re.compile(r"\((HTTP|SSE|STDIO)\)", re.IGNORECASE)
_URL = re.compile(r"https?://\S+")


def parse_claude_mcp_list(text: str) -> list[Sighting]:
    out: list[Sighting] = []
    for line in text.splitlines()[:MAX_LINES]:
        if len(line) > MAX_LINE_CHARS:
            continue
        match = _NAME_LINE.match(line.strip())
        if match is None:
            continue
        name, rest = match["name"].strip(), match["rest"].strip()
        hint = _TRANSPORT_HINT.search(rest)
        rest = _TRANSPORT_HINT.sub("", _STATUS_TAIL.sub("", rest)).strip()
        if not rest:
            # Listed but with nothing to launch (for example a plugin server that is not configured).
            clean = _clean(name)
            out.append(
                Sighting(
                    name=clean,
                    origin="claude_cli",
                    transport="http" if hint and hint.group(1).lower() == "http" else "unknown",
                    launch="(no launch shown)",
                    match_key=f"name:{clean}",
                )
            )
            continue
        url = _URL.search(rest)
        if url:
            safe_url = redact_url(strip_controls(url.group(0)))
            kind: Literal["http", "sse"] = "sse" if "sse" in safe_url.lower() else "http"
            if hint and hint.group(1).lower() == "sse":
                kind = "sse"
            key = signature(None, [], safe_url if safe_url != "<redacted>" else None)
            out.append(
                Sighting(
                    name=_clean(name),
                    origin="claude_cli",
                    transport=kind,
                    launch=_short(safe_url),
                    match_key=key,
                )
            )
            continue
        argv = _redacted_argv(rest)
        if not argv:
            continue
        out.append(
            Sighting(
                name=_clean(name),
                origin="claude_cli",
                transport="http" if hint and hint.group(1).lower() == "http" else "stdio",
                launch=_short(" ".join(argv)),
                match_key=_key(argv, _clean(name)),
            )
        )
    return out[:MAX_SIGHTINGS]


def _run_claude_mcp_list() -> tuple[int, str]:
    exe = shutil.which("claude")
    if not exe:
        return (127, "")
    try:
        # An empty folder nobody has trusted: Claude Code then does not start
        # user, plugin or managed stdio servers while listing them.
        with tempfile.TemporaryDirectory(prefix="mcp-audit-list-") as empty:
            proc = subprocess.run(
                [exe, "mcp", "list"],
                cwd=empty,
                capture_output=True,
                text=True,
                timeout=_TIMEOUT_SECONDS,
                stdin=subprocess.DEVNULL,
                check=False,
            )
    except (OSError, subprocess.SubprocessError):
        return (1, "")
    return (proc.returncode, (proc.stdout or "")[:MAX_OUTPUT_BYTES])


# ---------------------------------------------------------------- process table

_MARKERS = (
    "mcp-server",
    "mcp_server",
    "start-mcp-server",
    "modelcontextprotocol",
    "context7-mcp",
    "server-github",
    "/mcp-server.js",
    "mcp_config",
    "-mcp ",
    "-mcp.js",
)
_SELF_EXCLUDE = ("mcp-audit", "mcp_audit", "mcpaudit")
_HOST_PARENT_MARKERS = (
    "claude",
    "codex",
    "/disclaimer",
    "cursor",
    "windsurf",
    "code helper",
    "node_modules/.bin",
    "npm exec",
    "npx ",
    "mcp-server",
    "modelcontextprotocol",
    "hermes",
)
_LAUNCHER_BASENAMES = {
    "uv",
    "uvx",
    "npx",
    "npm",
    "pnpm",
    "bunx",
    "yarn",
    "sh",
    "bash",
    "zsh",
    "env",
    "login",
    "exec",
}
_PATH_NOISE = {
    "app",
    "dist",
    "src",
    "build",
    "lib",
    "out",
    "bin",
    "node_modules",
    ".venv",
    "venv",
    "contents",
    "helpers",
    "mcp_server",
    "mcp-server",
    "mcpserver",
    "server",
    "macos",
    "darwin",
}
_PID_ROW = re.compile(r"^\s*(\d+)\s+(\d+)\s+(.*)$")
_SCRIPT = re.compile(r"(\S+mcp[-_]server\S*\.(?:js|mjs|ts|py))")
_RUN_PKG = re.compile(r"\b(?:npx|uvx|bunx)\s+(?:(?:-y|--yes)\s+)*(@?[\w./-]+)")
_UV_RUN = re.compile(r"\brun\s+(@?[\w./-]+)\s*$")
_MODULE = re.compile(r"-m\s+([\w.]+)")
_DIRECTORY = re.compile(r"--directory\s+(/.+?)(?:\s+(?:run|python[\d.]*|node|--)\b|$)")
_BIN_MCP = re.compile(r"(?:^|/)([\w.-]+-mcp(?:-server)?)\b")


def _looks_like_mcp(line: str) -> bool:
    low = line.lower()
    return not any(s in low for s in _SELF_EXCLUDE) and any(m in low for m in _MARKERS)


def _project_from_path(path: str, *, drop_last: bool) -> str | None:
    parts = [p for p in path.split("/") if p]
    if drop_last:
        parts = parts[:-1]
    for part in reversed(parts):
        if part.lower() not in _PATH_NOISE:
            return part
    return parts[-1] if parts else None


def extract_identity(line: str) -> str | None:
    """A confident server name from a (redacted) process command line, or None."""
    m = _SCRIPT.search(line)
    if m and (name := _project_from_path(m.group(1), drop_last=True)):
        return name.lower()
    m = _BIN_MCP.search(line.split(" --", 1)[0])
    if m:
        return m.group(1).lower()
    m = _RUN_PKG.search(line) or _UV_RUN.search(line)
    if m:
        pkg = m.group(1)
        return pkg.split("/")[-1].lower() if "/" in pkg and not pkg.startswith("@") else pkg.lower()
    m = _MODULE.search(line)
    if m:
        return m.group(1).lower()
    m = _DIRECTORY.search(line)
    if m and (name := _project_from_path(m.group(1).strip(), drop_last=False)):
        return name.lower()
    return None


def _owner(ppid: str, pid_cmd: dict[str, str], pid_ppid: dict[str, str]) -> tuple[str, str]:
    """Climb past launcher shims (`uv run`, `npx`, a shell) to the process that owns the server."""
    cur, seen = ppid, set[str]()
    for _ in range(10):
        if not cur or cur in seen:
            break
        seen.add(cur)
        cmd = pid_cmd.get(cur, "")
        if cur == "1":
            return cur, cmd
        base = cmd.split()[0].rsplit("/", 1)[-1].lower() if cmd.split() else ""
        if base in _LAUNCHER_BASENAMES or "disclaimer" in cmd.lower():
            nxt = pid_ppid.get(cur)
            if not nxt:
                return cur, cmd
            cur = nxt
            continue
        return cur, cmd
    return cur, pid_cmd.get(cur, "")


def parse_ps_output(text: str) -> list[Sighting]:
    rows: list[tuple[str, str, str]] = []
    pid_cmd: dict[str, str] = {}
    pid_ppid: dict[str, str] = {}
    for line in text.splitlines()[:MAX_LINES]:
        m = _PID_ROW.match(line) if len(line) <= MAX_LINE_CHARS else None
        if m and m.group(3).strip():
            pid, ppid, cmd = m.group(1), m.group(2), m.group(3).strip()
            pid_cmd[pid], pid_ppid[pid] = cmd, ppid
            rows.append((pid, ppid, cmd))
    if not rows:
        raise ValueError("process listing had no rows")
    out: list[Sighting] = []
    seen: set[str] = set()
    for _pid, ppid, raw in rows:
        if not _looks_like_mcp(raw):  # cheap test on text that is never kept
            continue
        # Redact first: everything after this works on the redacted line only.
        argv = _redacted_argv(raw)
        line = " ".join(argv)
        if not _looks_like_mcp(line):
            continue
        name = extract_identity(line)
        if not name or name in seen:
            continue
        seen.add(name)
        owner_pid, parent_raw = _owner(ppid, pid_cmd, pid_ppid)
        parent = _short(" ".join(_redacted_argv(parent_raw)))[:80] if parent_raw else ""
        managed = (
            False
            if owner_pid == "1"
            else bool(parent) and any(marker in parent.lower() for marker in _HOST_PARENT_MARKERS)
        )
        out.append(
            Sighting(
                name=_clean(name),
                origin="process",
                transport="stdio",
                launch=_short(line),
                match_key=_key(argv, name),
                host_managed=managed,
                parent=parent or None,
            )
        )
        if len(out) >= MAX_SIGHTINGS:
            break
    return out


def _run_ps() -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["ps", "-axww", "-o", "pid=,ppid=,command="],
            capture_output=True,
            text=True,
            timeout=_TIMEOUT_SECONDS,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return (1, "")
    return (proc.returncode, (proc.stdout or "")[:MAX_OUTPUT_BYTES])


def collect_sightings(
    *,
    from_claude_cli: bool = False,
    running: bool = False,
    claude_runner: Runner | None = None,
    ps_runner: Runner | None = None,
) -> SightingResult:
    """Run only the sources asked for. Errors are fixed text, never program output."""
    result = SightingResult()
    if from_claude_cli:
        code, text = (claude_runner or _run_claude_mcp_list)()
        if code != 0:
            result.errors.append(f"claude mcp list unavailable (exit status {code}); no sightings from it")
        else:
            result.sightings.extend(parse_claude_mcp_list(text))
    if running:
        code, text = (ps_runner or _run_ps)()
        try:
            if code != 0:
                raise ValueError
            result.sightings.extend(parse_ps_output(text))
        except ValueError:
            result.errors.append(f"process listing unavailable (exit status {code}); no sightings from it")
    return result
