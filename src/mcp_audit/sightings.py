"""Sightings: servers seen by `claude mcp list` or in the process table.

A sighting is a fact to list, never a launch config. It holds a name, where it
was seen and, for a process, whether a known client started it. Command lines
can hold secrets in any shape, and ps prints them without quotes, so no part of
one is kept except the package, module, script or program name found at a known
position. What cannot be named is counted, never quoted. Failures carry fixed
text, never the output that failed.
"""

from __future__ import annotations

import itertools
import os
import re
import selectors
import signal
import subprocess
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

from mcp_audit.redaction import redact_text

Transport = Literal["stdio", "http", "sse", "ws", "unknown"]

MAX_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_SIGHTINGS = 500
MAX_NAME_CHARS = 200
_TIMEOUT_SECONDS = 30.0


class Sighting(BaseModel):
    """One server seen at runtime or in Claude Code's own list. List only."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    origin: Literal["claude_cli", "process"]
    transport: Transport = "unknown"
    host_managed: Literal[True] | None = None  # a known MCP client started it; None if that is not known
    enabled: Literal[False] | None = None  # Claude Code lists it as disabled


@dataclass
class SightingResult:
    sightings: list[Sighting] = field(default_factory=list)
    claude_ran: bool = False
    unnamed_processes: int = 0  # they mention MCP in their command line and could not be identified
    folded_processes: int = 0  # part of a listed launcher, but with another name
    errors: list[str] = field(default_factory=list)


@dataclass
class ProgramOutput:
    code: int | None  # None: it was stopped before it ended
    text: str
    timed_out: bool = False
    cut: bool = False  # it printed more than the limit
    started: bool = True


Runner = Callable[[], ProgramOutput]


def _stop_group(proc: subprocess.Popen[bytes]) -> None:
    """End the program and what it started. Its own session makes them one process group."""
    for number in (signal.SIGTERM, signal.SIGKILL):
        end = time.monotonic() + 1.0
        try:
            os.killpg(proc.pid, number)
            while time.monotonic() < end:
                proc.poll()  # an ended leader stays in the group until it is collected
                os.killpg(proc.pid, 0)
                time.sleep(0.02)
        except (ProcessLookupError, PermissionError):
            break
    proc.wait()


def run_program(argv: list[str], cwd: str | None = None) -> ProgramOutput:
    """Run a program for at most the time limit and read at most the size limit."""
    if os.name != "posix":
        return ProgramOutput(1, "", started=False)
    # Colors would stand between the text and its marks.
    env = {key: value for key, value in os.environ.items() if key != "FORCE_COLOR"} | {"NO_COLOR": "1"}
    try:
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError as exc:
        return ProgramOutput(127 if isinstance(exc, FileNotFoundError) else 1, "", started=False)
    assert proc.stdout is not None
    data = bytearray()
    deadline = time.monotonic() + _TIMEOUT_SECONDS
    ended = timed_out = False
    try:
        with proc.stdout, selectors.DefaultSelector() as ready:
            ready.register(proc.stdout, selectors.EVENT_READ)
            while len(data) <= MAX_OUTPUT_BYTES:
                left = deadline - time.monotonic()
                if left <= 0:
                    timed_out = True
                    break
                # A program it started can keep the pipe open, so its own end counts as the end.
                ended = proc.poll() is not None
                if ready.select(0 if ended else min(left, 0.1)):
                    chunk = os.read(proc.stdout.fileno(), 65536)
                    data += chunk
                    if chunk:
                        continue
                    ended = True
                if ended:
                    break
        if ended:
            try:
                proc.wait(max(deadline - time.monotonic(), 0.1))
            except subprocess.TimeoutExpired:
                timed_out = True
        code = proc.poll()
    finally:
        _stop_group(proc)
    cut = len(data) > MAX_OUTPUT_BYTES
    # Bytes that are not UTF-8 are replaced: any process can hold some.
    text = bytes(data[:MAX_OUTPUT_BYTES]).decode("utf-8", "replace")
    if cut or timed_out:
        text = text[: text.rfind("\n") + 1]  # the last line may be half a name
    return ProgramOutput(code, text, timed_out=timed_out, cut=cut)


_PID_ROW = re.compile(r"\s*(\d+)\s+(\d+)\s+(\S.*)")
_WORD = re.compile(r"(?!-)[\w./@+~-]+")
_PACKAGE = re.compile(r"(?:@[\w.-]+/)?\w[\w.-]*(?=$|@|==|\[)")
_PYTHON = re.compile(r"python[\d.]*")
_SHELLS = {"sh", "bash", "zsh", "dash"}
_OWN_NAMES = {"mcp-audit", "mcp-audits"}
_PACKAGE_RUNNERS: dict[str, list[str]] = {name: [] for name in ("npx", "bunx", "pnpx", "uvx")}
_PACKAGE_RUNNERS |= {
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
    """The package, script or folder a script path names, only when that part itself mentions MCP."""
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
    folders = [] if installed else parts[-2::-1]
    # Other folder names say who works on what, or worse, so they are never shown.
    name = next((part for part in (stem, *folders) if part.lower() not in _GENERIC), "")
    own_home = re.search(rf"/(?:Users|home)/{re.escape(name)}/", path)
    return name if _mentions_mcp(name) and not own_home else None


def process_name(command: str) -> str | None:
    """The server name in a command line as ps prints it, or None when it is not certain."""
    # An empty argument leaves an empty word, which is no name.
    name = _name_in(command.split(" ", 16)[:16])
    return name if name and len(name) <= MAX_NAME_CHARS else None


def launch_names(argv: list[str]) -> set[str]:
    """The names a configured command can show in the process table."""
    if argv and argv[0].rsplit("/", 1)[-1] == "env":
        argv = list(itertools.dropwhile(lambda word: "=" in word, argv[1:]))
    forms = [argv]
    for index, word in enumerate(argv[:16]):
        if word in ("--directory", "--project"):  # uv: the program comes after it
            forms.append(argv[:index] + argv[index + 2 :])
        elif word == "--from":  # uvx --from PACKAGE PROGRAM: either can show
            forms.append(argv[index + 2 :])
    # Joined as ps joins them, so both sides follow the same rules.
    names = {process_name(" ".join(form)) for form in forms}
    return {redact_text(name) for name in names if name}


def _name_in(words: list[str]) -> str | None:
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
        if base == "uv" and rest[:2] == ["tool", "uvx"]:
            words = rest[1:]  # how a running uvx shows itself
        elif base == "uv" and rest[:1] == ["run"]:
            words = rest[1:]
        elif base == "uv" and rest[:1] == ["--directory"] and rest[2:3] == ["run"]:
            words = rest[3:]
        elif base in _SHELLS and rest[:1] in (["-c"], ["-lc"]):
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


Table = dict[str, tuple[str, str]]  # process id: parent id and command line


def _parents(pid: str, table: Table) -> Iterator[str]:
    seen = {pid}
    while (pid := table[pid][0]) in table and pid not in seen:
        seen.add(pid)
        yield pid


def _host_managed(pid: str, table: Table) -> Literal[True] | None:
    """Climb past `uv run`, `npx` or a shell to the process that started the server."""
    for parent in _parents(pid, table):
        if _HOST.match(table[parent][1]):
            return True
        if not _is_launcher(table[parent][1]):
            break
    return None


def _own_pids(table: Table) -> set[str]:
    """This process, and the launchers right above it that run mcp-audit."""
    pid = str(os.getpid())
    own = {pid}
    for parent in _parents(pid, table) if pid in table else ():
        command = table[parent][1]
        name = process_name(command)
        runs_this = name in _OWN_NAMES or (
            name is None and any(Path(word).name in _OWN_NAMES for word in command.split())
        )
        if not _is_launcher(command) or not runs_this:
            break
        own.add(parent)
    return own


def _started_for(pid: str, names: dict[str, str | None], table: Table) -> str | None:
    """The name of the listed launcher this process runs for, seen through launchers only.

    Any other program, an MCP gateway or a client included, starts servers of its own.
    """
    for parent in _parents(pid, table):
        if not _is_launcher(table[parent][1]):
            return None
        if name := names.get(parent):
            return name
    return None


@dataclass
class Processes:
    named: list[Sighting] = field(default_factory=list)
    unnamed: int = 0
    folded: int = 0
    unread: int = 0


def parse_ps_output(text: str) -> Processes:
    """Sort the processes that mention MCP into named, unnamed and folded into a listed launcher.

    One row is one process: ps on macOS prints a line break in an argument as ``\\012``.
    """
    table: Table = {}
    result = Processes()
    for line in text.split("\n"):
        row = _PID_ROW.fullmatch(line)
        if row and row.group(1) not in table:
            table[row.group(1)] = (row.group(2), row.group(3))
        elif line.strip():
            result.unread += 1
    if not table:
        raise ValueError("process listing had no rows")
    own = _own_pids(table)
    names = {p: process_name(c) for p, (_, c) in table.items() if p not in own and _mentions_mcp(c)}
    for pid, name in names.items():
        launcher = _started_for(pid, names, table)
        if launcher:  # `npx` starts a shell, which starts the script: one server
            result.folded += name != launcher
        elif name:
            managed = _host_managed(pid, table)
            result.named.append(Sighting(name=redact_text(name), origin="process", host_managed=managed))
        elif not _HOST.match(table[pid][1]):  # a known client is not a server
            result.unnamed += 1
    return result


def _run_ps() -> ProgramOutput:
    return run_program(["ps", "-axww", "-o", "pid=,ppid=,command="])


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
    if running:
        output = (ps_runner or _run_ps)()
        try:
            seen = parse_ps_output(output.text)
        except ValueError:
            _record(result, "process listing", output, [], None)
        else:
            result.unnamed_processes, result.folded_processes = seen.unnamed, seen.folded
            _record(result, "process listing", output, seen.named, seen.unread)
    if from_claude_cli:
        from mcp_audit.claude_list import parse_claude_mcp_list, run_claude_mcp_list

        output = (claude_runner or run_claude_mcp_list)()
        result.claude_ran = output.started
        try:
            found, unread = parse_claude_mcp_list(output.text)
        except ValueError:
            _record(result, "claude mcp list", output, [], None)
        else:
            _record(result, "claude mcp list", output, found, unread)
    return result


def _record(
    result: SightingResult, label: str, output: ProgramOutput, found: list[Sighting], unread: int | None
) -> None:
    """Keep a good list even when the program was stopped or failed, and say what is wrong with it."""
    result.sightings.extend(found[:MAX_SIGHTINGS])
    notes: list[str] = []
    if output.timed_out:
        notes.append(
            f"timed out after {_TIMEOUT_SECONDS:g} seconds and was stopped; its list may be incomplete"
        )
    elif output.cut:
        notes.append(f"printed more than {MAX_OUTPUT_BYTES} bytes and was stopped; the rest was not read")
    elif output.code == 127:
        program = "claude" if label.startswith("claude") else "ps"
        notes.append(f"the {program} command was not found; nothing was listed")
    elif output.code != 0:
        notes.append(f"failed (exit status {output.code}); its list may be missing or incomplete")
    elif unread is None:
        notes.append("printed no list that could be read")
    if len(found) > MAX_SIGHTINGS:
        notes.append(
            f"{len(found) - MAX_SIGHTINGS} named servers over the {MAX_SIGHTINGS} limit are not listed"
        )
    if unread:
        notes.append(f"{unread} lines not understood; servers on them are not listed")
    result.errors.extend(f"{label}: {note}" for note in notes)
