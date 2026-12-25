"""Sightings: what `claude mcp list` and ps print, with no command line kept and no row dropped."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit import cli, sightings
from mcp_audit.engine import ScanOptions, run_scan
from mcp_audit.sightings import (
    ProgramOutput,
    Sighting,
    collect_sightings,
    parse_ps_output,
)
from tests.sources_helpers import record_connections

PS_TEXT = """  123  500 /usr/bin/node /x/personal-ops/app/dist/src/mcp-server.js --api-key ZQXf
  124  500 /usr/bin/node /x/personal-ops/app/dist/src/mcp-server.js
  456    1 /usr/bin/python3 -m some.other.thing
  789 8892 npm exec @modelcontextprotocol/server-github
  790   88 /opt/bin/uv --directory /x/macos run macos-mcp https://user:ZQXg@h.example.test/mcp
  900    1 docker run -i --rm -e TOKEN=ZQXh example/mcp-image
  500    1 /Applications/Codex.app/Contents/Resources/codex app-server
 8892    1 claude --dangerously-skip-permissions
   88    1 /bin/zsh
"""
# What ps prints for quoted, multi-word and otherwise awkward values: no quotes at all.
TAILS = (
    "--header Authorization: Bearer ZQX/one-mcp-server.js two-mcp",
    "-p ZQX-mcp",
    "--user a:ZQX-mcp",
    "--cookie sid=ZQX; other=ZQX-mcp",
    "https://h.example.test/ZQX/mcp?key=ZQX",
    "--password my ZQX-mcp phrase run ZQX-mcp",
    "-m ZQX_mcp --directory /ZQX/mcp run ZQX-mcp",
    "TOKEN=ZQX npx ZQX-mcp",
)
HEADS = (
    "node /x/shown/dist/mcp-server.js",
    "npx -y shown-mcp",
    "npx --registry",
    "uvx --from shown-mcp",
    "uvx --with",
    "python3 -m shown_mcp",
    "python3 -c",
    "python3 -",
    "node --title",
    "bash -s",
    "sh -c shown-mcp",
    "env",
    "docker run -e",
    "uv run --directory /x/My Folder",
    "/x/My Tools/run-mcp",
    "/opt/bin/shown-mcp",
    "claude --mcp-config",
)


def _name(command: str) -> str | None:
    """The one name shown for a process, or None when it was only counted."""
    seen = parse_ps_output(f"  11   1 {command}\n")
    assert len(seen.named) + seen.unnamed == 1
    return seen.named[0].name if seen.named else None


@pytest.mark.parametrize("head", HEADS)
def test_no_part_of_a_command_line_survives(head: str) -> None:
    for tail in TAILS:
        for command in (f"{head} {tail}", f"{head}={tail}"):
            assert "ZQX" not in repr(parse_ps_output(f"  11   1 {command} mcp\n")), command


def test_a_sighting_holds_no_launch() -> None:
    assert set(Sighting.model_fields) == {"name", "origin", "transport", "host_managed", "enabled"}


@pytest.mark.parametrize(
    ("command", "name"),
    [
        ("npx -y @scope/thing-mcp@1.2 --flag", "@scope/thing-mcp"),
        ("npm exec mcp-remote https://h.example.test/x", "mcp-remote"),
        ("uvx mcp-server-git==1.0", "mcp-server-git"),
        ("uvx --from git+https://TOKEN@h.example.test/mcp tool-mcp", None),
        ("uvx -p ZQX-mcp mcp-server-git", None),
        ("npx -p thing-mcp run-it", "thing-mcp"),
        ("npx  ZQX-mcp", None),
        ("node  ZQX-mcp.js", None),
        ("uv run python -m thing_mcp.server", "thing_mcp.server"),
        ("uv tool run thing-mcp", "thing-mcp"),
        ("uv tool uvx thing-mcp --flag", "thing-mcp"),
        ("/x/.venv/bin/python /x/.venv/bin/thing-mcp", "thing-mcp"),
        ("sh -c node /x/thing-mcp/app/server.py", "thing-mcp"),
        ("node /x/node_modules/@scope/thing-mcp/dist/index.js", "@scope/thing-mcp"),
        ("node /x/Documents/dist/mcp-server.js", None),
        ("node /x/sk-ZQX-token/mcp_server/server.py", None),
        ("node /Users/mcp-fan/server.js", None),
        ("python /x/thing-mcp/.venv/bin/pytest", None),
        ("node /x/thing-mcp/scripts/build.js", None),
        ("docker run -i example/mcp-image", None),
        ("/opt/bin/Thing-MCP serve", "Thing-MCP"),
        ("/opt/bin/" + "x" * 200 + "-mcp", None),
        ("node /x/big-mcp.js --token " + "A" * 200_000, "big-mcp"),
    ],
)
def test_names_come_from_known_positions_only(command: str, name: str | None) -> None:
    assert _name(command) == name


def test_processes_are_named_or_counted() -> None:
    seen = parse_ps_output(PS_TEXT)
    assert [s.name for s in seen.named] == ["@modelcontextprotocol/server-github", "macos-mcp"]
    assert (seen.unnamed, seen.folded, seen.unread) == (3, 0, 0)  # docker, and two folders that say nothing
    assert [s.host_managed for s in seen.named] == [True, None]


@pytest.mark.parametrize(
    ("tree", "named", "folded"),
    [
        (
            "5 1 npm exec one-mcp\n6 5 sh -c one-mcp\n7 6 node /x/.bin/two-mcp\n8 1 one-mcp\n",
            "one-mcp one-mcp",
            1,
        ),
        ("5 1 /x/mcp-gateway\n6 5 /x/rogue-mcp\n7 5 npx third-mcp\n", "mcp-gateway rogue-mcp third-mcp", 0),
        ("5 1 agent-mcp\n6 5 zsh\n7 6 claude\n8 7 hidden-mcp\n", "agent-mcp hidden-mcp", 0),
        ("5 1 npx agent-mcp\n6 5 claude\n7 6 sh -c hidden-mcp\n", "agent-mcp hidden-mcp", 0),
    ],
)
def test_only_a_launcher_takes_in_what_it_started(tree: str, named: str, folded: int) -> None:
    seen = parse_ps_output(tree)
    assert [s.name for s in seen.named] == named.split() and seen.folded == folded


def test_only_this_run_of_the_program_is_left_out() -> None:
    own = (
        f"  70   69 uv run mcp-audit inspect --running\n  {os.getpid()}   70 python /x/bin/mcp-audit\n"
        "  69   60 zsh -c cd /x && mcp-audit inspect --running\n  60   50 bash /x/other-tool.sh mcp-audit\n"
        "  50   1 bash /x/mcp-audit-gateway/run.sh\n  80   1 uvx mcp-audits serve\n"
        "  81   1 /Applications/Claude.app/Contents/MacOS/Claude --mcp x\n"
    )
    seen = parse_ps_output(own)
    assert [s.name for s in seen.named] == ["mcp-audit-gateway", "mcp-audits"]
    assert (seen.unnamed, seen.folded) == (0, 0)


def test_limits_and_failures_are_counted_in_fixed_words(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sightings, "MAX_SIGHTINGS", 1)
    rows = "".join(f"  {i} 1 docker run mcp\n" for i in range(10, 20)) + "  30 1 a-mcp\n 31 1 b-mcp\nZQX\n"
    result = collect_sightings(running=True, ps_runner=lambda: ProgramOutput(1, rows))
    # Unnamed processes never use up the limit of named ones.
    assert [s.name for s in result.sightings] == ["a-mcp"] and result.unnamed_processes == 10
    assert result.errors == [
        "process listing: failed (exit status 1); its list may be missing or incomplete",
        "process listing: 1 named servers over the 1 limit are not listed",
        "process listing: 1 lines not understood; servers on them are not listed",
    ]
    empty = collect_sightings(running=True, ps_runner=lambda: ProgramOutput(0, "garbage ZQX"))
    assert empty.errors == ["process listing: printed no list that could be read"]


def _program(folder: Path, name: str, body: str) -> None:
    (folder / name).write_text("#!/bin/sh\n" + body)
    (folder / name).chmod(0o755)


@pytest.mark.parametrize(
    ("body", "limit", "error"),
    [
        ("/bin/sleep 60", 1.0, "timed out after 1 seconds and was stopped; its list may be incomplete"),
        ("echo; while :; do echo '3 0 ZQX'; done", 30.0, "printed more than 4096 bytes and was stopped"),
        ("echo ' x'", 30.0, None),
    ],
)
def test_a_program_is_stopped_with_what_it_started(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str, limit: float, error: str | None
) -> None:
    child = tmp_path / "child"
    start = f"/bin/sleep 60 &\necho $! > '{child}'\necho '1 0 good-mcp'\nprintf '2 0 half-mcp'\n"
    _program(tmp_path, "ps", start + body + "\n")
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(sightings, "_TIMEOUT_SECONDS", limit)
    monkeypatch.setattr(sightings, "MAX_OUTPUT_BYTES", 4096)
    begin = time.monotonic()
    result = collect_sightings(running=True)
    assert time.monotonic() - begin < 15
    assert [s.name for s in result.sightings] == (["good-mcp"] if limit == 1.0 else ["good-mcp", "half-mcp"])
    assert result.errors == [] if error is None else f"process listing: {error}" in result.errors[0]
    with pytest.raises(ProcessLookupError):
        for _ in range(100):  # the system collects an ended orphan a moment later
            os.kill(int(child.read_text()), 0)
            time.sleep(0.05)


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A made-up home and a fake `ps`, which also prints a byte that is not UTF-8."""
    (tmp_path / "home").mkdir()
    legacy = {"mcpServers": {"legacy": {"command": "legacy-fixture"}}}
    (tmp_path / "home" / ".claude.json").write_text(json.dumps(legacy))
    (tmp_path / "ps.txt").write_bytes(PS_TEXT.encode() + b"  901    1 /x/odd-mcp \xff\n")
    _program(tmp_path, "ps", f"exec /bin/cat '{tmp_path}/ps.txt'\n")
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_the_real_program_is_read_and_no_secret_is_printed(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    connected, html = record_connections(monkeypatch), home / "r.html"
    text = CliRunner().invoke(cli.main, ["inspect", "--running", "--details"]).output
    data = CliRunner().invoke(cli.main, ["inspect", "--running", "--json"]).stdout
    checked = (
        CliRunner().invoke(cli.main, ["check", "--running", "--html", str(html), "--connect-all"]).output
    )
    assert connected == ["claude_code:legacy"]
    payload = json.loads(data)
    assert {"macos-mcp", "odd-mcp"} <= {s["name"] for s in payload["sightings"]}
    assert payload["unnamed_processes"] == 3 and payload["sighting_errors"] == []
    for shown in (text, checked, html.read_text()):
        flat = " ".join(shown.split())
        assert "3 other processes mention MCP in their command line and could not be identified." in flat
        assert "ZQX" not in flat + data
    assert "3 named servers were seen; see the terminal or JSON." in html.read_text()
    assert "seen_servers" not in json.loads(CliRunner().invoke(cli.main, ["check", "--json"]).stdout)


@pytest.mark.anyio
async def test_the_scanner_refuses_a_sighting() -> None:
    with pytest.raises(TypeError):
        await run_scan(ScanOptions(), servers=parse_ps_output(PS_TEXT).named)  # type: ignore[arg-type]


def test_programs_run_only_when_asked() -> None:
    def boom() -> ProgramOutput:
        raise AssertionError("must not run")

    assert collect_sightings(ps_runner=boom).sightings == []
