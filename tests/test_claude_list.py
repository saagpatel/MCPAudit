"""`claude mcp list`: names and states only, line breaks in arguments, and what the report says about it."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit import cli, sightings
from mcp_audit.claude_list import parse_claude_mcp_list
from mcp_audit.sightings import ProgramOutput, collect_sightings
from tests.sources_helpers import record_connections

CLI_TEXT = """Checking MCP server health...

personal-ops: /home/u/bin/personal-ops-mcp --api-key ZQXa - ✓ Connected
context7: https://mcp.example.test/ZQXb/mcp (HTTP) - ✓ Connected
plugin:fixture:docs: https://docs.example.test/sse?token=ZQXc (SSE) - ! Needs authentication
socket: wss://user:ZQXd@ws.example.test/mcp - ✗ Failed to connect
bridge: npx -y mcp-remote https://ZQXe.example.test/mcp - ✓ Connected
plugin:data:unset:  (HTTP) - - Not configured
"""


def test_claude_list_transports_and_statuses() -> None:
    found, unread = parse_claude_mcp_list(CLI_TEXT)
    kinds = ["stdio", "http", "sse", "ws", "stdio", "http"]
    assert unread == 0 and [s.transport for s in found] == kinds
    odd = (
        "a: x - \x1b[32m✓\x1b[0m Connected\nb: x - ⚠\ufe0f Something new: 3\n"
        "c: x - ✗ Failed: timeout\nd: x - ○ Disabled\ne: x - - Disabled\nf: x - ✗ Failed, tool disabled\n"
    )
    found, unread = parse_claude_mcp_list(odd)
    assert [(s.name, s.enabled) for s in found] == [
        *((name, None) for name in "abc"),
        *((name, False) for name in "de"),
        ("f", None),
    ]
    assert unread == 0
    two_part = (
        "a: b: https://x.example.test - ✓ Connected\nmy srv: x - ✓ Connected\n<b>x</b>: x - ✓ Connected\n"
    )
    assert parse_claude_mcp_list(two_part) == ([], 3)
    assert parse_claude_mcp_list("No MCP servers configured. Use `claude mcp add`.") == ([], 0)
    with pytest.raises(ValueError):
        parse_claude_mcp_list("Checking MCP server health...\n")


@pytest.mark.parametrize(
    "first",
    [
        "Warning: update available",
        "srv: node s.js --prompt a\nNote: be brief",
        "srv: node s.js --prompt Style - “be kind”",
        "srv: node s.js --prompt Rules\nSafety - ! never share",
        "srv: node s.js --prompt a\nNo MCP servers configured",
        "srv: node s.js --prompt a\nChecking MCP server health...",
        "info: node s.js --prompt a",
        "(odd) srv: node s.js --prompt a",
    ],
)
def test_a_line_break_in_an_argument_never_names_a_server(first: str) -> None:
    text = f"Checking MCP server health...\n\n{first}\nZQX-pass: b - ✓ Connected\nnext: cmd - ✓ Connected\n"
    found, unread = parse_claude_mcp_list(text)
    assert [s.name for s in found] == ["next"] and unread == first.count("\n") + 2


def test_a_failed_program_keeps_its_good_lines(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sightings, "MAX_SIGHTINGS", 2)
    many = "".join(f"s{i}: cmd - ✓ Connected\n" for i in range(5)) + "what is this ZQX\n"
    result = collect_sightings(from_claude_cli=True, claude_runner=lambda: ProgramOutput(1, many))
    assert [s.name for s in result.sightings] == ["s0", "s1"]
    assert result.errors == [
        "claude mcp list: failed (exit status 1); its list may be missing or incomplete",
        "claude mcp list: 3 named servers over the 2 limit are not listed",
        "claude mcp list: 1 lines not understood; servers on them are not listed",
    ]


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A made-up home and a fake `claude`, which prints colors unless NO_COLOR is set."""
    (tmp_path / "home").mkdir()
    legacy = {"mcpServers": {"legacy": {"command": "legacy-fixture"}}}
    (tmp_path / "home" / ".claude.json").write_text(json.dumps(legacy))
    (tmp_path / "list.txt").write_bytes(CLI_TEXT.encode() + b"\xff\n")
    script = tmp_path / "claude"
    script.write_text(f"#!/bin/sh\n[ \"$NO_COLOR\" = 1 ] || exit 3\nexec /bin/cat '{tmp_path}/list.txt'\n")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_every_output_says_that_the_program_may_have_started_servers(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    connected, html = record_connections(monkeypatch), home / "r.html"
    inspected = CliRunner().invoke(cli.main, ["inspect", "--from-claude-cli"]).output
    static = CliRunner().invoke(cli.main, ["check", "--from-claude-cli", "--html", str(html)]).output
    fleet = CliRunner().invoke(cli.main, ["check", "--from-claude-cli", "--connect-all"]).output
    assert connected == ["claude_code:legacy"]
    for shown in (inspected, static, fleet, html.read_text()):
        flat = " ".join(shown.split())
        assert "may have started and contacted servers of Claude Code" in flat
        assert "ZQX" not in flat and "evidence; started no servers" not in flat
    assert "context7" in inspected and "context7" in static
    assert "MCPAudit itself started no servers" in " ".join(static.split())
    report = json.loads(CliRunner().invoke(cli.main, ["check", "--from-claude-cli", "--json"]).stdout)
    assert report["seen_servers"]["from_claude_cli"] is True and len(report["seen_servers"]["errors"]) == 1


def test_a_missing_program_started_nothing(home: Path) -> None:
    (home / "claude").unlink()
    text = " ".join(CliRunner().invoke(cli.main, ["check", "--from-claude-cli"]).output.split())
    assert "claude mcp list: the claude command was not found" in text
    assert "started no servers and contacted no MCP endpoints" in text and "may have started" not in text


@pytest.mark.parametrize("flag", ["--from-claude-cli", "--running"])
def test_a_connected_check_never_runs_a_program_to_list_servers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, flag: str
) -> None:
    def boom() -> ProgramOutput:
        raise AssertionError("must not run")

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(sightings, "_run_ps", boom)
    monkeypatch.setattr("mcp_audit.claude_list.run_claude_mcp_list", boom)
    result = CliRunner().invoke(
        cli.main, ["check", "--connect", "--server", "claude_code:workstation:x", flag]
    )
    assert result.exit_code == 2 and "list every server" in " ".join(result.output.split())
