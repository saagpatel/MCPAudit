"""Sightings: what `claude mcp list` and ps print, with no command line kept and no row dropped."""

from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit import cli, sightings
from mcp_audit.connector import ServerConnector
from mcp_audit.engine import ScanOptions, run_scan
from mcp_audit.models import ServerConfig
from mcp_audit.sightings import UNNAMED, Sighting, collect_sightings, parse_claude_mcp_list, parse_ps_output

CLI_TEXT = """Checking MCP server health...

personal-ops: /home/u/bin/personal-ops-mcp --api-key ZQXa - ✓ Connected
context7: https://mcp.example.test/ZQXb/mcp (HTTP) - ✓ Connected
plugin:fixture:docs: https://docs.example.test/sse?token=ZQXc (SSE) - ! Needs authentication
socket: wss://user:ZQXd@ws.example.test/mcp - ✗ Failed to connect
bridge: npx -y mcp-remote https://ZQXe.example.test/mcp - ✓ Connected
plugin:data:unset:  (HTTP) - - Not configured
"""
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


def _names(command: str) -> list[str]:
    return [s.name for s in parse_ps_output(f"  11   1 {command}\n")[0]]


@pytest.mark.parametrize("head", HEADS)
def test_no_part_of_a_command_line_survives(head: str) -> None:
    for tail in TAILS:
        for command in (f"{head} {tail}", f"{head}={tail}"):
            ps, _ = parse_ps_output(f"  11   1 {command} mcp\n")
            listed, _ = parse_claude_mcp_list(f"fixture: {command} - ✓ Connected\n")
            assert len(ps) == 1 and {s.name for s in listed} <= {"fixture"}
            assert "ZQX" not in repr(ps) + repr(listed), command


def test_a_sighting_holds_no_launch() -> None:
    assert set(Sighting.model_fields) == {"name", "origin", "transport", "host_managed"}
    assert not issubclass(Sighting, ServerConfig)


@pytest.mark.parametrize(
    ("command", "name"),
    [
        ("npx -y @scope/thing-mcp@1.2 --flag", "@scope/thing-mcp"),
        ("npm exec mcp-remote https://h.example.test/x", "mcp-remote"),
        ("uvx mcp-server-git==1.0", "mcp-server-git"),
        ("uvx --from git+https://TOKEN@h.example.test/mcp tool-mcp", UNNAMED),
        ("uv run python -m thing_mcp.server", "thing_mcp.server"),
        ("uv tool run thing-mcp", "thing-mcp"),
        ("/x/.venv/bin/python /x/.venv/bin/thing-mcp", "thing-mcp"),
        ("sh -c node /x/thing/mcp_server/server.py", "thing"),
        ("node /x/node_modules/@scope/thing-mcp/dist/index.js", "@scope/thing-mcp"),
        ("node /Users/someone/mcp-server.js", UNNAMED),
        ("node dist/index.js --mcp", UNNAMED),
        ("python /x/thing-mcp/.venv/bin/pytest", UNNAMED),
        ("node /x/thing-mcp/node_modules/.bin/vitest", UNNAMED),
        ("node /x/thing-mcp/scripts/build.js", UNNAMED),
        ("docker run -i example/mcp-image", UNNAMED),
        ("uvx -p ZQX-mcp mcp-server-git", UNNAMED),
        ("npx -p thing-mcp run-it", "thing-mcp"),
        ("npx  ZQX-mcp", UNNAMED),
        ("node  ZQX-mcp.js", UNNAMED),
        ("/opt/bin/Thing-MCP serve", "Thing-MCP"),
        ("/opt/bin/mcp-audit serve", "mcp-audit"),
        ("node /x/thing-mcp.js --note mcp-audit", "thing-mcp"),
    ],
)
def test_names_come_from_known_positions_only(command: str, name: str) -> None:
    assert _names(command) == [name]


def test_every_process_is_listed_and_only_this_program_is_left_out() -> None:
    found, unread = parse_ps_output(PS_TEXT)
    assert Counter(s.name for s in found) == {
        "personal-ops": 2,
        "@modelcontextprotocol/server-github": 1,
        "macos-mcp": 1,
        UNNAMED: 1,
    }
    assert unread == 0 and [s.host_managed for s in found] == [True, True, True, False, False]
    own = (
        f"  70   60 uv run mcp-audit inspect --running\n  {os.getpid()}   70 python /x/bin/mcp-audit\n"
        "  60   50 bash /x/other-mcp.sh mcp-audit\n  50   1 bash /x/mcp-audit-gateway/run.sh\n"
        "  80   1 uvx mcp-audits serve\n"
    )
    assert [s.name for s in parse_ps_output(own)[0]] == ["other-mcp", "mcp-audit-gateway", "mcp-audits"]


def test_claude_list_transports_and_lines_not_understood() -> None:
    found, unread = parse_claude_mcp_list(CLI_TEXT)
    assert unread == 0 and {s.name: s.transport for s in found} == {
        "personal-ops": "stdio",
        "context7": "http",
        "plugin:fixture:docs": "sse",
        "socket": "ws",
        "bridge": "stdio",
        "plugin:data:unset": "http",
    }
    named, unread = parse_claude_mcp_list(
        "a: b: https://x.example.test - ✓ Connected\nmy srv: x - ✓ Connected\n"
    )
    assert named == [] and unread == 2
    assert parse_claude_mcp_list("No MCP servers configured. Use `claude mcp add`.") == ([], 0)
    with pytest.raises(ValueError):
        parse_claude_mcp_list("Checking MCP server health...\n")


@pytest.mark.parametrize(
    "first",
    [
        "Warning: update available",
        "srv: node s.js --prompt a",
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


def test_limits_and_failures_are_counted_in_fixed_words(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sightings, "MAX_SIGHTINGS", 2)
    many = "".join(f"s{i}: cmd - ✓ Connected\n" for i in range(5))
    result = collect_sightings(
        from_claude_cli=True,
        running=True,
        claude_runner=lambda: (0, many + "what is this ZQX\n"),
        ps_runner=lambda: (0, "garbage ZQX"),
    )
    assert len(result.sightings) == 2 and result.errors == [
        "process listing unavailable (exit status 0); no servers listed from it",
        "claude mcp list: 3 servers over the 2 limit are not listed",
        "claude mcp list: 1 lines not understood; servers on them are not listed",
    ]
    monkeypatch.setattr(sightings, "MAX_OUTPUT_CHARS", 30)
    cut = collect_sightings(from_claude_cli=True, claude_runner=lambda: (0, many)).errors
    assert "claude mcp list: output over 30 characters; the rest was not read" in cut
    for code, text in ((3, "ZQX"), (0, "")):
        failed = collect_sightings(from_claude_cli=True, claude_runner=lambda c=code, t=text: (c, t))  # type: ignore[misc]
        assert failed.errors == [
            f"claude mcp list unavailable (exit status {code}); no servers listed from it"
        ]


def test_a_long_line_is_still_listed() -> None:
    assert _names("node /x/big-mcp.js --token " + "A" * 200_000) == ["big-mcp"]


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A made-up home, and fake `ps` and `claude` programs. Each also prints a byte that is not UTF-8."""
    (tmp_path / "home").mkdir()
    legacy = {"mcpServers": {"legacy": {"command": "legacy-fixture"}}}
    (tmp_path / "home" / ".claude.json").write_text(json.dumps(legacy))
    programs = tmp_path / "bin"
    programs.mkdir()
    for name, text in (("ps", PS_TEXT + "  901    1 /x/odd-mcp "), ("claude", CLI_TEXT)):
        (programs / f"{name}.txt").write_bytes(text.encode() + b"\xff\n")
        (programs / name).write_text(f"#!/bin/sh\nexec /bin/cat '{programs}/{name}.txt'\n")
        (programs / name).chmod(0o755)
    monkeypatch.setenv("PATH", str(programs))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_real_programs_are_read_and_no_secret_is_printed(home: Path) -> None:
    flags = ["--from-claude-cli", "--running"]
    text = CliRunner().invoke(cli.main, ["inspect", *flags, "--details"]).output
    data = CliRunner().invoke(cli.main, ["inspect", *flags, "--json"]).stdout
    checked = CliRunner().invoke(cli.main, ["check", *flags, "--details"]).output
    payload = json.loads(data)
    names = {s["name"] for s in payload["sightings"]}
    assert {"context7", "personal-ops", "macos-mcp", "odd-mcp", UNNAMED} <= names
    assert payload["sighting_errors"] == [
        "claude mcp list: 1 lines not understood; servers on them are not listed"
    ]
    assert "personal-ops: process x2, claude_cli" in " ".join(text.split())
    assert "ZQX" not in text + data + checked
    assert "sightings" not in json.loads(CliRunner().invoke(cli.main, ["inspect", "--json"]).stdout)


def test_check_connect_all_never_connects_a_sighting(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = ServerConnector.skip_connect_audit
    connected: list[str] = []

    async def spy(self: ServerConnector, srv: ServerConfig, **_: object):  # type: ignore[no-untyped-def]
        connected.append(srv.name)
        return real(self, srv)

    monkeypatch.setattr(ServerConnector, "connect", spy)
    result = CliRunner().invoke(
        cli.main, ["check", "--connect-all", "--from-claude-cli", "--running", "--json"]
    )
    assert result.exit_code in (0, 1), result.output
    assert connected == ["legacy"]


@pytest.mark.anyio
async def test_the_scanner_refuses_a_sighting() -> None:
    with pytest.raises(TypeError):
        await run_scan(ScanOptions(), servers=parse_ps_output(PS_TEXT)[0])  # type: ignore[arg-type]


def test_programs_run_only_when_asked() -> None:
    def boom() -> tuple[int, str]:
        raise AssertionError("must not run")

    assert collect_sightings(claude_runner=boom, ps_runner=boom).sightings == []


def test_hostile_names_do_not_reach_the_terminal() -> None:
    hostile = "<script>x</script>: /bin/x-mcp - ✓ Connected\nesc\x1b[31mred: /bin/y-mcp - ✓ Connected\n"
    assert parse_claude_mcp_list(hostile) == ([], 2)
