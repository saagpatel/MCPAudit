"""Sightings: recorded `claude mcp list` and ps output, secrets, identity and the connect wall."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from pydantic import ValidationError

from mcp_audit import cli, sightings
from mcp_audit.connector import ServerConnector
from mcp_audit.engine import ScanOptions, run_scan
from mcp_audit.models import ClientType, ServerConfig
from mcp_audit.sightings import Sighting, collect_sightings, parse_claude_mcp_list, parse_ps_output
from mcp_audit.source_identity import normalize_name, relaxed_name, signature

SECRETS = ("SENTINELARG9", "SENTINELENV9", "SENTINELPASS9", "SENTINELURL9")

CLI_TEXT = (
    "Checking MCP server health...\n\n"
    "personal-ops: /home/u/.claude/bin/personal-ops-mcp - ✓ Connected\n"
    "context7: https://mcp.example.test/mcp (HTTP) - ✓ Connected\n"
    "plugin:fixture:docs: https://docs.example.test/sse?token=SENTINELURL9 (SSE) - ✓ Connected\n"
    "serena: /home/u/.local/bin/serena start-mcp-server --api-key SENTINELARG9 - ✓ Connected\n"
    "plugin:data:unset:  (HTTP) - - Not configured\n"
)
PS_TEXT = (
    "  123  500 /usr/bin/node /x/personal-ops/app/dist/src/mcp-server.js --api-key SENTINELARG9\n"
    "  124  500 /usr/bin/node /x/personal-ops/app/dist/src/mcp-server.js\n"
    "  456    1 /usr/bin/python3 -m some.other.thing\n"
    "  789 88920 npx -y @modelcontextprotocol/server-github\n"
    "  790   88 env API_TOKEN=SENTINELENV9 /opt/bin/uv --directory /x/macos-mcp run macos-mcp "
    "https://user:SENTINELPASS9@h.example.test/mcp?token=SENTINELURL9\n"
    "  900    1 /opt/bin/uv run --directory /x/notification-hub/mcp_server python server.py\n"
    "  999  500 /usr/bin/mcp-audit inspect --running\n"
    "  500    1 /Applications/Codex.app/Contents/Resources/codex app-server\n"
    "88920    1 claude --dangerously-skip-permissions\n"
    "   88    1 /Applications/Claude.app/Contents/MacOS/Claude\n"
)


def _blob(items: list[Sighting]) -> str:
    return json.dumps([i.model_dump(mode="json") for i in items])


def test_claude_cli_list_parses_plugin_names_and_transports() -> None:
    by_name = {s.name: s for s in parse_claude_mcp_list(CLI_TEXT)}
    assert set(by_name) == {"personal-ops", "context7", "plugin:fixture:docs", "serena", "plugin:data:unset"}
    assert by_name["plugin:data:unset"].launch == "(no launch shown)"
    assert by_name["context7"].transport == "http"
    assert by_name["plugin:fixture:docs"].transport == "sse"
    assert by_name["personal-ops"].transport == "stdio"
    assert by_name["context7"].match_key == "url:mcp.example.test/mcp"


def test_ps_output_names_servers_and_classifies_parents() -> None:
    by_name = {s.name: s for s in parse_ps_output(PS_TEXT)}
    assert {"personal-ops", "@modelcontextprotocol/server-github", "macos-mcp", "notification-hub"} <= set(
        by_name
    )
    assert not any("mcp-audit" in s.launch for s in by_name.values())
    assert [s.name for s in parse_ps_output(PS_TEXT)].count("personal-ops") == 1
    assert by_name["personal-ops"].host_managed is True
    assert by_name["notification-hub"].host_managed is False


def test_planted_secrets_never_survive_a_sighting() -> None:
    items = parse_claude_mcp_list(CLI_TEXT) + parse_ps_output(PS_TEXT)
    assert items
    blob = _blob(items) + repr(items)
    for secret in SECRETS:
        assert secret not in blob, secret


def test_failures_carry_fixed_text_only() -> None:
    result = collect_sightings(
        from_claude_cli=True,
        running=True,
        claude_runner=lambda: (3, "SENTINELARG9 leaked in an error"),
        ps_runner=lambda: (0, "garbage SENTINELENV9"),
    )
    assert result.sightings == [] and len(result.errors) == 2
    assert not any(secret in " ".join(result.errors) for secret in SECRETS)


def test_only_requested_sources_run() -> None:
    def boom() -> tuple[int, str]:
        raise AssertionError("must not run")

    assert collect_sightings(claude_runner=boom, ps_runner=boom).sightings == []


def test_sighting_has_no_launchable_shape() -> None:
    assert not issubclass(Sighting, ServerConfig)
    assert {"command", "args", "url", "env_keys"}.isdisjoint(Sighting.model_fields)
    sighting = parse_ps_output(PS_TEXT)[0]
    with pytest.raises(ValidationError):
        sighting.name = "other"


@pytest.mark.anyio
async def test_the_scanner_refuses_a_sighting() -> None:
    with pytest.raises(TypeError):
        await run_scan(ScanOptions(skip_connect=False), servers=parse_ps_output(PS_TEXT))  # type: ignore[arg-type]


def test_identity_folds_names_and_ignores_secrets() -> None:
    assert normalize_name("Personal_Ops") == normalize_name("personal-ops")
    assert relaxed_name("github-mcp-server") == "github"
    assert signature("npx", ["-y", "@a/pkg@1.2"], None) == "cmd:@a/pkg"
    assert signature(None, [], "https://u:p@Host.test/mcp/?token=x#f") == "url:host.test/mcp"
    assert signature("node", ["/a/server.js"], None) != signature("node", ["/b/server.js"], None)


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    h = tmp_path / "home"
    h.mkdir()
    (h / ".claude.json").write_text(json.dumps({"mcpServers": {"legacy": {"command": "legacy-fixture"}}}))
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sightings, "_run_claude_mcp_list", lambda: (0, CLI_TEXT))
    monkeypatch.setattr(sightings, "_run_ps", lambda: (0, PS_TEXT))
    return h


def test_check_connect_all_never_connects_a_sighting(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = ServerConnector.skip_connect_audit
    connected: list[ServerConfig] = []

    async def spy(self: ServerConnector, srv: ServerConfig, **_: object):  # type: ignore[no-untyped-def]
        connected.append(srv)
        return real(self, srv)

    monkeypatch.setattr(ServerConnector, "connect", spy)
    runner = CliRunner()
    base = runner.invoke(cli.main, ["check", "--include-discovered", "--connect-all", "--json"])
    baseline = [s.name for s in connected]
    connected.clear()
    result = runner.invoke(
        cli.main,
        ["check", "--include-discovered", "--connect-all", "--from-claude-cli", "--running", "--json"],
    )
    assert base.exit_code in (0, 1) and result.exit_code in (0, 1), result.output
    assert baseline == ["legacy"]
    assert [s.name for s in connected] == baseline
    assert all(isinstance(s, ServerConfig) and s.client == ClientType.CLAUDE_CODE for s in connected)
    names = {entry["name"] for entry in json.loads(result.stdout)["source_inventory"]}
    assert {"context7", "macos-mcp"} <= names


def test_inspect_lists_sightings_without_secrets(home: Path) -> None:
    runner = CliRunner()
    text = runner.invoke(cli.main, ["inspect", "--from-claude-cli", "--running", "--details"])
    data = runner.invoke(cli.main, ["inspect", "--from-claude-cli", "--running", "--json"])
    assert text.exit_code == 0 and data.exit_code == 0, text.output + data.output
    assert "context7: claude_cli" in " ".join(text.output.split())
    payload = json.loads(data.output)
    assert {s["name"] for s in payload["sightings"]} >= {"context7", "personal-ops", "macos-mcp"}
    for secret in SECRETS:
        assert secret not in text.output + data.output
    plain = json.loads(runner.invoke(cli.main, ["inspect", "--json"]).output)
    assert "sightings" not in plain


def test_more_secret_shapes_in_process_lines() -> None:
    lines = (
        '  11   1 /usr/bin/node /x/a-thing/dist/mcp-server.js --header "Authorization: Bearer SENTINELARG9"\n'
        "  12   1 /usr/bin/node /x/b-thing/dist/mcp-server.js -e DB_PASSWORD=SENTINELENV9\n"
        "  13   1 /usr/bin/node /x/c-thing/dist/mcp-server.js --env=API_KEY=SENTINELURL9\n"
        "  14   1 /usr/bin/node /x/d-thing/dist/mcp-server.js sk-SENTINELPASS9abcdefghijkl\n"
    )
    found = parse_ps_output(lines)
    assert len(found) == 4
    blob = _blob(found)
    for secret in SECRETS:
        assert secret not in blob, secret


def test_oversize_lines_are_skipped_whole() -> None:
    big = "  21   1 /usr/bin/node /x/big-thing/dist/mcp-server.js --token " + "A" * 20_000 + "\n"
    ok = "  22   1 /usr/bin/node /x/ok-thing/dist/mcp-server.js\n"
    assert [s.name for s in parse_ps_output(big + ok)] == ["ok-thing"]
    assert parse_claude_mcp_list("big: cmd " + "B" * 20_000 + "\nok: other-cmd\n")[0].name == "ok"


def test_hostile_names_are_inert_in_terminal_and_html(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hostile = "<script>alert(1)</script>: /bin/x-mcp\nesc\x1b[31mred: /bin/y-mcp\n"
    monkeypatch.setattr(sightings, "_run_claude_mcp_list", lambda: (0, hostile))
    html = tmp_path / "h.html"
    result = CliRunner().invoke(
        cli.main, ["check", "--include-discovered", "--from-claude-cli", "--details", "--html", str(html)]
    )
    assert result.exit_code in (0, 1), result.output
    assert "<script>alert(1)" not in html.read_text()
    assert "\x1b[31m" not in result.output
