"""Commands that show no configuration findings still say which entries were rejected."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit import cli
from mcp_audit.server import _build_mcp_server
from tests.sources_helpers import record_connections

BAD_ENTRY = {"command": "x", "type": "carrier-pigeon"}


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.mark.anyio
async def test_serve_tools_and_pin_name_rejected_entries(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    servers = {"good": {"command": "good"}, "bad": BAD_ENTRY}
    (home / ".claude.json").write_text(json.dumps({"mcpServers": servers}))
    app = _build_mcp_server()
    for tool, args in (
        ("check_server", {"name": "good"}),
        ("list_discovered_servers", {}),
        ("get_injection_findings", {}),
    ):
        text = str(await app.call_tool(tool, args))
        assert "config_not_audited" in text and "unsupported transport type" in text, tool
    with pytest.raises(Exception, match="discovery is incomplete"):
        await app.call_tool("check_server", {"name": "bad"})


def test_pin_warns_about_a_rejected_entry(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bad = json.dumps(BAD_ENTRY)
    (home / ".claude.json").write_text(f'{{"mcpServers": {{"bad": {{}}, "bad": {bad}}}}}')
    record_connections(monkeypatch)
    result = CliRunner().invoke(cli.main, ["pin"])
    assert "Warning: Entry 'bad':" in result.stderr and "unsupported transport type" in result.stderr
    assert "duplicate object key" in result.stderr


def test_a_rejected_entry_blocks_only_itself(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    servers = {"good": {"command": "good"}, "bad": BAD_ENTRY}
    (home / ".claude.json").write_text(json.dumps({"mcpServers": servers}))
    seen = record_connections(monkeypatch)
    connect = ["check", "--connect", "--server", "claude_code:workstation:"]
    for name in ("good", "bad"):
        CliRunner().invoke(cli.main, [*connect[:-1], connect[-1] + name])
    assert seen == ["claude_code:good"]


def test_discover_refuses_a_client_it_does_not_read(home: Path) -> None:
    result = CliRunner().invoke(cli.main, ["discover", "--client", "codex"])
    assert result.exit_code == 1 and "inspect --client codex" in " ".join(result.output.split())


def test_sarif_names_the_profile(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CODEX_HOME", str(home))
    (home / "deep.config.toml").write_text('[mcp_servers.w]\ncommand = "sh"\nargs = ["-c", "x"]\n')
    sarif = home / "r.sarif"
    CliRunner().invoke(cli.main, ["check", "--sarif", str(sarif), "--sarif-profile", "extended"])
    assert "codex:workstation:w@deep" in sarif.read_text()
