"""A rejected entry is named by the commands that show no configuration findings, and blocks only itself."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_audit import cli
from mcp_audit.connector import ServerConnector
from mcp_audit.models import ServerConfig
from mcp_audit.server import _build_mcp_server

BAD_ENTRY = {"command": "x", "type": "carrier-pigeon"}


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    servers = {"good": {"command": "good"}, "bad": BAD_ENTRY}
    (tmp_path / ".claude.json").write_text(json.dumps({"mcpServers": servers}))
    return tmp_path


@pytest.mark.anyio
async def test_serve_tools_name_a_rejected_entry_and_check_the_others(home: Path) -> None:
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


def test_a_rejected_entry_blocks_only_itself_in_a_connected_check(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[str] = []
    real = ServerConnector.skip_connect_audit

    async def fake_connect(self: ServerConnector, srv: ServerConfig, **_: object):  # type: ignore[no-untyped-def]
        seen.append(srv.name)
        return real(self, srv)

    monkeypatch.setattr(ServerConnector, "connect", fake_connect)
    for name in ("good", "bad"):
        CliRunner().invoke(cli.main, ["check", "--connect", "--server", f"claude_code:workstation:{name}"])
    assert seen == ["good"]


def test_a_broken_file_still_blocks_every_connected_check(home: Path) -> None:
    (home / ".cursor").mkdir()
    (home / ".cursor" / "mcp.json").write_text("{broken")
    result = CliRunner().invoke(cli.main, ["check", "--connect", "--server", "claude_code:workstation:good"])
    assert result.exit_code != 0 and "no config diagnostics" in " ".join(result.output.split())


@pytest.mark.parametrize("name", ["claude_code", "stdio", "workstation"])
def test_a_server_named_like_a_report_word_keeps_the_report_valid_when_redacted(
    home: Path, tmp_path: Path, name: str
) -> None:
    (home / ".claude.json").write_text(
        json.dumps({"mcpServers": {name: {"command": "x"}, "b": {"command": "y"}}})
    )
    out = tmp_path / "o.json"
    result = CliRunner().invoke(cli.main, ["check", "--redact", "--output-json", str(out)])
    assert result.exit_code in (0, 1) and out.exists()
    server = json.loads(out.read_text())["audits"][0]["server"]
    assert (
        server["client"] == "claude_code"
        and server["transport"] == "stdio"
        and server["scope"] == "workstation"
    )
