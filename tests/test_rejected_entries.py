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
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {"bad": BAD_ENTRY}}))
    record_connections(monkeypatch)
    result = CliRunner().invoke(cli.main, ["pin"])
    assert "Warning:" in result.stderr and "unsupported transport type" in result.stderr
