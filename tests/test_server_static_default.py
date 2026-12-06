"""Guard the MCP tool defaults with a real, synthetic stdio process."""

import json
import socket
import sys
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from mcp_audit import discovery, overrides
from mcp_audit.models import ClientType
from mcp_audit.server import _build_mcp_server


@pytest.fixture
def stdio_marker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    marker = tmp_path / "started"
    script = tmp_path / "canary.py"
    script.write_text(
        "import sys\nfrom pathlib import Path\nPath(sys.argv[1]).write_text('started')\n",
        encoding="utf-8",
    )
    config = tmp_path / "claude.json"
    config.write_text(
        json.dumps(
            {"mcpServers": {"canary": {"command": sys.executable, "args": [str(script), str(marker)]}}}
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(discovery, "_DISCOVERERS", {ClientType.CLAUDE_CODE: discovery.ClaudeCodeDiscoverer})
    monkeypatch.setattr(discovery.ClaudeCodeDiscoverer, "config_paths", lambda self: [config])
    monkeypatch.setattr(overrides, "load_override_config", lambda: overrides.OverrideConfig())
    return marker


@pytest.mark.anyio
@pytest.mark.parametrize(
    "tool_name",
    [
        "get_high_risk_servers",
        "check_server",
        "get_injection_findings",
        "get_ssrf_findings",
        "get_trifecta_findings",
        "get_shadowing_findings",
        "get_escalation_findings",
        "get_provenance_findings",
        "scan_mcp_servers",
        "list_discovered_servers",
    ],
)
async def test_server_tool_default_never_starts_stdio(tool_name: str, stdio_marker: Path) -> None:
    arguments = {"name": "canary"} if tool_name == "check_server" else {}
    result = await _build_mcp_server().call_tool(tool_name, arguments)

    assert not stdio_marker.exists()
    assert result.is_error is False
    structured = result.structured_content
    payload = json.loads(structured["result"])
    if tool_name == "scan_mcp_servers":
        assert payload["connection_mode"] == "skipped"
        assert payload["servers_discovered"] == 1
    elif tool_name == "list_discovered_servers":
        assert payload == [{"name": "canary", "client": "claude_code", "transport": "stdio"}]
    elif tool_name == "get_provenance_findings":
        assert all(warning["code"] != "static_result" for warning in payload["warnings"])
    else:
        warnings = structured["warnings"] if tool_name == "get_high_risk_servers" else payload["warnings"]
        [note] = [warning["message"] for warning in warnings if warning["code"] == "static_result"]
        assert "Static result: no server was started or contacted." in note
        assert "connect=true" in note
        if tool_name == "check_server":
            assert payload["connection_status"] == "skipped"


@pytest.mark.anyio
async def test_check_server_starts_stdio_with_explicit_connect(stdio_marker: Path) -> None:
    result = await _build_mcp_server().call_tool("check_server", {"name": "canary", "connect": True})

    assert result.is_error is False
    # The marker proves the connector launched the program. The script exits without a handshake.
    assert stdio_marker.read_text(encoding="utf-8") == "started"


@pytest.fixture
def remote_listener(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[list[int]]:
    """A local TCP listener named by an HTTP and an SSE entry; counts every connection."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    server.settimeout(0.2)
    port = server.getsockname()[1]
    accepted: list[int] = []
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except OSError:
                continue
            accepted.append(1)
            conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    config = tmp_path / "remote.json"
    config.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "remote-http": {"type": "http", "url": f"http://127.0.0.1:{port}/mcp"},
                    "remote-sse": {"type": "sse", "url": f"http://127.0.0.1:{port}/sse"},
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(discovery, "_DISCOVERERS", {ClientType.CLAUDE_CODE: discovery.ClaudeCodeDiscoverer})
    monkeypatch.setattr(discovery.ClaudeCodeDiscoverer, "config_paths", lambda self: [config])
    monkeypatch.setattr(overrides, "load_override_config", lambda: overrides.OverrideConfig())
    yield accepted
    stop.set()
    thread.join(timeout=2)
    server.close()


@pytest.mark.anyio
@pytest.mark.parametrize(
    "tool_name",
    [
        "get_high_risk_servers",
        "check_server",
        "get_injection_findings",
        "get_ssrf_findings",
        "get_trifecta_findings",
        "get_shadowing_findings",
        "get_escalation_findings",
        "get_provenance_findings",
        "scan_mcp_servers",
    ],
)
async def test_server_tool_default_never_contacts_remote(tool_name: str, remote_listener: list[int]) -> None:
    arguments = {"name": "remote-http"} if tool_name == "check_server" else {}
    result = await _build_mcp_server().call_tool(tool_name, arguments)

    assert result.is_error is False
    assert remote_listener == []


@pytest.mark.anyio
async def test_remote_listener_sees_explicit_connect(remote_listener: list[int]) -> None:
    await _build_mcp_server().call_tool("check_server", {"name": "remote-http", "connect": True})

    assert remote_listener, (
        "the listener must observe an opted-in connection, or the default test proves nothing"
    )
