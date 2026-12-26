"""Synthetic homes for the added-source tests. Nothing here is a real configuration."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_audit.connector import ServerConnector
from mcp_audit.discovery.extension import extensions_root, settings_path
from mcp_audit.models import ServerConfig

CODEX_MAIN = """
[mcp_servers.alpha_tool]
command = "alpha-mcp"
args = ["--mode", "fixture"]
[mcp_servers.alpha_tool.env]
FIXTURE_API_KEY = "codex-env-value"

[mcp_servers.remote]
url = "https://remote.example.test/mcp"
bearer_token_env_var = "REMOTE_BEARER"
enabled = false
[mcp_servers.remote.http_headers]
X-Fixture = "header-value"
"""
CODEX_PROFILE = """
[mcp_servers.profile_only]
command = "profile-mcp"
"""


def make_home(home: Path) -> Path:
    codex = home / ".codex"
    codex.mkdir(parents=True)
    (codex / "config.toml").write_text(CODEX_MAIN)
    (codex / "deep.config.toml").write_text(CODEX_PROFILE)
    return home


def add_extension(ext_id: str, server: object, switch: str | None = None) -> Path:
    """Write one made-up extension under the current HOME; ``switch`` is the text of its settings file."""
    manifest = extensions_root() / ext_id / "manifest.json"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text(json.dumps({"name": ext_id, "server": server}))
    if switch is not None:
        settings = settings_path(manifest)
        settings.parent.mkdir(parents=True, exist_ok=True)
        settings.write_text(switch)
    return manifest


def record_connections(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Replace the connector and return the list of servers a run would have started."""
    seen: list[str] = []
    real = ServerConnector.skip_connect_audit

    async def fake_connect(self: ServerConnector, srv: ServerConfig, **_: object):  # type: ignore[no-untyped-def]
        seen.append(f"{srv.client.value}:{srv.name}" + (f"@{srv.profile}" if srv.profile else ""))
        return real(self, srv)

    monkeypatch.setattr(ServerConnector, "connect", fake_connect)
    return seen
