"""Synthetic homes for the added-source tests. Nothing here is a real configuration."""

from __future__ import annotations

import json
from pathlib import Path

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
    root = home / "Library" / "Application Support" / "Claude"
    ext = root / "Claude Extensions"
    settings = root / "Claude Extensions Settings"
    settings.mkdir(parents=True)
    for ext_id, name, on in (
        ("ext.on", "on-ext", True),
        ("ext.off", "off-ext", False),
        ("ext.unset", "unset-ext", None),
    ):
        (ext / ext_id).mkdir(parents=True)
        manifest = {
            "name": name,
            "server": {
                "type": "node",
                "mcp_config": {
                    "command": "node",
                    "args": ["server.js"],
                    "env": {"EXT_SECRET": "ext-env-value"},
                },
            },
        }
        (ext / ext_id / "manifest.json").write_text(json.dumps(manifest))
        if on is not None:
            (settings / f"{ext_id}.json").write_text(json.dumps({"isEnabled": on}))
    (ext / "ext.broken").mkdir()
    (ext / "ext.broken" / "manifest.json").write_text("{not json")
    return home
