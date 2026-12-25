"""Codex MCP server discoverer (~/.codex/config.toml and ~/.codex/*.config.toml).

Servers live in ``[mcp_servers.<name>]`` tables. A ``*.config.toml`` file is a
profile: it applies only when Codex is started with that profile, so its
servers are marked as not always on. Only names, commands and key names are
kept; environment and header values are never stored.
"""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

from mcp_audit.discovery._entry import parse_server_map
from mcp_audit.discovery.base import ConfigDiscoverer, ConfigParseError
from mcp_audit.models import ClientType, ServerConfig

MAX_PROFILE_FILES = 64
_PROFILE_SUFFIX = ".config.toml"


def codex_home() -> Path:
    return Path.home() / ".codex"


def profile_name(path: Path) -> str | None:
    """The profile a config file stands for, or None for the main file."""
    name = path.name
    if name.endswith(_PROFILE_SUFFIX) and len(name) > len(_PROFILE_SUFFIX):
        return name[: -len(_PROFILE_SUFFIX)]
    return None


def parse_codex_text(
    text: str, path: Path, parse_errors: list[ConfigParseError] | None = None
) -> list[ServerConfig]:
    """Parse one Codex TOML file; a bad entry is reported and its siblings kept."""
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as exc:
        # Parser messages can quote the source line, so keep only the type.
        raise ConfigParseError(str(path), ClientType.CODEX, f"invalid TOML: {type(exc).__name__}") from exc
    table = data.get("mcp_servers")
    if table is None:
        return []
    if not isinstance(table, dict):
        raise ConfigParseError(str(path), ClientType.CODEX, "mcp_servers is not a table")
    entries: dict[str, Any] = {}
    enabled: dict[str, bool] = {}
    bearer_env: dict[str, str] = {}
    for name, raw in table.items():
        if not isinstance(raw, dict):
            entries[name] = raw  # reported as malformed by parse_server_map
            continue
        entry = {key: raw[key] for key in ("command", "args", "env", "url") if key in raw}
        if "http_headers" in raw:
            entry["headers"] = raw["http_headers"]
        entries[name] = entry
        if isinstance(raw.get("enabled"), bool):
            enabled[name] = raw["enabled"]
        if isinstance(raw.get("bearer_token_env_var"), str):
            bearer_env[name] = raw["bearer_token_env_var"]
    profile = profile_name(path)
    servers = parse_server_map(entries, str(path), ClientType.CODEX, parse_errors, map_pointer="/mcp_servers")
    out: list[ServerConfig] = []
    for server in servers:
        update: dict[str, Any] = {"profile": profile} if profile else {}
        if server.name in enabled:
            update["enabled"] = enabled[server.name]
        if server.name in bearer_env and bearer_env[server.name] not in server.env_keys:
            update["env_keys"] = [*server.env_keys, bearer_env[server.name]]
        out.append(server.model_copy(update=update))
    return out


class CodexDiscoverer(ConfigDiscoverer):
    """Discovers MCP servers from Codex's main config and its profile files."""

    def config_paths(self) -> list[Path]:
        home = codex_home()
        profiles: list[Path] = []
        try:
            profiles = sorted(home.glob(f"*{_PROFILE_SUFFIX}"))[:MAX_PROFILE_FILES]
        except OSError:
            profiles = []
        return [home / "config.toml", *profiles]

    def parse(self, path: Path, parse_errors: list[ConfigParseError] | None = None) -> list[ServerConfig]:
        from mcp_audit.review_discovery import _read_bounded

        try:
            text = _read_bounded(path, explicit=False, structure=False)
        except (OSError, ValueError) as exc:
            raise ConfigParseError(
                str(path), ClientType.CODEX, f"unreadable config: {type(exc).__name__}"
            ) from exc
        return parse_codex_text(text, path, parse_errors)
