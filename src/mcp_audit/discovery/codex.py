"""Codex MCP server discoverer (~/.codex/config.toml and ~/.codex/*.config.toml).

Servers live in ``[mcp_servers.<name>]`` tables. A ``*.config.toml`` file is a
profile: it applies only when Codex is started with that profile, so its
servers are marked as not always on. Only names, commands and key names are
kept; environment and header values are never stored.
"""

from __future__ import annotations

import os
import tomllib
from pathlib import Path
from typing import Any

from mcp_audit.discovery._config import record_issue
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


_ENV_NAME_FIELDS = ("bearer_token_env_var", "env_http_headers", "env_vars", "http_headers_helper_env_vars")


def _env_names(value: object) -> list[object]:
    """Names in one name, a list of names or ``{name = "X"}`` tables, or a header-to-name table."""
    if isinstance(value, dict):
        return list(value.values())
    if isinstance(value, list):
        return [item.get("name") if isinstance(item, dict) else item for item in value]
    return [value]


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
    updates: dict[str, dict[str, Any]] = {}
    env_names: dict[str, list[str]] = {}
    profile = profile_name(path)
    for name, raw in table.items():
        if not isinstance(raw, dict):
            entries[name] = raw  # reported as malformed by parse_server_map
            continue
        entry = {key: raw[key] for key in ("command", "args", "env", "url") if key in raw}
        headers = [raw[key] for key in ("http_headers", "env_http_headers") if key in raw]
        if headers:
            # Only the header names are kept. A value that is not a table is reported by parse_server_map.
            odd = [item for item in headers if not isinstance(item, dict)]
            entry["headers"] = odd[0] if odd else {key: None for item in headers for key in item}
        entries[name] = entry
        fields = {key: _env_names(raw[key]) for key in _ENV_NAME_FIELDS if key in raw}
        env_names[name] = [item for found in fields.values() for item in found if isinstance(item, str)]
        bad = [key for key, found in fields.items() if not all(isinstance(item, str) for item in found)]
        updates[name] = {"profile": profile} if profile else {}
        if "enabled" in raw:
            # A switch that cannot be read counts as off, so nothing starts on a guess.
            updates[name]["enabled"] = raw["enabled"] is True
            if not isinstance(raw["enabled"], bool):
                bad.append("enabled (treated as off)")
        if bad:
            record_issue(
                ConfigParseError(
                    str(path),
                    ClientType.CODEX,
                    f"unexpected value type for {', '.join(bad)}",
                    finding_type="malformed_server_entry",
                    server_name=name,
                ),
                parse_errors,
            )
    servers = parse_server_map(entries, str(path), ClientType.CODEX, parse_errors, map_pointer="/mcp_servers")
    out: list[ServerConfig] = []
    for server in servers:
        env_keys = list(dict.fromkeys([*server.env_keys, *env_names[server.name]]))
        out.append(server.model_copy(update={**updates[server.name], "env_keys": env_keys}))
    return out


class CodexDiscoverer(ConfigDiscoverer):
    """Discovers MCP servers from Codex's main config and its profile files."""

    def config_paths(self) -> list[Path]:
        home = codex_home()
        profiles: list[Path] = []
        try:
            profiles = sorted(home / name for name in os.listdir(home) if profile_name(Path(name)))
        except FileNotFoundError:
            pass
        except OSError as exc:
            reason = f"folder cannot be listed, profile files not read: {type(exc).__name__}"
            self.skipped.append(ConfigParseError(str(home), ClientType.CODEX, reason))
        if (extra := len(profiles) - MAX_PROFILE_FILES) > 0:
            reason = f"{extra} profile files over the {MAX_PROFILE_FILES} limit not read"
            self.skipped.append(ConfigParseError(str(home), ClientType.CODEX, reason))
        return [home / "config.toml", *profiles[:MAX_PROFILE_FILES]]

    def parse(self, path: Path, parse_errors: list[ConfigParseError] | None = None) -> list[ServerConfig]:
        from mcp_audit.review_discovery import _read_bounded

        # Read errors go to review_sources, which reports each one.
        return parse_codex_text(_read_bounded(path, explicit=False, structure=False), path, parse_errors)
