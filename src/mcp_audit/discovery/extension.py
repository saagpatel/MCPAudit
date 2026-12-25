"""Claude Desktop extension discoverer (``Claude Extensions/<id>/manifest.json``).

Each installed extension bundles one MCP server under ``server.mcp_config``.
Whether the extension is switched on is recorded next to it in
``Claude Extensions Settings/<id>.json`` (``isEnabled``). ``platform_overrides``
for this platform are applied the way Claude Desktop applies them. Environment
values in a manifest are never stored, only their names.
"""

from __future__ import annotations

import json
import os
import platform
import sys
from pathlib import Path
from typing import Any

from mcp_audit.discovery._config import record_issue
from mcp_audit.discovery._entry import parse_server_map
from mcp_audit.discovery.base import ConfigDiscoverer, ConfigParseError
from mcp_audit.models import ClientType, ServerConfig

MAX_EXTENSIONS = 500


def extensions_root() -> Path:
    if platform.system() == "Darwin":
        return Path.home() / "Library" / "Application Support" / "Claude" / "Claude Extensions"
    return Path.home() / ".config" / "Claude" / "Claude Extensions"


def settings_path(manifest: Path) -> Path:
    root = manifest.parent.parent
    return root.parent / "Claude Extensions Settings" / f"{manifest.parent.name}.json"


def read_enabled(manifest: Path, parse_errors: list[ConfigParseError] | None = None) -> bool | None:
    """The on/off switch, or None when none is recorded. One that cannot be read counts as off."""
    from mcp_audit.review_discovery import _read_bounded

    path = settings_path(manifest)
    try:
        data = json.loads(_read_bounded(path, explicit=False))
        if not isinstance(data, dict):
            raise ValueError("settings are not an object")
        value = data.get("isEnabled", None)
        if "isEnabled" not in data or isinstance(value, bool):
            return value
        reason = "isEnabled is not true or false"
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError) as exc:
        reason = f"unreadable extension settings: {type(exc).__name__}"
    record_issue(
        ConfigParseError(
            str(path),
            ClientType.CLAUDE_EXTENSION,
            f"{reason}; the extension is treated as off",
            finding_type="malformed_server_entry",
        ),
        parse_errors,
    )
    return False


def _for_this_platform(config: dict[str, Any], path: Path) -> dict[str, Any]:
    """Command and args are replaced and env is merged, as the MCPB manifest reference does it."""
    overrides = config.get("platform_overrides", {})
    override = overrides.get(sys.platform, {}) if isinstance(overrides, dict) else None
    if not isinstance(override, dict):
        raise ConfigParseError(
            str(path), ClientType.CLAUDE_EXTENSION, "platform_overrides is not an object; entry not audited"
        )
    merged = {**config, **override}
    if isinstance(config.get("env"), dict) and isinstance(override.get("env"), dict):
        merged["env"] = {**config["env"], **override["env"]}
    return merged


def parse_manifest_text(
    text: str,
    path: Path,
    parse_errors: list[ConfigParseError] | None = None,
    *,
    enabled: bool | None = None,
) -> list[ServerConfig]:
    try:
        manifest = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise ConfigParseError(
            str(path), ClientType.CLAUDE_EXTENSION, f"invalid JSON: {type(exc).__name__}"
        ) from exc
    if not isinstance(manifest, dict):
        raise ConfigParseError(str(path), ClientType.CLAUDE_EXTENSION, "top-level structure is not an object")
    server = manifest.get("server")
    config = server.get("mcp_config") if isinstance(server, dict) else None
    if not isinstance(config, dict):
        missing = "server.mcp_config" if isinstance(server, dict) else "server"
        raise ConfigParseError(
            str(path),
            ClientType.CLAUDE_EXTENSION,
            f"{missing} is missing or not an object; entry not audited",
        )
    raw = _for_this_platform(config, path)
    entry = {key: raw[key] for key in ("command", "args", "env", "url", "type", "headers") if key in raw}
    name = manifest.get("name")
    name = name if isinstance(name, str) and name else path.parent.name
    found = parse_server_map({name: entry}, str(path), ClientType.CLAUDE_EXTENSION, parse_errors)
    update: dict[str, Any] = {"config_pointer": "/server/mcp_config"}
    if enabled is not None:
        update["enabled"] = enabled
    return [s.model_copy(update=update) for s in found]


class ExtensionDiscoverer(ConfigDiscoverer):
    """Discovers MCP servers bundled with installed Claude Desktop extensions."""

    def config_paths(self) -> list[Path]:
        root = extensions_root()
        names: list[str] = []
        try:
            with os.scandir(root) as entries:
                for entry in entries:
                    if entry.is_symlink():
                        self._skip(root / entry.name, "linked extension folder not read")
                    elif entry.is_dir(follow_symlinks=False):
                        names.append(entry.name)
        except FileNotFoundError:
            if root.is_symlink():
                self._skip(root, "linked extension folder not read")
        except OSError as exc:
            self._skip(root, f"extension folder cannot be listed: {type(exc).__name__}")
        if (extra := len(names) - MAX_EXTENSIONS) > 0:
            self._skip(root, f"{extra} extensions over the {MAX_EXTENSIONS} limit not read")
        return [root / name / "manifest.json" for name in sorted(names)[:MAX_EXTENSIONS]]

    def _skip(self, path: Path, reason: str) -> None:
        self.skipped.append(ConfigParseError(str(path), ClientType.CLAUDE_EXTENSION, reason))

    def parse(self, path: Path, parse_errors: list[ConfigParseError] | None = None) -> list[ServerConfig]:
        from mcp_audit.review_discovery import _read_bounded

        # Read errors go to review_sources, which reports each one.
        text = _read_bounded(path, explicit=False)
        return parse_manifest_text(text, path, parse_errors, enabled=read_enabled(path, parse_errors))
