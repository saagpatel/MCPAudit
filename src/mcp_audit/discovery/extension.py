"""Claude Desktop extension discoverer (``Claude Extensions/<id>/manifest.json``).

Each installed extension bundles one MCP server under ``server.mcp_config``.
Whether the extension is switched on is recorded next to it in
``Claude Extensions Settings/<id>.json`` (``isEnabled``). Environment values in
a manifest are never stored, only their names.
"""

from __future__ import annotations

import json
import platform
from pathlib import Path
from typing import Any

from mcp_audit.discovery._entry import parse_server_map
from mcp_audit.discovery.base import ConfigDiscoverer, ConfigParseError
from mcp_audit.models import ClientType, ServerConfig

MAX_EXTENSIONS = 500
_STDIO_TYPES = {"node", "python", "binary"}


def extensions_root() -> Path:
    if platform.system() == "Darwin":
        return Path.home() / "Library" / "Application Support" / "Claude" / "Claude Extensions"
    return Path.home() / ".config" / "Claude" / "Claude Extensions"


def settings_path(manifest: Path) -> Path:
    root = manifest.parent.parent
    return root.parent / "Claude Extensions Settings" / f"{manifest.parent.name}.json"


def read_enabled(manifest: Path) -> bool | None:
    """The extension's on/off switch, or None when it is not recorded or not readable."""
    from mcp_audit.review_discovery import _read_bounded

    try:
        data = json.loads(_read_bounded(settings_path(manifest), explicit=False))
    except (OSError, ValueError, RecursionError):
        return None
    value = data.get("isEnabled") if isinstance(data, dict) else None
    return value if isinstance(value, bool) else None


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
    if not isinstance(server, dict):
        return []
    config = server.get("mcp_config")
    raw: dict[str, Any] = config if isinstance(config, dict) else dict(server)
    pointer = "/server/mcp_config" if isinstance(config, dict) else "/server"
    # A node, python or binary extension is a stdio server even without a type.
    if "type" not in raw and not raw.get("url") and str(server.get("type") or "").lower() in _STDIO_TYPES:
        raw = {**raw, "type": "stdio"}
    entry = {key: raw[key] for key in ("command", "args", "env", "url", "type", "headers") if key in raw}
    name = manifest.get("name")
    name = name if isinstance(name, str) and name else path.parent.name
    found = parse_server_map({name: entry}, str(path), ClientType.CLAUDE_EXTENSION, parse_errors)
    update: dict[str, Any] = {"config_pointer": pointer}
    if enabled is not None:
        update["enabled"] = enabled
    return [s.model_copy(update=update) for s in found]


class ExtensionDiscoverer(ConfigDiscoverer):
    """Discovers MCP servers bundled with installed Claude Desktop extensions."""

    def config_paths(self) -> list[Path]:
        root = extensions_root()
        try:
            names = sorted(p.name for p in root.iterdir() if p.is_dir() and not p.is_symlink())
        except OSError:
            return []
        return [root / name / "manifest.json" for name in names[:MAX_EXTENSIONS]]

    def parse(self, path: Path, parse_errors: list[ConfigParseError] | None = None) -> list[ServerConfig]:
        from mcp_audit.review_discovery import _read_bounded

        try:
            text = _read_bounded(path, explicit=False)
        except (OSError, ValueError) as exc:
            raise ConfigParseError(
                str(path), ClientType.CLAUDE_EXTENSION, f"unreadable config: {type(exc).__name__}"
            ) from exc
        return parse_manifest_text(text, path, parse_errors, enabled=read_enabled(path))
