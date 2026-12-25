"""VS Code MCP config discoverer.

Checks (in order):
1. .vscode/mcp.json in the current working directory
2. ~/.vscode/mcp.json (user-level standalone file)
3. ~/Library/Application Support/Code/User/settings.json (macOS, mcp.servers key)
4. ~/.config/Code/User/settings.json (Linux, mcp.servers key)
"""

import logging
import platform
from pathlib import Path

from mcp_audit.discovery._config import read_config
from mcp_audit.discovery._entry import parse_server_maps
from mcp_audit.discovery.base import ConfigDiscoverer, ConfigParseError
from mcp_audit.models import ClientType, ServerConfig
from mcp_audit.terminal_text import TerminalSafeLogFilter

logger = logging.getLogger(__name__)
logger.addFilter(TerminalSafeLogFilter())


def _settings_paths() -> list[Path]:
    system = platform.system()
    if system == "Darwin":
        return [Path.home() / "Library" / "Application Support" / "Code" / "User" / "settings.json"]
    return [Path.home() / ".config" / "Code" / "User" / "settings.json"]


class VSCodeDiscoverer(ConfigDiscoverer):
    """Discovers MCP servers from VS Code config files."""

    client = ClientType.VSCODE

    def config_paths(self) -> list[Path]:
        paths = [
            Path.cwd() / ".vscode" / "mcp.json",
            Path.home() / ".vscode" / "mcp.json",
        ]
        paths.extend(_settings_paths())
        return paths

    def parse(self, path: Path, parse_errors: list[ConfigParseError] | None = None) -> list[ServerConfig]:
        data = read_config(path, ClientType.VSCODE, parse_errors, jsonc=True)
        maps = [(data[key], f"/{key}") for key in ("mcpServers", "servers") if key in data]
        section = {} if data.get("mcp") is None else data["mcp"]
        if isinstance(section, dict) and "servers" in section:
            maps.append((section["servers"], "/mcp/servers"))
        results = parse_server_maps(maps, str(path), ClientType.VSCODE, parse_errors)
        if not isinstance(section, dict):
            raise ConfigParseError(str(path), ClientType.VSCODE, "mcp section is not an object")
        return results
