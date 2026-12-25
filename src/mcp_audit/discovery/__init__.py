"""Config discovery — aggregates MCP server configs from all supported clients."""

import logging
from pathlib import Path

from mcp_audit.discovery.base import ConfigDiscoverer, ConfigParseError
from mcp_audit.discovery.claude_code import ClaudeCodeDiscoverer
from mcp_audit.discovery.claude_desktop import ClaudeDesktopDiscoverer
from mcp_audit.discovery.codex import CodexDiscoverer
from mcp_audit.discovery.cursor import CursorDiscoverer
from mcp_audit.discovery.extension import ExtensionDiscoverer
from mcp_audit.discovery.vscode import VSCodeDiscoverer
from mcp_audit.discovery.windsurf import WindsurfDiscoverer
from mcp_audit.models import ClientType, ServerConfig
from mcp_audit.terminal_text import TerminalSafeLogFilter

logger = logging.getLogger(__name__)
logger.addFilter(TerminalSafeLogFilter())

_DISCOVERERS: dict[ClientType, type[ConfigDiscoverer]] = {
    ClientType.CLAUDE_CODE: ClaudeCodeDiscoverer,
    ClientType.CLAUDE_DESKTOP: ClaudeDesktopDiscoverer,
    ClientType.CURSOR: CursorDiscoverer,
    ClientType.VSCODE: VSCodeDiscoverer,
    ClientType.WINDSURF: WindsurfDiscoverer,
}

# Sources added after the first five. They are read by inspect and check only;
# scan, watch and the MCP server keep their original client list, so adding a
# source here never widens what those commands connect to.
_SOURCE_DISCOVERERS: dict[ClientType, type[ConfigDiscoverer]] = {
    ClientType.CODEX: CodexDiscoverer,
    ClientType.CLAUDE_EXTENSION: ExtensionDiscoverer,
}


def discover_all_configs(
    clients: list[ClientType] | None = None,
    parse_errors: list[ConfigParseError] | None = None,
    config_paths: list[Path] | None = None,
) -> list[ServerConfig]:
    """Discover MCP server configs from all (or filtered) clients.

    Deduplicates by (name, client, config_path, project_path). Configs that
    exist but fail to parse are collected into ``parse_errors`` (or logged as
    warnings when no accumulator is given) so a corrupt file surfaces instead
    of silently shrinking the sweep.
    """
    active = clients if clients is not None else list(_DISCOVERERS.keys())
    seen: set[tuple[str, str, str, str | None]] = set()
    results: list[ServerConfig] = []

    for client_type in active:
        discoverer_cls = _DISCOVERERS.get(client_type)
        if discoverer_cls is None:
            logger.debug("No discoverer registered for %s", client_type)
            continue
        discoverer = discoverer_cls()
        discovered = (
            discoverer.discover(parse_errors)
            if config_paths is None
            else discoverer.discover(parse_errors, config_paths)
        )
        for server in discovered:
            key = (server.name, server.client.value, server.config_path, server.project_path)
            if key in seen:
                logger.debug("Skipping duplicate server %r from %s", server.name, server.config_path)
                continue
            seen.add(key)
            results.append(server)

    logger.debug("Discovery complete: %d unique servers found", len(results))
    return results


__all__ = [
    "ConfigDiscoverer",
    "ConfigParseError",
    "ClaudeCodeDiscoverer",
    "ClaudeDesktopDiscoverer",
    "CodexDiscoverer",
    "CursorDiscoverer",
    "ExtensionDiscoverer",
    "VSCodeDiscoverer",
    "WindsurfDiscoverer",
    "discover_all_configs",
]
