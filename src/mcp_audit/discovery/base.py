"""Abstract base class for MCP config discoverers."""

import errno
import logging
import os
from abc import ABC, abstractmethod
from pathlib import Path
from typing import ClassVar

from mcp_audit.models import ClientType, ServerConfig
from mcp_audit.redaction import report_path
from mcp_audit.terminal_text import TerminalSafeLogFilter

logger = logging.getLogger(__name__)
logger.addFilter(TerminalSafeLogFilter())


def is_project_config(path: Path) -> bool:
    """Classify project config filenames without resolving symlinks into trusted paths."""
    path = Path(os.path.abspath(path))
    if path.name == ".mcp.json":
        return True
    return (
        path.name == "mcp.json"
        and path.parent.name in (".vscode", ".cursor")
        and path != Path.home() / path.parent.name / "mcp.json"
    )


class ConfigParseError(Exception):
    """A client config file exists but could not be read or parsed.

    Discovery treats this as per-file, not fatal: one corrupt config must not
    void a fleet sweep, but it also must not silently shrink the scan — callers
    surface collected errors as config-health findings.
    """

    def __init__(
        self,
        path: str,
        client: ClientType,
        reason: str,
        *,
        finding_type: str = "config_parse_failure",
        server_name: str | None = None,
    ) -> None:
        self.path = path
        self.client = client
        self.reason = reason
        self.finding_type = finding_type
        self.server_name = server_name
        super().__init__(f"could not parse {client.value} config {report_path(path)}: {reason}")

    def concerns(self, server_name: str) -> bool:
        """False for a rejected entry of another server and for a repeated option that hides no server."""
        from mcp_audit.discovery._config import may_hide_servers

        if self.finding_type == "malformed_server_entry":
            return self.server_name in (None, server_name)
        return may_hide_servers(self.finding_type, self.reason)


def record_issue(issue: ConfigParseError, parse_errors: list[ConfigParseError] | None) -> None:
    if parse_errors is None:
        logger.warning("%s", issue)
    else:
        parse_errors.append(issue)


def _stat_error(path: Path) -> OSError | None:
    try:
        path.stat()
    except OSError as exc:
        return exc
    return None


def _broken_link(path: Path) -> Path | None:
    """The link on the way to a missing path that leads nowhere, such as one to a disk not plugged in."""
    return next((p for p in (path, *path.parents) if os.path.islink(p) and not os.path.exists(p)), None)


def look(path: Path) -> bool | str:
    """Whether a config is there, or why it was not read although it may be.

    The first error decides. What is found after it can only word the reason, or add one.
    """
    link = _broken_link(path)  # looked for before it, too: a link can be gone right after
    error = _stat_error(path)
    if error is None or error.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
        return True  # reading it then records any other error
    if link := link or _broken_link(path):
        if link == path:
            return "it is a link whose target was not found"
        return f"a link on its path leads nowhere: {report_path(link)}"
    nearest = next(p for p in path.parents if os.path.lexists(p))
    if not os.path.isdir(nearest):
        return f"there is no folder at {report_path(nearest)}"
    if error.errno != errno.ENOENT:
        return f"unreadable config file: {type(error).__name__}"
    error = _stat_error(path)
    appeared = error is None or error.errno != errno.ENOENT
    return "it appeared while the configs were being read" if appeared else False


class ConfigDiscoverer(ABC):
    """Base class for per-client MCP config discoverers."""

    client: ClassVar[ClientType | None] = None  # without it, lost locations are only logged or skipped

    def __init__(self) -> None:
        # Sources ``config_paths`` found but does not return, each with its reason.
        self.skipped: list[ConfigParseError] = []

    @abstractmethod
    def config_paths(self) -> list[Path]:
        """Return candidate config file paths for this client."""
        ...

    @abstractmethod
    def parse(self, path: Path, parse_errors: list[ConfigParseError] | None = None) -> list[ServerConfig]:
        """Parse a config file and return all valid ServerConfig entries found.

        Raises :class:`ConfigParseError` when the file exists but cannot be
        read or parsed as this client's config format. Entry-level diagnostics
        are collected into ``parse_errors`` or logged as warnings.
        """
        ...

    def discover(
        self,
        parse_errors: list[ConfigParseError] | None = None,
        config_paths: list[Path] | None = None,
    ) -> list[ServerConfig]:
        """Run discovery: check each candidate path and parse those that exist.

        A file that exists but fails to parse is recorded into ``parse_errors``
        (or logged as a warning when no accumulator is given) and skipped, so
        one corrupt config cannot take down the rest of the sweep.
        """
        try:
            paths = list(dict.fromkeys(self.config_paths()))
        except (OSError, RuntimeError) as exc:
            # Path.cwd() raises OSError when the working directory was deleted;
            # Path.home() raises RuntimeError when no home resolves. Neither
            # may take down the other clients' discovery.
            if parse_errors is None or self.client is None:
                logger.warning("%s: cannot resolve config paths (%s) — skipping", type(self).__name__, exc)
            else:
                where = f"({self.client.value} config locations)"
                reason = f"cannot resolve config paths: {type(exc).__name__}"
                parse_errors.append(ConfigParseError(where, self.client, reason))
            return []
        results: list[ServerConfig] = []
        for path in paths:
            seen = look(path)
            if seen is True:
                if config_paths is not None:
                    config_paths.append(path)
                try:
                    results.extend(self.parse(path, parse_errors))
                except ConfigParseError as exc:
                    record_issue(exc, parse_errors)
            elif self.client and seen:
                record_issue(ConfigParseError(str(path), self.client, seen), parse_errors)
        return results
