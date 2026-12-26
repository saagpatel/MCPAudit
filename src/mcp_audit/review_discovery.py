"""Bounded, non-executing discovery for the additive review commands."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from mcp_audit.discovery import _DISCOVERERS, _SOURCE_DISCOVERERS
from mcp_audit.discovery._config import decode_config
from mcp_audit.discovery._entry import parse_server_map
from mcp_audit.discovery.base import ConfigDiscoverer, ConfigParseError, look
from mcp_audit.discovery.claude_code import parse_mapping
from mcp_audit.discovery.codex import CodexDiscoverer, unread_layers
from mcp_audit.discovery.extension import settings_path
from mcp_audit.models import ClientType, ScanWarning, ServerConfig
from mcp_audit.redaction import report_path

MAX_CONFIG_BYTES = 1_048_576
MAX_DEPTH = 64
MAX_CONTAINERS = 20_000
MAX_SERVERS = 1_000


@dataclass
class ReviewSources:
    servers: list[ServerConfig] = field(default_factory=list)
    errors: list[ConfigParseError] = field(default_factory=list)
    paths: list[tuple[str, str]] = field(default_factory=list)
    warnings: list[ScanWarning] = field(default_factory=list)
    adapters: dict[ClientType, ConfigDiscoverer] = field(default_factory=dict, compare=False, repr=False)


class _SourceLimitError(ValueError):
    """A source rejected by review's additional acceptance limits."""


def _skipped(path: Path, reason: str) -> ScanWarning:
    return ScanWarning(
        code="review_source_skipped",
        message=f"Review source skipped: {report_path(path)}: {reason}. "
        "Review the source limits; this source was not audited.",
        check="config_health",
    )


def _check_structure(text: str) -> None:
    """Bound nesting before decoding JSONC, ignoring strings and comments."""
    depth = containers = index = 0
    quote = ""
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = ""
        elif char in ('"', "'"):
            quote = char
        elif text.startswith("//", index):
            index += 2
            while index < len(text) and text[index] not in "\r\n\u2028\u2029":
                index += 1
            continue
        elif text.startswith("/*", index):
            end = text.find("*/", index + 2)
            index = len(text) if end < 0 else end + 2
            continue
        elif char in "{[":
            depth += 1
            containers += 1
            if depth > MAX_DEPTH or containers > MAX_CONTAINERS:
                raise _SourceLimitError("config exceeds nesting or container limit")
        elif char in "}]":
            depth -= 1
        index += 1


def _read_bounded(path: Path, *, explicit: bool, structure: bool = True) -> str:
    if explicit:
        path = path.resolve(strict=True)
    elif any(part.is_symlink() for part in (path, *path.parents)):
        # Only Codex files are read without a structure check, and --config cannot read TOML.
        hint = "select it explicitly with --config" if structure else "linked Codex files are not read"
        raise _SourceLimitError(f"symlink skipped; {hint}")
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("config path is not a regular file")
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("config path is not a regular file")
        if info.st_size > MAX_CONFIG_BYTES:
            raise _SourceLimitError(f"config exceeds {MAX_CONFIG_BYTES}-byte limit")
        content = stream.read(MAX_CONFIG_BYTES + 1)
    if len(content) > MAX_CONFIG_BYTES:
        raise _SourceLimitError(f"config exceeds {MAX_CONFIG_BYTES}-byte limit")
    text = content.decode("utf-8-sig")
    if structure:
        _check_structure(text)
    return text


def _parse_source(
    path: Path,
    client: ClientType,
    sources: ReviewSources,
    project: Path,
    *,
    explicit: bool,
    scan_compatible: bool = False,
) -> list[ServerConfig]:
    if client in _SOURCE_DISCOVERERS:
        found = sources.adapters[client].parse(path, sources.errors)
        if len(found) + len(sources.servers) > MAX_SERVERS:
            raise _SourceLimitError(f"config exceeds {MAX_SERVERS}-server review limit")
        return found
    text = _read_bounded(path, explicit=explicit)
    data = decode_config(
        text,
        str(path),
        client,
        sources.errors,
        jsonc=explicit or client in (ClientType.CURSOR, ClientType.VSCODE),
    )
    # Scan accepts a present file without a server map as empty; review's
    # diagnostic would make the same run partial. Only the selector skips it.
    if (
        not explicit
        and not scan_compatible
        and client == ClientType.CLAUDE_CODE
        and path.name != ".claude.json"
        and not any(key in data for key in ("mcpServers", "projects"))
    ):
        raise ValueError("unsupported config: no MCP server map")
    if not explicit and not scan_compatible and client == ClientType.CLAUDE_CODE:
        # Only the selected project's MCP section is admitted. Never traverse
        # other project paths recorded in the global client file.
        projects = data.get("projects")
        if isinstance(projects, dict):
            selected = {str(project): projects[str(project)]} if str(project) in projects else {}
            if len(projects) > len(selected):
                sources.paths.append((str(path), "skipped other project scopes; use --project PATH"))
            data["projects"] = selected
    if explicit or client == ClientType.CLAUDE_CODE:
        servers = parse_mapping(data, str(path), sources.errors, sniff_format=explicit)
    else:
        servers = []
        maps: list[tuple[object, str]] = []
        keys = ("mcpServers", "servers") if client == ClientType.VSCODE else ("mcpServers",)
        maps.extend((data[key], f"/{key}") for key in keys if key in data)
        invalid_mcp_section = False
        if client == ClientType.VSCODE and data.get("mcp") is not None:
            section = data["mcp"]
            if not isinstance(section, dict):
                if not scan_compatible:
                    raise ValueError("mcp section is not an object")
                invalid_mcp_section = True
            elif "servers" in section:
                maps.append((section["servers"], "/mcp/servers"))
        if (
            not maps
            and not scan_compatible
            and not (client == ClientType.VSCODE and path.name == "settings.json")
        ):
            raise ValueError("unsupported config: no MCP server map")
        for mapping, pointer in maps:
            servers.extend(parse_server_map(mapping, str(path), client, sources.errors, map_pointer=pointer))
        if invalid_mcp_section:
            # Scan collects entry diagnostics before discarding the whole file.
            raise ValueError("mcp section is not an object")
    if len(servers) + len(sources.servers) > MAX_SERVERS:
        raise _SourceLimitError(f"config exceeds {MAX_SERVERS}-server review limit")
    if explicit:
        servers = [
            server.model_copy(update={"config_source": "explicit file; parsed as Claude-style config"})
            for server in servers
        ]
    return servers


def review_sources(
    config: Path | None = None,
    include_discovered: bool = False,
    project: Path | None = None,
    clients: tuple[ClientType, ...] = (),
    *,
    scan_compatible: bool = False,
) -> ReviewSources:
    """Read an explicit file only, or the fixed supported-client allowlist.

    ``scan_compatible`` reproduces the legacy ``scan`` server selection instead
    of review's project-bounded one: every Claude Code project scope (so one
    malformed project entry loses the whole file, as in scan), no Cursor
    project file, an empty result for a present file without a server map, and
    scan's server-level dedup by (name, client, config path, project path, definition).
    The reproduction is subject to check's source limits: a candidate over the
    size, nesting-depth or server cap, or reached through a symlink, is still
    skipped with a diagnostic where scan would have read it.
    """
    sources = ReviewSources()
    project = Path(os.path.abspath(project or Path.cwd()))
    candidates: list[tuple[Path, ClientType, bool]] = []
    if config is not None:
        candidates.append((config, ClientType.CLAUDE_CODE, True))
    if config is None or include_discovered:
        # Only the first of two equal paths is the project's; run from home, the other is the user's own.
        moved = {Path.cwd() / name: project / name for name in (".mcp.json", ".vscode/mcp.json")}
        known = dict(_DISCOVERERS) if scan_compatible else {**_DISCOVERERS, **_SOURCE_DISCOVERERS}
        selected_clients = clients or tuple(known)
        for client, discoverer in known.items():
            if client not in selected_clients:
                continue
            adapter = sources.adapters[client] = discoverer()
            paths = adapter.config_paths()
            for skip in adapter.skipped:
                sources.errors.append(skip)
                sources.paths.append((skip.path, f"skipped: {skip.reason}"))
            candidates.extend((moved.pop(path, path), client, False) for path in paths)
        if ClientType.CURSOR in selected_clients and not scan_compatible:
            candidates.append((project / ".cursor" / "mcp.json", ClientType.CURSOR, False))
        if ClientType.CODEX in selected_clients and not scan_compatible:
            for layer in unread_layers(project):
                reason = "Codex can also use this file, but it is not read here"
                sources.paths.append((str(layer), f"not read: {reason}"))
                sources.warnings.append(
                    ScanWarning(
                        code="codex_config_not_read",
                        message=f"{reason}: {report_path(layer)}. It can add, change or switch off "
                        "Codex servers, so none of them is started. To go on, move that file away, or "
                        "check the server through a small --config file.",
                        check="config_health",
                    )
                )
    seen: set[Path] = set()
    seen_servers: set[tuple[str | None, ...]] = set()
    for path, client, explicit in candidates:
        identity = path.absolute()
        if identity in seen:
            continue
        seen.add(identity)
        unread = explicit or look(path)
        if unread is not True:
            # Missing adapter candidates are not evidence to open or parse.
            if unread:
                sources.errors.append(ConfigParseError(str(path), client, unread))
                if unread.startswith(("it is a link", "a link")):  # links are one of review's limits
                    sources.warnings.append(_skipped(path, unread))
            sources.paths.append((str(path), f"skipped: {unread}" if unread else "absent"))
            continue
        try:
            servers = _parse_source(
                path, client, sources, project, explicit=explicit, scan_compatible=scan_compatible
            )
            if scan_compatible:
                kept: list[ServerConfig] = []
                for server in servers:
                    key = server.identity
                    if key not in seen_servers:
                        seen_servers.add(key)
                        kept.append(server)
                servers = kept
        except (OSError, UnicodeError, ValueError, ConfigParseError) as exc:
            if explicit and isinstance(exc, (FileNotFoundError, NotADirectoryError)):
                raise ValueError(f"Config file not found: {path}") from None
            reason = (
                exc.reason
                if isinstance(exc, ConfigParseError)
                else (
                    str(exc)
                    if isinstance(exc, ValueError) and not isinstance(exc, UnicodeError)
                    else f"unreadable config file: {type(exc).__name__}"
                )
            )
            if explicit:
                raise ValueError(f"Cannot review {path}: {reason}") from None
            if isinstance(exc, _SourceLimitError):
                sources.warnings.append(_skipped(path, reason))
            sources.errors.append(ConfigParseError(str(path), client, reason))
            sources.paths.append((str(path), f"skipped: {reason}"))
        else:
            sources.servers.extend(servers)
            label = "; explicit file; parsed as Claude-style config" if explicit else ""
            sources.paths.append((str(path), f"checked: {len(servers)} entries{label}"))
            if client == ClientType.CLAUDE_EXTENSION:  # its switch is read too, so no report goes over it
                sources.paths.append((str(settings_path(path)), "read: on/off switch of the extension"))
    codex = sources.adapters.get(ClientType.CODEX)
    for path in codex.custom_roots if isinstance(codex, CodexDiscoverer) else ():
        sources.warnings.append(
            ScanWarning(
                code="codex_config_not_read",
                message=f"{report_path(path)} sets project_root_markers, so Codex can use project files "
                "that are not looked for here. They can switch off Codex servers, so none of them is "
                "started. To go on, remove that setting, or check the server through a small --config file.",
                check="config_health",
            )
        )
    if any(warning.code == "codex_config_not_read" for warning in sources.warnings):
        sources.servers = [
            server.model_copy(update={"launch_blocker": "unread_file"})
            if server.client == ClientType.CODEX and server.launch_blocker is None
            else server
            for server in sources.servers
        ]
    return sources


def server_identity(server: ServerConfig) -> str:
    base = f"{server.client.value}:{server.scope}:{server.name}"
    return f"{base}@{server.profile}" if server.profile else base
