"""Shared parsing for individual MCP server config entries."""

from pathlib import Path
from typing import Any, Literal

from pydantic import ValidationError

from mcp_audit.discovery._config import record_issue
from mcp_audit.discovery.base import ConfigParseError, is_project_config
from mcp_audit.models import ClientType, ServerConfig, TransportType


def parse_server_entry(
    name: str,
    entry: dict[str, Any],
    config_path: str,
    client: ClientType,
    project_path: str | None = None,
    *,
    scope: Literal["workstation", "project"] = "workstation",
    config_pointer: str | None = None,
) -> ServerConfig:
    """Convert one client config entry into a common ServerConfig."""
    raw_type = entry.get("type", "")
    if raw_type in {"http", "streamable-http"}:
        transport = TransportType.HTTP
    elif raw_type == "sse":
        transport = TransportType.SSE
    elif raw_type == "stdio":
        transport = TransportType.STDIO
    elif entry.get("url"):
        transport = TransportType.HTTP
    else:
        transport = TransportType.STDIO

    raw_env = entry.get("env") or {}
    env_keys = list(raw_env.keys()) if isinstance(raw_env, dict) else []
    raw_headers = entry.get("headers") or {}
    headers_keys = (
        list(raw_headers.keys())
        if isinstance(raw_headers, dict)
        and (transport != TransportType.STDIO or client == ClientType.CLAUDE_CODE)
        else []
    )

    args = entry.get("args") or []
    if not isinstance(args, list):
        args = []

    return ServerConfig(
        name=name,
        client=client,
        config_path=config_path,
        config_pointer=config_pointer,
        project_path=project_path,
        scope=scope,
        command=entry.get("command") or None,
        args=[str(arg) for arg in args],
        env_keys=env_keys,
        transport=transport,
        url=entry.get("url") or None,
        headers_keys=headers_keys,
    )


def parse_server_map(
    servers: object,
    config_path: str,
    client: ClientType,
    parse_errors: list[ConfigParseError] | None = None,
    project_path: str | None = None,
    *,
    map_pointer: str = "/mcpServers",
    named: bool = False,
) -> list[ServerConfig]:
    """Keep valid sibling entries and report malformed entries without their values."""
    if servers is None and not named:  # null says "no servers", but not in a file the user named
        return []
    if not isinstance(servers, dict):
        raise ConfigParseError(config_path, client, "server map is not an object")
    results: list[ServerConfig] = []
    scope: Literal["workstation", "project"] | None = None
    for name, entry in servers.items():
        reason = None
        if not isinstance(name, str) or not isinstance(entry, dict):
            reason = "server entry must be an object with a string name"
        else:
            for field in ("command", "url", "type"):
                if field in entry and not isinstance(entry[field], str):
                    reason = f"{field} must be a string"
                    break
            if (
                reason is None
                and "type" in entry
                and entry["type"] not in {"stdio", "http", "streamable-http", "sse"}
            ):
                reason = "unsupported transport type; entry not audited"
            if "args" in entry and (
                not isinstance(entry["args"], list) or any(not isinstance(arg, str) for arg in entry["args"])
            ):
                reason = "args must be a list of strings"
            for field in ("env", "headers"):
                if field in entry and not isinstance(entry[field], dict):
                    reason = f"{field} must be an object"
            if reason is None:
                if scope is None:
                    scope = (
                        "project"
                        if project_path is not None or is_project_config(Path(config_path))
                        else "workstation"
                    )
                try:
                    token = name.replace("~", "~0").replace("/", "~1")
                    results.append(
                        parse_server_entry(
                            name,
                            entry,
                            config_path,
                            client,
                            project_path,
                            scope=scope,
                            config_pointer=f"{map_pointer}/{token}",
                        )
                    )
                    continue
                except ValidationError:
                    reason = "server entry failed validation"
        record_issue(
            ConfigParseError(
                config_path,
                client,
                reason,
                finding_type="malformed_server_entry",
                server_name=name if isinstance(name, str) else None,
            ),
            parse_errors,
        )
    return results


def parse_server_maps(
    maps: list[tuple[Any, str]],
    config_path: str,
    client: ClientType,
    parse_errors: list[ConfigParseError] | None = None,
    *,
    named: bool = False,
) -> list[ServerConfig]:
    """Parse the server maps of one file, each with its pointer.

    An entry that says the same as one of that name in an earlier map is the same server,
    but not in a file the user ``named``: there each place counts, as for a fix.
    """
    seen: dict[str, list[object]] = {}
    results: list[ServerConfig] = []
    for servers, pointer in maps:
        for server in parse_server_map(
            servers, config_path, client, parse_errors, map_pointer=pointer, named=named
        ):
            # Empty fields and a type that is the default say nothing. Values of env and the like do.
            stated = {field: value for field, value in servers[server.name].items() if value}
            definition = stated | {"type": server.transport}
            if named or definition not in seen.setdefault(server.name, []):
                seen.setdefault(server.name, []).append(definition)
                results.append(server)
    return results
