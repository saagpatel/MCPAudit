"""Shared client selection parsing for core commands."""

from __future__ import annotations

from mcp_audit.models import ClientType
from mcp_audit.report import error_console
from mcp_audit.terminal_text import terminal_safe


def scan_client(value: str) -> ClientType:
    """A client that discover and watch read. ValueError names the reason."""
    from mcp_audit.discovery import _DISCOVERERS

    valid = ", ".join(client.value for client in _DISCOVERERS)
    if value not in {client.value for client in ClientType}:
        raise ValueError(f"Unknown client '{value}'. Valid values: {valid}")
    client = ClientType(value)
    if client not in _DISCOVERERS:
        raise ValueError(
            f"This command does not read '{value}'. Use mcp-audit inspect --client {value}. "
            f"Valid values: {valid}"
        )
    return client


def _parse_clients(clients_str: str | None) -> list[ClientType] | None:
    """Parse a comma-separated client filter, or return ``None`` for all clients."""
    if not clients_str:
        return None
    result: list[ClientType] = []
    for part in clients_str.split(","):
        part = part.strip()
        try:
            result.append(scan_client(part))
        except ValueError as exc:
            error_console.print(terminal_safe(str(exc)), style="red")
            raise SystemExit(1) from None
    return result or None
