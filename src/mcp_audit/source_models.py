"""Report models for the list of servers by source."""

from __future__ import annotations

from pydantic import BaseModel, Field

UNNAMED = "(unnamed)"  # processes that mention MCP in a form that is not recognized


class SourceRef(BaseModel):
    """One place a server name was seen."""

    kind: str  # a client value, "claude_cli" or "process"
    location: str | None = None  # config file for a configured server; None for a sighting
    profile: str | None = None
    enabled: bool | None = None
    host_managed: bool | None = None
    count: int = 1  # processes, or lines of `claude mcp list`, that this stands for


class MergedServer(BaseModel):
    """A server name and every source that has it. Two servers can share one name."""

    name: str
    sources: list[SourceRef] = Field(default_factory=list)
    configured: bool  # named by a settings file or by Claude Code's own list
    running: bool

    @property
    def running_not_configured(self) -> bool:
        """Running, and every source that names it (if any) has it switched off."""
        return self.running and all(ref.enabled is False for ref in self.sources if ref.kind != "process")
