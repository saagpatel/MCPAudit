"""Report models for the merged server list."""

from __future__ import annotations

from pydantic import BaseModel, Field


class SourceRef(BaseModel):
    """One place a server was seen."""

    kind: str  # a client value, "claude_cli" or "process"
    location: str | None = None  # config file for a configured server; None for a sighting
    profile: str | None = None
    enabled: bool | None = None
    host_managed: bool | None = None


class MergedServer(BaseModel):
    """A logical server and every source that names it."""

    name: str
    aliases: list[str] = Field(default_factory=list)
    sources: list[SourceRef] = Field(default_factory=list)
    configured: bool  # named by a settings file or by Claude Code's own list
    running: bool

    @property
    def running_not_configured(self) -> bool:
        return self.running and not self.configured
