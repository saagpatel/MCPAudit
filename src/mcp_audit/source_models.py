"""Report models for seen servers and for the list of servers by source."""

from __future__ import annotations

from pydantic import BaseModel, Field

CLAUDE_LIST_NOTE = (
    "MCPAudit ran `claude mcp list`, which may have started and contacted servers of Claude Code"
)


class SeenServers(BaseModel):
    """What looking for seen servers did. None of it is a finding, so it changes no grade or estimate."""

    from_claude_cli: bool = False  # `claude mcp list` ran
    running: bool = False  # `ps` ran
    unnamed_processes: int = 0
    errors: list[str] = Field(default_factory=list)

    @property
    def notes(self) -> list[str]:
        """Plain sentences for the terminal and HTML."""
        notes = [f"{CLAUDE_LIST_NOTE}."] if self.from_claude_cli else []
        if self.unnamed_processes:
            notes.append(
                f"{self.unnamed_processes} other processes mention MCP in their command line and could "
                "not be identified. Many may not be servers."
            )
        return notes + [f"Incomplete: {error}." for error in self.errors]


class SourceRef(BaseModel):
    """One place a server name was seen."""

    kind: str  # a client value, "claude_cli" or "process"
    location: str | None = None  # config file for a configured server; None for a seen one
    profile: str | None = None
    enabled: bool | None = None
    host_managed: bool | None = None
    count: int = 1  # processes, or lines of `claude mcp list`, that this stands for


class MergedServer(BaseModel):
    """A server name and every source that has it. Two servers can share one name."""

    name: str
    sources: list[SourceRef] = Field(default_factory=list)
    configured: bool = False  # a settings file or Claude Code's own list has it, not switched off
    running: bool = False
    may_be: list[str] = Field(default_factory=list)  # configured names that start a program of this name
    note: str | None = None  # fixed text about a running server that nothing configured explains
