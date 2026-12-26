"""Report models for servers that were seen, not configured."""

from __future__ import annotations

from pydantic import BaseModel, Field


class SeenServers(BaseModel):
    """Counts and problems from looking for seen servers; the names are listed elsewhere.

    None of it is a finding, so it changes no grade or estimate.
    """

    running: bool = False  # `ps` ran
    named_servers: int = 0
    unnamed_processes: int = 0
    folded_processes: int = 0  # part of a listed launcher, but with another name
    errors: list[str] = Field(default_factory=list)

    @property
    def notes(self) -> list[str]:
        """Plain sentences for the terminal and HTML."""
        notes: list[str] = []
        if self.unnamed_processes:
            notes.append(
                f"{self.unnamed_processes} other processes mention MCP in their command line and could "
                "not be identified. Many may not be servers."
            )
        if self.folded_processes:
            notes.append(
                f"{self.folded_processes} processes with another name run under a listed launcher and count "
                "as part of it."
            )
        return notes + [f"Incomplete: {error}." for error in self.errors]
