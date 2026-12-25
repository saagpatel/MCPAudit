"""Report models for servers that were seen, not configured."""

from __future__ import annotations

from pydantic import BaseModel, Field


class SeenServers(BaseModel):
    """What looking for seen servers did. None of it is a finding, so it changes no grade or estimate."""

    running: bool = False  # `ps` ran
    unnamed_processes: int = 0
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
        return notes + [f"Incomplete: {error}." for error in self.errors]
